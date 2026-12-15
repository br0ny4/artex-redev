package policy

// 规范第六章：分漏洞类型的行为边界。
//
// 这一层不算完整"逐类型策略"——第六章很多条款依赖语义判断（"薅羊毛到机制可重复触发即止"），
// 平台无法从单条请求判定。这里只固化三条**能从请求本身判定**、且误判代价可接受的硬边界：
//
//	6.3 XSS：验证只准 console.log，禁止弹窗（alert/prompt/confirm）与外带 document.cookie；
//	6.1/6.2 列表取样：禁止翻页拉全量——列表类接口取 1~3 条样本即可，一次取数过大直接拒；
//	6.6 短信/通知：禁止向真实用户联系方式触发消息——号码不在测试账号绑定清单里直接拒。
//
// 其余条款（6.4 RCE 只读身份命令、6.5 敏感文件即停、6.7 SSRF 内网零触达、6.8 资金类红线）
// 已由命令白名单 / hostguard / 敏感特征 / 语义分级覆盖，见 11-compliance-matrix.md。
//
// 只在在线域生效：离线域包（binary-re 等）构造的 Request 几乎没有查询串/表单值，
// 也不面向"目标站点"，套这些规则只会误伤静态分析时的路径/字符串字面量。

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// xssPayloadMarkers 是小写后的 JS 调用片段。只匹配"调用形态"（带左括号），
// 避免把字段值里的单词 alert/confirm 当成攻击。
var xssPayloadMarkers = []string{
	"alert(", "prompt(", "confirm(",
	"document.cookie", "window.localstorage", "localstorage.setitem(",
}

// phoneNumberPattern 匹配中国大陆手机号形态（可带 +86 / 86 前缀）。
var phoneNumberPattern = regexp.MustCompile(`1[3-9]\d{9}`)

// 一次性取数过大的阈值：列表接口取 1~3 条是取证，不是拉库。
const (
	maxBulkFetchLimit  = 100
	maxBulkFetchPage   = 20
	maxBulkFetchOffset = 1000
)

// phoneParamKeys 是"这个参数是联系方式"的键名特征：只有这些参数里出现的号码
// 才按 6.6 判定——普通搜索词里的 11 位数字（订单号/手机号查询）不误伤。
var phoneParamKeys = []string{
	"phone", "mobile", "tel", "sms", "cell", "msisdn", "contact",
	"recipient", "receiver", "receive", "target_phone", "phone_number",
}

// checkTypeRules 返回 nil 表示未命中；命中返回拒绝判定。
func (e *Engine) checkTypeRules(r Request) *Decision {
	if e == nil || e.offline {
		return nil
	}
	// 1) XSS 弹窗 / 外带（6.3）：把 query 值与 body 拼起来找调用形态。
	var joined strings.Builder
	for _, vs := range r.Query {
		joined.WriteString(strings.Join(vs, " "))
		joined.WriteByte(' ')
	}
	joined.Write(r.Body)
	low := strings.ToLower(joined.String())
	for _, m := range xssPayloadMarkers {
		if strings.Contains(low, m) {
			d := Decision{Action: ActionDeny, Rule: "R6_xss_payload", Class: ClassUnknown,
				Reason: fmt.Sprintf("XSS 验证只允许 console.log，禁止弹窗（alert/prompt/confirm）与外带 cookie/存储：命中 %q（规范 6.3）", m)}
			return &d
		}
	}

	// 2) 批量取数（6.1/6.2）：一次取数过大、翻页太深、偏移太大都拒。
	for key, vs := range r.Query {
		k := strings.ToLower(strings.TrimSpace(key))
		v := ""
		if len(vs) > 0 {
			v = strings.TrimSpace(vs[0])
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			continue
		}
		switch k {
		case "limit", "pagesize", "page_size", "per_page", "perpage", "size", "count", "rows", "take", "ps":
			if n > maxBulkFetchLimit {
				d := Decision{Action: ActionDeny, Rule: "R6_bulk_fetch",
					Reason: fmt.Sprintf("禁止翻页拉全量（规范 6.1/6.2）：%s=%d 超过单次取样上限 %d——列表类接口取 1~3 条样本证明即可", key, n, maxBulkFetchLimit)}
				return &d
			}
		case "page", "pageno", "page_no", "p":
			if n > maxBulkFetchPage {
				d := Decision{Action: ActionDeny, Rule: "R6_bulk_fetch",
					Reason: fmt.Sprintf("禁止翻页拉全量（规范 6.1/6.2）：%s=%d 已深翻——遍历到第 5 组有效数据就应停止", key, n)}
				return &d
			}
		case "offset", "start", "skip":
			if n > maxBulkFetchOffset {
				d := Decision{Action: ActionDeny, Rule: "R6_bulk_fetch",
					Reason: fmt.Sprintf("禁止翻页拉全量（规范 6.1/6.2）：%s=%d 偏移过大——列表类接口取样 1~3 条即可", key, n)}
				return &d
			}
		}
	}

	// 3) 短信/通知发往真实联系方式（6.6）：只允许测试账号绑定的号码。
	if d := e.checkContactTargets(r); d != nil {
		return d
	}
	return nil
}

// checkContactTargets 检查 query/body 中"联系方式参数"里的号码是否属于测试账号。
//
// 允许名单来自部署上下文 test_accounts[].bound_contact（phone / email）；
// 未填绑定联系方式 = 没有可发送对象（任何真实号码都拒）。
func (e *Engine) checkContactTargets(r Request) *Decision {
	type found struct{ key, value string }
	var cands []found
	for key, vs := range r.Query {
		k := strings.ToLower(key)
		if !isContactKey(k) {
			continue
		}
		for _, v := range vs {
			cands = append(cands, found{key, v})
		}
	}
	// body 可能是 JSON / 表单：只做粗粒度 key 识别（"phone":"..." / phone=...）。
	for _, pair := range splitBodyContactPairs(string(r.Body)) {
		cands = append(cands, found{pair[0], pair[1]})
	}
	if len(cands) == 0 {
		return nil
	}
	allowedPhones := map[string]bool{}
	allowedEmails := map[string]bool{}
	if e.eng != nil {
		for _, a := range e.eng.Accounts {
			if p := normalizePhone(a.BoundContact.Phone); p != "" {
				allowedPhones[p] = true
			}
			if em := strings.ToLower(strings.TrimSpace(a.BoundContact.Email)); em != "" {
				allowedEmails[em] = true
			}
		}
	}
	for _, c := range cands {
		v := strings.TrimSpace(c.value)
		lowKey := strings.ToLower(c.key)
		if strings.Contains(lowKey, "email") || strings.Contains(lowKey, "mail") {
			em := strings.ToLower(v)
			if em != "" && strings.Contains(em, "@") && !allowedEmails[em] {
				return &Decision{Action: ActionDeny, Rule: "R6_contact_real_target",
					Reason: fmt.Sprintf("禁止向真实用户联系方式触发消息（规范 6.6）：%s=%s 不在测试账号绑定清单里", c.key, v)}
			}
			continue
		}
		if p := normalizePhone(v); p != "" {
			if !allowedPhones[p] {
				return &Decision{Action: ActionDeny, Rule: "R6_contact_real_target",
					Reason: fmt.Sprintf("禁止向真实用户联系方式触发消息（规范 6.6）：%s=%s 不在测试账号绑定清单里（只允许 self 绑定号码，累计 ≤5 次）", c.key, v)}
			}
		}
	}
	return nil
}

func isContactKey(k string) bool {
	for _, m := range phoneParamKeys {
		if strings.Contains(k, m) {
			return true
		}
	}
	return false
}

// normalizePhone 把 +86 138-0000-0000 之类统一成 11 位数字；不像手机号返回空。
func normalizePhone(raw string) string {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, raw)
	if len(digits) > 11 && strings.HasPrefix(digits, "86") {
		digits = digits[len(digits)-11:]
	}
	if m := phoneNumberPattern.FindString(digits); m != "" && (len(digits) == 11 || len(digits) == 13) {
		return m
	}
	if len(digits) == 11 && phoneNumberPattern.MatchString(digits) {
		return digits
	}
	return ""
}

// splitBodyContactPairs 从 JSON/表单 body 中粗取"联系方式键 → 值"。
// 不追求完整解析：漏掉最多是"这条没拦住"，误判才是问题，所以只认已知联系方式键。
func splitBodyContactPairs(body string) [][2]string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return nil
	}
	var out [][2]string
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		// JSON：找 "key":"value" 形态（用正则粗提，避免为测试引一个 JSON 解析器（encoding/json 当然可用，但
		// 任意 JSON 结构里 key 的位置不固定，这里只求"常见形态能拦"）。
		for _, k := range phoneParamKeys {
			re := regexp.MustCompile(`(?i)"` + regexp.QuoteMeta(k) + `[a-z_]*"\s*:\s*"([^"]*)"`)
			for _, m := range re.FindAllStringSubmatch(trimmed, -1) {
				out = append(out, [2]string{k, m[1]})
			}
		}
		return out
	}
	// 表单 / query 形态：key=v&...
	vals, err := url.ParseQuery(trimmed)
	if err != nil {
		return nil
	}
	for k, vs := range vals {
		if !isContactKey(strings.ToLower(k)) {
			continue
		}
		for _, v := range vs {
			out = append(out, [2]string{k, v})
		}
	}
	return out
}
