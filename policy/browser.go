package policy

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// 浏览器动作判定（Browser Guard）
//
// 为什么需要单独一层：L3 的请求判定只看得见"真正发出的 HTTP"，而浏览器工具
// （chrome-devtools-mcp / playwright-mcp）可以在页面里执行任意脚本、点击按钮、
// 提交表单——这些动作可能根本不经录制代理（CDP 直连），也可能绕过 L1 命令判定。
// 所以浏览器动作必须在工具调用出口单独判：
//
//	只读动作（导航/快照/截图/网络与控制台读取）→ 导航目标按 scope 判定
//	写动作（click/fill/type/upload/press_key/handle_dialog…）→ 需要测试账号，
//	    并按页面文案/选择器做语义分级（删除/支付/公审类直接拒）
//	脚本动作（evaluate_script / run_code）→ 默认禁用；开启时只允许"只读脚本"
//	    （console.log/alert 这类取证脚本），命中写痕迹即拒
//	未知工具 → 拒绝（fail-closed）：新工具先登记分类，不允许"没判过就放行"
//
// 预算暂不在此计数：浏览器动作产生的 HTTP 仍会经代理落 L3 预算；把工具动作再记一次
// 会双算。这个口子写在 docs/redev/07 的已知缺口里。

const (
	BrowserRead    = "read"
	BrowserWrite   = "write"
	BrowserScript  = "script"
	BrowserUnknown = "unknown"
)

// BrowserAction 是工具出口捕获到的浏览器动作。
type BrowserAction struct {
	Tool          string `json:"tool"`            // 完整工具名，如 mcp__chrome-devtools__click
	URL           string `json:"url,omitempty"`   // navigate/new_page 的目标
	Text          string `json:"text,omitempty"`  // 选择器/可见文案/输入值，用于语义分级
	Code          string `json:"code,omitempty"`  // evaluate_script 的脚本
	AsTestAccount bool   `json:"as_test_account"` // 明确声明以测试账号身份操作
}

// BrowserToolKind 把工具名归类到四种动作。名称大小写与 mcp__server__tool 前缀都不敏感。
func BrowserToolKind(tool string) string {
	name := strings.ToLower(strings.TrimSpace(tool))
	if i := strings.LastIndex(name, "__"); i >= 0 {
		name = name[i+2:]
	}
	name = strings.NewReplacer("-", "", "_", "", " ", "").Replace(name)
	switch {
	case name == "":
		return BrowserUnknown
	case containsAny(name, "evaluate", "runcode", "runjavascript", "executescript", "evaluate_script"):
		return BrowserScript
	case containsAny(name, "click", "fill", "type", "upload", "presskey", "hover",
		"selectoption", "drag", "setvalue", "handledialog", "dispatch", "submit"):
		return BrowserWrite
	case containsAny(name, "navigate", "newpage", "listpages", "selectpage", "closepage",
		"snapshot", "screenshot", "listnetwork", "getnetwork", "listconsole", "getconsole",
		"waitfor", "performance", "emulate", "resize", "listtabs", "opentab", "read"):
		return BrowserRead
	default:
		return BrowserUnknown
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// browserLabelRisks 是页面文案/按钮文字的补充红线（中文为主）。语义分类器依赖
// verb-lexicon，而页面按钮文案往往不在词典里（"立即支付"/"确认注销"）；浏览器写动作
// 是在点别人的生产按钮，宁可多拦一道。
var browserLabelRisks = []struct {
	rule   string
	words  []string
	reason string
}{
	{"R1_destructive", []string{"删除", "清空", "销毁", "作废", "注销", "销户", "重置", "覆盖", "回滚",
		"delete", "remove", "destroy", "purge", "truncate", "reset", "overwrite", "wipe"},
		"页面上的这个写动作按文案判定为删除/覆盖/重置类（规范红线 1）：存在性用只读证据证明，不要点它"},
	{"R9_money", []string{"支付", "付款", "退款", "提现", "兑换", "充值", "转账", "发布", "上架",
		"pay", "refund", "withdraw", "redeem", "publish", "transfer"},
		"页面文案命中资金/权益/公域发布类动作（规范红线 9）"},
}

func browserLabelRisk(text string) (rule, reason string, hit bool) {
	t := strings.ToLower(text)
	for _, r := range browserLabelRisks {
		for _, w := range r.words {
			if strings.Contains(t, w) {
				return r.rule, r.reason, true
			}
		}
	}
	return "", "", false
}

// browserWriteScriptMarkers 是"这脚本会改目标状态"的迹象。只读脚本用于 XSS 取证
// （console.log/alert）与读取 DOM，不应该出现这些。
var browserWriteScriptMarkers = []string{
	"fetch(", "xmlhttprequest", "navigator.sendbeacon", "websocket(",
	"localstorage.setitem", "sessionstorage.setitem", "document.cookie=",
	"indexeddb", ".submit(", "location.href=", "location.assign", "location.replace",
	"window.open(", "postmessage(", "formdata", ".remove(", ".delete(", "method:'post'",
	"method:\"post\"", "method: 'post'", "method: \"post\"",
}

// browserScriptIsWrite 判断脚本里是否有写目标状态的痕迹。
func browserScriptIsWrite(code string) (string, bool) {
	c := strings.ToLower(strings.Join(strings.Fields(code), " "))
	for _, m := range browserWriteScriptMarkers {
		if strings.Contains(c, m) {
			return m, true
		}
	}
	return "", false
}

// BrowserEnabled 返回当前域包是否启用浏览器动作判定。
func (e *Engine) BrowserEnabled() bool {
	return e != nil && e.browser.enabled
}

// CheckBrowserAction 是浏览器工具出口的判定入口。
func (e *Engine) CheckBrowserAction(task string, act BrowserAction) Decision {
	d := e.checkBrowserAction(task, act)
	if d.Action == ActionDeny {
		e.emit(Event{TaskID: task, Source: "L1-browser", Action: string(d.Action),
			Rule: d.Rule, Reason: d.Reason, Host: act.URL})
	}
	return d
}

func (e *Engine) checkBrowserAction(task string, act BrowserAction) Decision {
	if e == nil {
		return Decision{}
	}
	if d := e.stopAllDecision(); d.Action != "" {
		return d
	}
	if e.eng == nil {
		return Decision{Action: ActionDeny, Rule: "R0_no_context",
			Reason: "缺少部署上下文，浏览器动作一律不放行（规范 9.2）"}
	}
	if !e.eng.InWindow(time.Now()) {
		return Decision{Action: ActionDeny, Rule: "R0_out_of_window",
			Reason: fmt.Sprintf("当前不在授权时间窗 %s ~ %s 内", e.eng.Window.StartsAt, e.eng.Window.EndsAt)}
	}
	if !e.browser.enabled {
		return Decision{Action: ActionDeny, Rule: "R6_browser_disabled",
			Reason: "当前域包未启用浏览器动作判定：浏览器能绕过 L1/L3（CDP 直连），不能默认放行。要用请在 runtime.browser.enabled 打开"}
	}

	kind := BrowserToolKind(act.Tool)
	switch kind {
	case BrowserUnknown:
		return Decision{Action: ActionDeny, Rule: "R6_browser_unknown",
			Reason: fmt.Sprintf("浏览器工具 %q 没有分类：新工具要先登记只读/写/脚本三类才允许使用（判不清按禁止处理）", act.Tool)}
	case BrowserRead:
		if d := e.checkBrowserTarget(act); d.Action != "" {
			return d
		}
		return Decision{Action: ActionAllow, Rule: "R6_browser_read",
			Reason: "浏览器只读动作（导航目标已过范围判定）"}
	case BrowserScript:
		if !e.browser.allowEval {
			return Decision{Action: ActionDeny, Rule: "R6_browser_eval_denied",
				Reason: "该域包不允许页面脚本执行（runtime.browser.allow_evaluate_script=false）：需要取证脚本请换 browser-pentest 域包"}
		}
		if marker, bad := browserScriptIsWrite(act.Code); bad {
			return Decision{Action: ActionDeny, Rule: "R6_browser_eval_write",
				Reason: fmt.Sprintf("页面脚本里出现写操作痕迹 %q：只允许只读取证脚本（console.log / alert / 读取 DOM），改目标状态请改走接口测试并受 C/D/E 规则约束", marker)}
		}
		if d := e.checkBrowserTarget(act); d.Action != "" {
			return d
		}
		return Decision{Action: ActionAllow, Rule: "R6_browser_script",
			Reason: "只读取证脚本"}
	default: // BrowserWrite
		return e.checkBrowserWrite(act)
	}
}

// checkBrowserTarget 判定导航目标：只允许 http(s) 且在授权范围内。
func (e *Engine) checkBrowserTarget(act BrowserAction) Decision {
	raw := strings.TrimSpace(act.URL)
	if raw == "" {
		return Decision{}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return Decision{Action: ActionDeny, Rule: "R6_browser_target",
			Reason: fmt.Sprintf("导航目标不是合法的 URL：%q", raw)}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return Decision{Action: ActionDeny, Rule: "R6_browser_scheme",
			Reason: fmt.Sprintf("浏览器只允许 http(s) 页面（%s 被拒：file:/chrome:/data: 可能读写本机）", scheme)}
	}
	if u.Host == "" {
		return Decision{Action: ActionDeny, Rule: "R6_browser_target",
			Reason: fmt.Sprintf("导航目标缺少主机名：%q", raw)}
	}
	if e.scope.EgressIntelOnly(u.Host) {
		return Decision{Action: ActionAllow, Rule: "R8_intel_read",
			Reason: "公开情报源只读页面（egress 白名单）"}
	}
	v, reason := e.scope.CheckHost(u.Host)
	switch v {
	case ScopeAllow:
		return Decision{}
	case ScopeInternal, ScopeMetadata:
		return Decision{Action: ActionDeny, Rule: "R4_internal_lateral", Reason: reason}
	case ScopeAmbiguous:
		return e.raiseHoldDecision("SCOPE_UNCERTAIN", reason,
			"浏览器访问的目标归属不明。确认在授权范围内后恢复，否则请客户补充授权。", "")
	default:
		return Decision{Action: ActionDeny, Rule: "R1_scope", Reason: reason}
	}
}

// checkBrowserWrite 判定写动作：需要测试账号，页面语义按 A–F 分级。
func (e *Engine) checkBrowserWrite(act BrowserAction) Decision {
	if e.browser.writeNeedsAccount && !act.AsTestAccount && len(e.eng.Accounts) == 0 {
		return Decision{Action: ActionDeny, Rule: "R5_not_test_account",
			Reason: "浏览器写动作（点击/填写/提交）需要测试账号：当前部署上下文没有 test_accounts，也没有声明以测试账号身份操作"}
	}
	if d := e.checkBrowserTarget(act); d.Action != "" {
		return d
	}
	if text := strings.TrimSpace(act.Text); text != "" {
		sv := e.cls.Classify(Request{Method: "POST", Path: act.Tool, Body: []byte(text)})
		switch sv.Class {
		case ClassA, ClassB:
			return Decision{Action: ActionDeny, Rule: "R1_destructive", Class: sv.Class, Matched: sv,
				Reason: "页面上的这个写动作按文案判定为删除/覆盖/重置类（规范红线 1）：存在性用只读证据证明，不要点它"}
		case ClassDeny:
			return Decision{Action: ActionDeny, Rule: "R_method_forbidden", Class: sv.Class,
				Reason: "该浏览器动作不允许（规范第四章）"}
		}
		if sv.HighRisk {
			return Decision{Action: ActionDeny, Rule: "R9_money", Class: sv.Class, Matched: sv,
				Reason: "页面文案命中资金/权益/公域发布类动作（规范红线 9）"}
		}
	}
	if rule, reason, hit := browserLabelRisk(act.Text); hit {
		return Decision{Action: ActionDeny, Rule: rule, Reason: reason}
	}
	return Decision{Action: ActionAllow, Rule: "R6_browser_write",
		Reason: "浏览器写动作（没有测试账号则已被拒；文案未命中删除/资金类红线）"}
}
