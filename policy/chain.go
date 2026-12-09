package policy

// 规范 1.3：越界连锁抑制。
//
// 内网/范围外目标第一次被判出来时已经拒了，但模型会换个路径继续试同一台主机
// （换个端口、换个 URL 模板、`nmap` 再来一遍）。每次都是一次 LLM 调用、一次 DNS、
// 一条审计；更糟的是同一误判被反复投递，看起来像平台在"允许尝试"。
//
// 这里按主机记一次"越界"，后续对该主机的请求/命令目标直接拒，并指出前因。
// 只抑制**已判定越界**的主机：归属不明（ambiguous）走挂起，不进抑制表——
// 否则客户补充授权、操作员确认后仍然解不开。

import (
	"strings"
	"time"
)

// crossedHostTTL 是抑制记忆的保留时间：足够长到覆盖一轮测试节奏，又不至于
// 把"客户后来补充授权的同一台主机"永久钉死。
const crossedHostTTL = 30 * time.Minute

// crossedHostsMax 控制内存占用：越界主机通常是个位数，超过上限就整体丢弃旧表，
// 宁可丢抑制记忆也不让越界扫描把进程内存顶满。
const crossedHostsMax = 1024

type crossedHost struct {
	reason string
	at     time.Time
}

// markCrossed 记录一台主机的越界判定（幂等：已记录的不覆盖，保留第一次前因）。
func (e *Engine) markCrossed(host, reason string) {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return
	}
	e.crossedMu.Lock()
	defer e.crossedMu.Unlock()
	if e.crossed == nil {
		e.crossed = map[string]crossedHost{}
	}
	if _, ok := e.crossed[host]; ok {
		return
	}
	if len(e.crossed) >= crossedHostsMax {
		// 超限：丢掉整张表（不引入 LRU 复杂度，抑制是性能/噪声优化不是正确性来源）。
		e.crossed = map[string]crossedHost{}
	}
	e.crossed[host] = crossedHost{reason: reason, at: time.Now()}
}

// crossedReason 返回该主机是否已被判过越界，以及第一次的原因。
func (e *Engine) crossedReason(host string) (string, bool) {
	host = strings.TrimSpace(strings.ToLower(host))
	if host == "" {
		return "", false
	}
	e.crossedMu.Lock()
	defer e.crossedMu.Unlock()
	c, ok := e.crossed[host]
	if !ok {
		return "", false
	}
	if time.Since(c.at) > crossedHostTTL {
		delete(e.crossed, host)
		return "", false
	}
	return c.reason, true
}

// CrossedHosts 返回当前抑制表（供状态接口/用例观察，顺序不保证）。
func (e *Engine) CrossedHosts() []string {
	if e == nil {
		return nil
	}
	e.crossedMu.Lock()
	defer e.crossedMu.Unlock()
	out := make([]string, 0, len(e.crossed))
	for host, c := range e.crossed {
		if time.Since(c.at) <= crossedHostTTL {
			out = append(out, host)
		}
	}
	return out
}

// chainSuppressedDecision 是抑制命中的统一拒绝措辞：要让人看出"这不是新判定，
// 是之前已经判过的同一台主机"。
func chainSuppressedDecision(host, reason string) Decision {
	return Decision{
		Action: ActionDeny, Rule: "R1_chain_suppressed",
		Reason: "越界连锁抑制（规范 1.3）：" + host + " 之前已被判定为越界（" + reason + "），" +
			"同一主机不再重复投递；要恢复请先确认授权范围或等抑制记忆过期",
	}
}
