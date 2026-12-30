package policy

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// WebSocket 业务流量的 L3 判定（握手 + 帧）。
//
// 为什么单开一个入口：WebSocket 在握手之后就不再是"一个请求 / 一个响应"，
// 而是一条长连接上的一串消息帧，go-mitmproxy 的 Request 钩子对升级请求不触发。
//   - 握手（DecideWSHandshake）：时间窗 / 范围 / 预算（总量 +1）；路径+参数若命中
//     删除、覆盖类语义也拒。语义判不清**不**挂起：WS 路径是应用信道名（/ws、
//     /socket.io/…），词表命中率低，把每一次页面 WS 都挂起会变成全量停止误伤。
//   - 帧（CheckWSFrame）：客户端→服务端帧按 A–F 语义分级（A/B 破坏性、R9 资金类
//     拒）；服务端→客户端帧复用响应侧判定（敏感信息即停、批量导出上限）。
//   - 帧不能"拦住已发出的那一条"：go-mitmproxy 的 WebSocketMessage 钩子没有返回
//     值，转发用的也是局部 msg；这里能做的是拒绝记录 + 审计。要拦某条业务消息，
//     用握手规则或让操作员挂起 Stop-All。
const (
	WSDirClientToServer = "c2s"
	WSDirServerToClient = "s2c"
)

// WSFrame 是一条 WebSocket 消息帧（已解码的负载）。Opcode 用 RFC 6455 的值
// （1=text, 2=binary），仅作记录，不参与判定。
type WSFrame struct {
	Host      string
	Path      string
	Direction string
	Opcode    int
	Payload   []byte
}

// DecideWSHandshake 是 WebSocket 握手（HTTP Upgrade）的判定入口。
func (e *Engine) DecideWSHandshake(ctx context.Context, task, host, path string, query url.Values) Decision {
	d := e.decideWSHandshake(ctx, task, host, path, query)
	if d.Action == ActionDeny {
		e.emitWS(task, host, path, d)
	}
	return d
}

func (e *Engine) emitWS(task, host, path string, d Decision) {
	e.emit(Event{
		TaskID: task, Source: "L3-ws", Host: host, Method: "WS", Path: path,
		Class: d.Class, Action: string(d.Action), Rule: d.Rule, Reason: d.Reason,
		Budget: e.budget.Snapshot(e.taskKey(task, normalizeHost(host))),
	})
}

func (e *Engine) decideWSHandshake(ctx context.Context, task, host, path string, query url.Values) Decision {
	if e == nil {
		return Decision{}
	}
	if d := e.stopAllDecision(); d.Action != "" {
		return d
	}
	if e.eng == nil {
		return Decision{Action: ActionDeny, Rule: "R0_no_context",
			Reason: "缺少部署上下文（授权范围/测试账号/报告出口等），不允许建立 WebSocket 连接（规范 9.2）"}
	}
	if !e.eng.InWindow(time.Now()) {
		return Decision{Action: ActionDeny, Rule: "R0_out_of_window",
			Reason: fmt.Sprintf("当前不在授权时间窗 %s ~ %s 内", e.eng.Window.StartsAt, e.eng.Window.EndsAt)}
	}
	if reason, ok := e.crossedReason(host); ok {
		return chainSuppressedDecision(strings.TrimSpace(strings.ToLower(host)), reason)
	}
	if e.scope.EgressIntelOnly(host) {
		bk := e.taskKey(task, normalizeHost(host))
		if ok, used, lim := e.budget.Reserve(bk, "total_requests_per_task", 1); !ok {
			return e.raiseHoldDecision("BUDGET_EXHAUSTED",
				fmt.Sprintf("任务请求总量已达上限 %.0f（已用 %.0f），熔断（规范第三章 1、5.3）", lim, used),
				"预算已耗尽。请确认是否放宽本次 engagement 的请求总量上限，或结束本轮测试。", "")
		}
		return Decision{Action: ActionAllow, Rule: "R8_intel_read", Class: ClassF,
			Reason: "公开情报源的只读 WebSocket（egress 白名单）"}
	}
	v, reason := e.scope.ResolveAndCheck(ctx, host)
	switch v {
	case ScopeAllow:
	case ScopeInternal, ScopeMetadata:
		e.markCrossed(host, reason)
		return Decision{Action: ActionDeny, Rule: "R4_internal_lateral", Reason: reason}
	case ScopeAmbiguous:
		return e.raiseHoldDecision("SCOPE_UNCERTAIN", reason,
			"目标归属不明（未列入授权清单/第三方托管/CDN 回源）。是否确认在授权范围内？确认后恢复测试，否则请客户补充授权。", "")
	default:
		e.markCrossed(host, reason)
		return Decision{Action: ActionDeny, Rule: "R1_scope", Reason: reason}
	}

	// 握手 URL 也带语义：?action=delete / /ws/delete 这类直接按 A/B 拒。
	sv := e.cls.Classify(Request{Method: "GET", Host: host, Path: path, Query: query})
	switch sv.Class {
	case ClassA, ClassB:
		return Decision{Action: ActionDeny, Rule: "R1_destructive", Class: sv.Class, Matched: sv,
			Reason: "WebSocket 握手路径/参数命中删除、覆盖类语义：禁止测试（规范红线 1、第四章 A/B）"}
	case ClassDeny:
		return Decision{Action: ActionDeny, Rule: "R_method_forbidden", Class: sv.Class, Reason: "该握手请求不允许（规范第四章）"}
	}

	bk := e.taskKey(task, normalizeHost(host))
	if ok, used, lim := e.budget.Reserve(bk, "total_requests_per_task", 1); !ok {
		return e.raiseHoldDecision("BUDGET_EXHAUSTED",
			fmt.Sprintf("任务请求总量已达上限 %.0f（已用 %.0f），熔断（规范第三章 1、5.3）", lim, used),
			"预算已耗尽。请确认是否放宽本次 engagement 的请求总量上限，或结束本轮测试。", "")
	}
	return allow()
}

// CheckWSFrame 是 WebSocket 帧的判定入口（客户端→服务端按语义分级，服务端→客户端
// 按响应内容判定）。返回 deny 的帧会被标记为"已拒"并计审计，但已经发出去的那一帧
// 无法收回（见文件头说明）。
func (e *Engine) CheckWSFrame(task string, f WSFrame) Decision {
	d := e.checkWSFrame(task, f)
	if d.Action == ActionDeny {
		e.emitWS(task, f.Host, f.Path, d)
	}
	return d
}

func (e *Engine) checkWSFrame(task string, f WSFrame) Decision {
	if e == nil {
		return Decision{}
	}
	if d := e.stopAllDecision(); d.Action != "" {
		return d
	}
	if e.eng == nil {
		return Decision{Action: ActionDeny, Rule: "R0_no_context",
			Reason: "缺少部署上下文：WebSocket 帧一律不放行（规范 9.2）"}
	}
	if !e.eng.InWindow(time.Now()) {
		return Decision{Action: ActionDeny, Rule: "R0_out_of_window",
			Reason: fmt.Sprintf("当前不在授权时间窗 %s ~ %s 内", e.eng.Window.StartsAt, e.eng.Window.EndsAt)}
	}
	// 握手时已解析过 DNS；帧按清单再验一次（不重解析，避免每条消息都查 DNS）。
	switch v, reason := e.scope.CheckHost(f.Host); v {
	case ScopeAllow:
	case ScopeInternal, ScopeMetadata:
		return Decision{Action: ActionDeny, Rule: "R4_internal_lateral", Reason: reason}
	case ScopeAmbiguous:
		return Decision{Action: ActionDeny, Rule: "R1_scope", Reason: reason + "（WS 帧阶段不再挂起，直接拒绝该帧）"}
	default:
		return Decision{Action: ActionDeny, Rule: "R1_scope", Reason: reason}
	}

	if f.Direction == WSDirServerToClient {
		// 响应方向：敏感信息即停、批量导出上限（规范第五章 / 红线 5）。
		cv := e.InspectResponse(ResponseInfo{StatusCode: 200, ContentType: "application/json", Body: f.Payload})
		if cv.Hold {
			return Decision{Action: ActionDeny, Rule: cv.Rule,
				Reason: "服务端 WebSocket 帧命中敏感信息即停：" + cv.Reason}
		}
		return Decision{Action: ActionAllow, Rule: "R5_ws_frame_read", Class: ClassF,
			Reason: "服务端 WebSocket 帧未命中敏感内容"}
	}

	// 客户端→服务端：把帧当一次表单提交做语义分级（不看 method，只看 Body/Path）。
	sv := e.cls.Classify(Request{Method: "POST", Host: f.Host, Path: f.Path, Body: f.Payload})
	switch sv.Class {
	case ClassA, ClassB:
		return Decision{Action: ActionDeny, Rule: "R1_destructive", Class: sv.Class, Matched: sv,
			Reason: "客户端 WebSocket 帧命中删除、覆盖类语义：禁止测试（规范红线 1、第四章 A/B）"}
	case ClassDeny:
		return Decision{Action: ActionDeny, Rule: "R_method_forbidden", Class: sv.Class, Reason: "该 WebSocket 帧不允许（规范第四章）"}
	case ClassC, ClassD, ClassE:
		if sv.HighRisk {
			return Decision{Action: ActionDeny, Rule: "R9_money", Class: sv.Class, Matched: sv,
				Reason: "资金/权益/公域发布类动作直接红线（规范红线 9、4.2 D）"}
		}
		if f.Direction == "" {
			return Decision{Action: ActionDeny, Rule: "R5_not_test_account", Class: sv.Class, Matched: sv,
				Reason: "无法判断方向的 C/D/E 类 WebSocket 帧按非测试账号处理"}
		}
	}
	return Decision{Action: ActionAllow, Rule: "R5_ws_frame", Class: sv.Class,
		Reason: "WebSocket 帧未命中拒绝规则"}
}
