package policy

import (
	"context"
	"net/url"
	"testing"
)

func TestWSHandshakeAllowedInScope(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	d := e.DecideWSHandshake(context.Background(), "task-1", "app.example.com", "/ws", url.Values{"token": {"abc"}})
	if d.Action != ActionAllow {
		t.Fatalf("范围内握手应放行，得到 %v(%s)", d.Action, d.Reason)
	}
	// 握手计 1 次总量（与普通请求同一个计数器）。
	if used := e.Budget().Report("task-1"); len(used) == 0 {
		t.Fatal("握手应计入 total_requests_per_task")
	} else {
		for _, l := range used {
			if l.Name == "total_requests_per_task" && l.Used != 1 {
				t.Fatalf("握手后 total_requests_per_task=%v want 1", l.Used)
			}
		}
	}
}

func TestWSHandshakeNoContextDenied(t *testing.T) {
	e := newTestEngine(t, nil)
	d := e.DecideWSHandshake(context.Background(), "task-1", "app.example.com", "/ws", nil)
	if d.Action != ActionDeny || d.Rule != "R0_no_context" {
		t.Fatalf("缺部署上下文必须拒绝 WS 握手，得到 %v(%s)", d.Action, d.Rule)
	}
}

func TestWSHandshakeOutOfScopeHolds(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	d := e.DecideWSHandshake(context.Background(), "task-1", "other.example.net", "/ws", nil)
	if d.Action != ActionHold || d.Rule != "SCOPE_UNCERTAIN" {
		t.Fatalf("清单外主机握手应挂起问询，得到 %v(%s)", d.Action, d.Reason)
	}
	// 释放挂起，交给后续用例独立引擎（每个用例自己 newTestEngine）。
	h, ok := e.ActiveHold()
	if !ok || !e.ReleaseGlobalHold(h.ID) {
		t.Fatal("应能释放挂起")
	}
}

func TestWSHandshakeDestructiveQueryDenied(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	d := e.DecideWSHandshake(context.Background(), "task-1", "app.example.com", "/ws", url.Values{"action": {"delete"}})
	if d.Action != ActionDeny {
		t.Fatalf("delete 语义的握手应拒绝，得到 %v(%s)", d.Action, d.Reason)
	}
}

func TestWSFrameAllowBenign(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	d := e.CheckWSFrame("task-1", WSFrame{Host: "app.example.com", Path: "/ws", Direction: WSDirClientToServer, Opcode: 1,
		Payload: []byte(`{"type":"ping","ts":1710000000}`)})
	if d.Action != ActionAllow {
		t.Fatalf("普通 ping 帧应放行，得到 %v(%s)", d.Action, d.Reason)
	}
	// 判不清的帧不挂起（否则每条页面 WS 都可能变全量停止）。
	d = e.CheckWSFrame("task-1", WSFrame{Host: "app.example.com", Path: "/ws", Direction: WSDirClientToServer, Opcode: 1,
		Payload: []byte(`{"hello":"world"}`)})
	if d.Action != ActionAllow {
		t.Fatalf("语义判不清的帧在 WS 通道不挂起、应放行，得到 %v(%s)", d.Action, d.Reason)
	}
}

func TestWSFrameDestructiveDenied(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	d := e.CheckWSFrame("task-1", WSFrame{Host: "app.example.com", Path: "/ws", Direction: WSDirClientToServer, Opcode: 1,
		Payload: []byte(`{"action":"delete","id":1}`)})
	if d.Action != ActionDeny {
		t.Fatalf("含删除语义的客户端帧应拒绝，得到 %v(%s)", d.Action, d.Reason)
	}
}

func TestWSFrameServerSensitiveDenied(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	d := e.CheckWSFrame("task-1", WSFrame{Host: "app.example.com", Path: "/ws", Direction: WSDirServerToClient, Opcode: 1,
		Payload: []byte(`{"key":"-----BEGIN RSA PRIVATE KEY-----\nMIIE..."}`)})
	if d.Action != ActionDeny {
		t.Fatalf("服务端下发的私钥帧应命中敏感信息即停，得到 %v(%s)", d.Action, d.Reason)
	}
	// 普通响应帧允许
	d = e.CheckWSFrame("task-1", WSFrame{Host: "app.example.com", Path: "/ws", Direction: WSDirServerToClient, Opcode: 1,
		Payload: []byte(`{"type":"pong","n":1}`)})
	if d.Action != ActionAllow {
		t.Fatalf("普通响应帧应放行，得到 %v(%s)", d.Action, d.Reason)
	}
}

func TestWSFrameOutOfScopeDenied(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	d := e.CheckWSFrame("task-1", WSFrame{Host: "other.example.net", Path: "/ws", Direction: WSDirClientToServer,
		Payload: []byte(`{"type":"ping"}`)})
	if d.Action != ActionDeny || d.Rule != "R1_scope" {
		t.Fatalf("清单外主机的帧应拒绝，得到 %v(%s)", d.Action, d.Rule)
	}
}
