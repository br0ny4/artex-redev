package policy

// 规范 1.3：越界连锁抑制的用例。
//
// 守三件事：越界主机第二次直接拒（并指出前因）、授权主机不会被抑制、
// 命令目标同样走抑制（否则 agent 换个工具又试一遍）。

import (
	"context"
	"strings"
	"testing"
)

func TestCrossedHostSuppressionBlocksRepeat(t *testing.T) {
	eng := newTestEngine(t, testEngagement(t))
	ctx := context.Background()

	first := eng.DecideRequest(ctx, "task-chain", Request{Method: "GET", Host: "10.9.9.9", Path: "/admin"})
	if first.Action != ActionDeny || first.Rule != "R4_internal_lateral" {
		t.Fatalf("首次越界应 R4_internal_lateral，得到 %+v", first)
	}

	second := eng.DecideRequest(ctx, "task-chain", Request{Method: "GET", Host: "10.9.9.9", Path: "/other"})
	if second.Action != ActionDeny {
		t.Fatalf("二次越界应拒绝，得到 %+v", second)
	}
	if second.Rule != "R1_chain_suppressed" {
		t.Fatalf("二次越界应命中连锁抑制，得到 rule=%s", second.Rule)
	}
	if !strings.Contains(second.Reason, "连锁抑制") || !strings.Contains(second.Reason, "10.9.9.9") {
		t.Fatalf("拒绝原因应说明前因与主机: %s", second.Reason)
	}

	hosts := eng.CrossedHosts()
	if len(hosts) != 1 || hosts[0] != "10.9.9.9" {
		t.Fatalf("抑制表应只记一台主机: %v", hosts)
	}
}

func TestCrossedHostSuppressionLeavesAuthorizedHostsAlone(t *testing.T) {
	eng := newTestEngine(t, testEngagement(t))
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		d := eng.DecideRequest(ctx, "task-ok", Request{Method: "GET", Host: "app.example.com", Path: "/"})
		if d.Action != ActionAllow {
			t.Fatalf("授权主机第 %d 次应放行，得到 %+v", i+1, d)
		}
	}
	if got := eng.CrossedHosts(); len(got) != 0 {
		t.Fatalf("授权主机不应进抑制表: %v", got)
	}
}

func TestCrossedHostSuppressionCoversCommandTargets(t *testing.T) {
	eng := newTestEngine(t, testEngagement(t))
	// 注意：命令必须先走到"目标范围判定"这一步才会记抑制。
	// nmap 这类扫描器在更早的 tool_guard 就被拒（scanner_not_approved），不会记目标。
	first := eng.CheckCommand("task-cmd", "curl -s http://10.8.8.8/health", CommandOptions{})
	if first.Action != ActionDeny || first.Rule != "R1_scope" {
		t.Fatalf("命令里的越界目标应被范围拒绝，得到 %+v", first)
	}
	second := eng.CheckCommand("task-cmd", "dig 10.8.8.8", CommandOptions{})
	if second.Action != ActionDeny || second.Rule != "R1_chain_suppressed" {
		t.Fatalf("同一主机的另一条命令应命中连锁抑制，得到 %+v", second)
	}
}
