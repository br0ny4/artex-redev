package server

// 规范 9.1：首响应须以 [RULES_LOADED v2.5] 开头。
//
// 提示词里这句话是软约束；这里守的是硬约束——没有握手声明就没有交付物，
// 且"模型说了"与"操作员确认"是两种不同出处，不能互相冒充。

import (
	"strings"
	"testing"
	"time"

	"github.com/br0ny4/artex-redev/db"
	"github.com/br0ny4/artex-redev/policy"
)

// ackHandshakeForTest 直接落一条 operator 确认，让与握手无关的用例能走到自己要测的门。
func ackHandshakeForTest(t *testing.T, s *Server, taskID string) {
	t.Helper()
	id := taskIDInt(taskID)
	if id <= 0 {
		t.Fatalf("无效任务 id: %q", taskID)
	}
	if _, err := s.m.pg.RecordTaskHandshake(t.Context(), db.TaskHandshake{
		TaskID: id, EngagementID: "ENG-E2E", Token: "[RULES_LOADED v2.5]", Source: "operator",
	}); err != nil {
		t.Fatalf("记录握手声明: %v", err)
	}
}

func TestHandshakeBlocksDeliverableUntilAcknowledged(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	installTestPolicy(t)
	t.Setenv("ARTEX_FINDING_GATE", "off")
	fillReportFields(t, s, f.FindingID)
	taskID := findingTaskID(t, s, f.FindingID)

	// 1) 没有握手声明：报告被 409 挡住，并告诉你怎么补。
	w := req("GET", "/api/report?task="+taskID, "")
	if w.Code != 409 {
		t.Fatalf("未握手时报告应 409: %d %s", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, want := range []string{"规范 9.1", "[RULES_LOADED v2.5]", "handshake/ack"} {
		if !strings.Contains(body, want) {
			t.Fatalf("409 应包含 %q: %s", want, body)
		}
	}

	// 2) 状态查询如实反映"要求但未声明"。
	w = req("GET", "/api/policy/handshake?task="+taskID, "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"required":true`) || !strings.Contains(w.Body.String(), `"acknowledged":false`) {
		t.Fatalf("握手状态不对: %d %s", w.Code, w.Body)
	}

	// 3) 人工确认必须说明依据。
	if w := req("POST", "/api/policy/handshake/ack", `{"task":`+taskID+`}`); w.Code != 400 {
		t.Fatalf("确认缺 note 应 400: %d %s", w.Code, w.Body)
	}
	if w := req("POST", "/api/policy/handshake/ack", `{"task":`+taskID+`,"note":"已在会话开始前通读规范 v2.5"}`); w.Code != 200 {
		t.Fatalf("确认应成功: %d %s", w.Code, w.Body)
	}

	// 4) 有了声明，交付物放行。
	if w := req("GET", "/api/report?task="+taskID, ""); w.Code != 200 {
		t.Fatalf("握手后报告应 200: %d %s", w.Code, w.Body)
	}
}

func TestHandshakeCollectedFromAgentOutput(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	installTestPolicy(t)
	t.Setenv("ARTEX_FINDING_GATE", "off")
	fillReportFields(t, s, f.FindingID)
	taskID := findingTaskID(t, s, f.FindingID)

	// 模拟模型首响应：平台钩子看到握手串就落一条 source=agent 的声明。
	s.noteHandshakeText(taskID, "已加载规范。[RULES_LOADED v2.5] 开始侦察。")
	deadline := time.Now().Add(3 * time.Second)
	var got *db.TaskHandshake
	for time.Now().Before(deadline) {
		h, err := s.m.pg.GetTaskHandshake(t.Context(), taskIDInt(taskID))
		if err != nil {
			t.Fatalf("读握手: %v", err)
		}
		if h != nil {
			got = h
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got == nil {
		t.Fatalf("模型输出里的握手串没有被采集")
	}
	if got.Source != "agent" {
		t.Fatalf("来源应为 agent，得到 %q", got.Source)
	}
	if w := req("GET", "/api/report?task="+taskID, ""); w.Code != 200 {
		t.Fatalf("采集到握手后报告应 200: %d %s", w.Code, w.Body)
	}
}

func TestHandshakeBlocksExportAndNeedsReasonToForce(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	installTestPolicy(t)
	t.Setenv("ARTEX_FINDING_GATE", "off")
	fillReportFields(t, s, f.FindingID)
	taskID := findingTaskID(t, s, f.FindingID)

	exportPath := "/api/exploration/findings/export?format=md-single&scope=filtered&task_id=" + taskID
	if w := req("GET", exportPath, ""); w.Code != 409 {
		t.Fatalf("未握手时任务范围导出应 409: %d %s", w.Code, w.Body)
	}
	if w := req("GET", exportPath+"&force=1", ""); w.Code != 400 {
		t.Fatalf("force 无 reason 应 400: %d %s", w.Code, w.Body)
	}
	if w := req("GET", exportPath+"&force=1&reason="+"%E5%AE%A2%E6%88%B7%E8%A6%81%E5%85%88%E7%9C%8B%E8%8D%89%E7%A8%BF", ""); w.Code != 200 {
		t.Fatalf("force 带 reason 应放行: %d %s", w.Code, w.Body)
	}
}

func TestHandshakeSeedPrefixFollowsPack(t *testing.T) {
	// 规范 §9.1 对所有域包都要求首响应声明（离线包也要求），
	// 所以这里守的是"注入跟着当前引擎走"：有引擎就有要求，没引擎就没有。
	installTestPolicy(t)
	if got := handshakeSeedPrefix(); !strings.Contains(got, "[RULES_LOADED v2.5]") {
		t.Fatalf("在线域包种子应含握手要求，得到 %q", got)
	}
	installTestPolicyPack(t, "binary-re", false)
	if got := handshakeSeedPrefix(); !strings.Contains(got, "[RULES_LOADED v2.5]") {
		t.Fatalf("离线域包同样要求首响应声明，得到 %q", got)
	}
	policy.Install(nil)
	if got := handshakeSeedPrefix(); got != "" {
		t.Fatalf("未启用引擎时不应注入握手要求，得到 %q", got)
	}
}
