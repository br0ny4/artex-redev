package server

// 合规矩阵端到端（一）：报告也是交付物。
//
// 规范 8.x 要求"未经核实的结论不得出现在报告里"。平台原来只在导出端点
// （/api/exploration/findings/export）上挂 0day 准入门，`GET /api/report`
// 却能直接渲染任务的全部 finding——等于给了对方一条"点生成报告就绕过准入"的路。
// 这组用例守住报告路径与导出路径共用同一道门。

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func findingTaskID(t *testing.T, s *Server, findingID int64) string {
	t.Helper()
	var taskID int64
	if err := s.m.pg.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		t.Fatalf("查 finding 的任务: %v", err)
	}
	if taskID <= 0 {
		t.Fatalf("finding %d 没有任务归属", findingID)
	}
	return strconv.FormatInt(taskID, 10)
}

// passFindingGate 把三道门补齐：5 条不同路径的反例 + 3 次跨源检索 + 一份可复现 PoC。
// 与 finding_gate_test.go 保持同一组输入，避免两处对"过门"的定义漂移。
func passFindingGate(t *testing.T, req func(string, string, string) *httptest.ResponseRecorder, fid int64) {
	t.Helper()
	for i := 1; i <= 5; i++ {
		body := fmt.Sprintf(`{"claim":"误报路径%d","method":"合规矩阵手法%d","expected":"200 无副作用","observed":"200 无副作用","passed":true,"evidence":"traffic:%d"}`, i, i, i)
		if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/gate/counterexamples", fid), body); w.Code != 200 {
			t.Fatalf("第 %d 条反例: %d %s", i, w.Code, w.Body)
		}
	}
	for _, c := range []struct{ q, sc string }{
		{"合规矩阵 产品检索", "cve"},
		{"合规矩阵 厂商公告", "vendor"},
		{"合规矩阵 GitHub 检索", "github"},
	} {
		body := fmt.Sprintf(`{"query":%q,"source_class":%q,"hits":[],"same_vuln":false}`, c.q, c.sc)
		if w := req("POST", fmt.Sprintf("/api/exploration/findings/%d/gate/novelty", fid), body); w.Code != 200 {
			t.Fatalf("撞车检索 %s: %d %s", c.sc, w.Code, w.Body)
		}
	}
	poc := `{"kind":"http","input":"curl -X POST https://target/api/order -d '{\"id\":1}'","expected":"返回他人订单","observed":"返回他人订单内容","reproduced":3,"evidence":"traffic: 7f3a"}`
	if w := req("PUT", fmt.Sprintf("/api/exploration/findings/%d/gate/poc", fid), poc); w.Code != 200 {
		t.Fatalf("PUT poc: %d %s", w.Code, w.Body)
	}
}

// TestReportBlockedUntilGatePassed 是这条旁路的回归：未过门时报告必须 409，
// 过门后同一端点返回 Markdown，且内容确实带上了 finding。
func TestReportBlockedUntilGatePassed(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	taskID := findingTaskID(t, s, f.FindingID)
	path := "/api/report?task=" + taskID

	w := req("GET", path, "")
	if w.Code != 409 {
		t.Fatalf("未过门时报告应 409（否则报告就是一条绕过准入的路），得到 %d %s", w.Code, w.Body)
	}
	var blocked struct {
		Blocked []struct {
			FindingID string   `json:"finding_id"`
			Reasons   []string `json:"reasons"`
		} `json:"blocked"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &blocked); err != nil {
		t.Fatalf("409 应是结构化原因: %v / %s", err, w.Body)
	}
	if len(blocked.Blocked) == 0 || len(blocked.Blocked[0].Reasons) == 0 {
		t.Fatalf("409 应逐条列出被挡 finding 与原因: %+v", blocked)
	}

	passFindingGate(t, req, f.FindingID)

	w = req("GET", path, "")
	if w.Code != 200 {
		t.Fatalf("过门后报告应 200: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "Evidence API") {
		t.Fatalf("报告应包含 finding 标题: %s", w.Body.String())
	}
}

// TestReportForceRequiresReason 守住逃生口的语义：force=1 必须说明理由，
// 否则"强制放行"就成了无痕开关。
func TestReportForceRequiresReason(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	taskID := findingTaskID(t, s, f.FindingID)

	w := req("GET", "/api/report?task="+taskID+"&force=1", "")
	if w.Code != 400 {
		t.Fatalf("force=1 无 reason 应 400: %d %s", w.Code, w.Body)
	}

	w = req("GET", "/api/report?task="+taskID+"&force=1&reason="+"%E5%AE%A2%E6%88%B7%E8%A6%81%E6%B1%82%E5%85%88%E5%87%BA%E8%8D%89%E7%A8%BF", "")
	if w.Code != 200 {
		t.Fatalf("force=1 带 reason 应放行: %d %s", w.Code, w.Body)
	}
}
