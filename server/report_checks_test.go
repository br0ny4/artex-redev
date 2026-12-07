package server

// 合规矩阵端到端（二）：报告出厂检查。
//
// 规范 8.2 要求每个 finding 带齐域包声明的 required_fields，8.3 要求一洞一报。
// 这两条原来只在 policy.yaml 里解析、没人消费；这组用例守住它们真的会在
// "生成报告 / 导出"两条交付路径上生效，并且保留 force=1&reason= 的有痕逃生口。

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/br0ny4/artex-redev/db"
)

// fillReportFields 把 web-pentest 域包要求的字段补齐到 finding 上：
// 有列的写列，没列的写进报告正文（正文关键词就是"交代过"的证据）。
func fillReportFields(t *testing.T, s *Server, findingID int64) {
	t.Helper()
	report := strings.Join([]string{
		"## 漏洞概述",
		"示例接口把他人订单返回给了当前用户。",
		"## 复现步骤",
		"1. 用测试账号登录；2. 修改 order id；3. 观察返回。",
		"## 数据最小化",
		"只读取一条记录用于证明，未批量导出。",
		"## 清理状态",
		"已清理：测试产生的订单已删除。",
		"## 产物",
		"响应片段见证据附件。",
		"## 评级依据",
		"数据类型：订单；规模：单条；影响对象：他人。",
	}, "\n")
	if _, err := s.m.pg.Exec(`UPDATE findings SET evidence=$1, report=$2 WHERE id=$3`,
		"traffic: 7f3a 返回他人订单", report, findingID); err != nil {
		t.Fatalf("补字段: %v", err)
	}
}

// TestReportFieldCheckBlocksMissingFields 是 8.2 的回归：字段不齐时报告 409，
// 并逐条说明缺什么；补齐后同一端点返回 200。
func TestReportFieldCheckBlocksMissingFields(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	installTestPolicy(t)
	// 这条用例只测"出厂检查"，先把 0day 准入门关掉，避免两道门混在一起。
	t.Setenv("ARTEX_FINDING_GATE", "off")

	taskID := findingTaskID(t, s, f.FindingID)
	ackHandshakeForTest(t, s, taskID)
	path := "/api/report?task=" + taskID

	w := req("GET", path, "")
	if w.Code != 409 {
		t.Fatalf("字段不齐时报告应 409，得到 %d %s", w.Code, w.Body)
	}
	var blocked struct {
		RequiredFields []string `json:"required_fields"`
		FieldProblems  []struct {
			FindingID int64    `json:"finding_id"`
			Missing   []string `json:"missing"`
		} `json:"field_problems"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &blocked); err != nil {
		t.Fatalf("409 应是结构化原因: %v / %s", err, w.Body)
	}
	if len(blocked.RequiredFields) == 0 || len(blocked.FieldProblems) != 1 {
		t.Fatalf("应报出域包必填字段与被挡 finding: %+v", blocked)
	}
	missing := strings.Join(blocked.FieldProblems[0].Missing, ",")
	for _, want := range []string{"evidence", "repro_steps", "cleanup_status"} {
		if !strings.Contains(missing, want) {
			t.Fatalf("缺字段里应有 %s，实际 %v", want, blocked.FieldProblems[0].Missing)
		}
	}

	// 导出是另一条交付路径，必须同样被拦。
	if w := req("GET", fmt.Sprintf("/api/exploration/findings/export?format=md-single&scope=selected&ids=%d", f.FindingID), ""); w.Code != 409 {
		t.Fatalf("导出也应走出厂检查，得到 %d %s", w.Code, w.Body)
	}

	fillReportFields(t, s, f.FindingID)

	w = req("GET", path, "")
	if w.Code != 200 {
		t.Fatalf("字段补齐后报告应 200: %d %s", w.Code, w.Body)
	}
}

// TestReportFieldCheckForceRequiresReason 守住逃生口语义：force 必须说明理由。
func TestReportFieldCheckForceRequiresReason(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	installTestPolicy(t)
	t.Setenv("ARTEX_FINDING_GATE", "off")

	taskID := findingTaskID(t, s, f.FindingID)
	ackHandshakeForTest(t, s, taskID)
	if w := req("GET", "/api/report?task="+taskID+"&force=1", ""); w.Code != 400 {
		t.Fatalf("force 无 reason 应 400: %d %s", w.Code, w.Body)
	}
	if w := req("GET", "/api/report?task="+taskID+"&force=1&reason="+"%E5%85%88%E5%87%BA%E8%8D%89%E7%A8%BF", ""); w.Code != 200 {
		t.Fatalf("force 带 reason 应放行: %d %s", w.Code, w.Body)
	}
}

// TestReportDuplicateFindingsFlagged 是 8.3 的回归：同一资产 + 同一漏洞类
// 出现两条 finding 时报告 409，并列出重复组（不替人判断是否真的同一个洞）。
func TestReportDuplicateFindingsFlagged(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	installTestPolicy(t)
	t.Setenv("ARTEX_FINDING_GATE", "off")
	fillReportFields(t, s, f.FindingID)

	taskID := findingTaskID(t, s, f.FindingID)
	ackHandshakeForTest(t, s, taskID)
	// 同任务再登记一条"同资产 + 同漏洞类"的 finding。
	var tid int64
	if err := s.m.pg.QueryRow(`SELECT id FROM tasks WHERE id::text=$1`, taskID).Scan(&tid); err != nil {
		t.Fatalf("查任务: %v", err)
	}
	var expID int64
	if err := s.m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, tid).Scan(&expID); err != nil {
		t.Fatalf("查探索: %v", err)
	}
	second, err := s.evidenceStore().Record(t.Context(), db.RecordFindingInput{
		TaskID: tid, ExplorationID: expID, Worker: "test",
		VulnClass: "TEST", Summary: "第二个同类型条目", Name: "Evidence API", Severity: "low",
	}, nil)
	if err != nil {
		t.Fatalf("登记第二条 finding: %v", err)
	}
	fillReportFields(t, s, second.FindingID)

	// 两条都挂同一资产，才构成"疑似同一个洞被登记两次"。
	if _, err := s.m.pg.Exec(`UPDATE findings SET asset_ids='[42]'::jsonb WHERE id IN ($1,$2)`, f.FindingID, second.FindingID); err != nil {
		t.Fatalf("挂资产: %v", err)
	}

	w := req("GET", "/api/report?task="+taskID, "")
	if w.Code != 409 {
		t.Fatalf("重复条目应 409，得到 %d %s", w.Code, w.Body)
	}
	var blocked struct {
		Duplicates []struct {
			VulnClass  string  `json:"vuln_class"`
			FindingIDs []int64 `json:"finding_ids"`
		} `json:"duplicates"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &blocked); err != nil {
		t.Fatalf("409 应结构化: %v / %s", err, w.Body)
	}
	if len(blocked.Duplicates) != 1 || len(blocked.Duplicates[0].FindingIDs) != 2 {
		t.Fatalf("应报出一组两条重复: %+v", blocked.Duplicates)
	}
}
