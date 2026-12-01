package server

import (
	"encoding/json"
	"testing"

	"github.com/br0ny4/artex-redev/policy"
)

// 仪表盘的"预算余量"要有真实来源：判定链里 Reserve 过的计数必须能读出来。
func TestPolicyBudgetEndpoint(t *testing.T) {
	_, _, request := trafficEvidenceServer(t)
	eng := installTestPolicy(t)

	// 同一任务两个 host 各记一次（跨 host 累加）。
	// 直接记计数器而不是走 DecideRequest：后者会做 DNS 归属判定，测试环境不该依赖网络。
	for _, host := range []string{"h1", "h2"} {
		if ok, _, _ := eng.Budget().Reserve(policy.BudgetKey{Engagement: "ENG-E2E", Task: "task-budget", Host: host}, "total_requests_per_task", 1); !ok {
			t.Fatal("预算预占失败（额度应够）")
		}
	}

	w := request("GET", "/api/policy/budget", "")
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var resp struct {
		Enabled bool             `json:"enabled"`
		Tasks   []map[string]any `json:"tasks"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.Enabled {
		t.Fatal("装了引擎后 enabled 应为 true")
	}
	var found map[string]any
	for _, task := range resp.Tasks {
		if task["task_id"] == "task-budget" {
			found = task
		}
	}
	if found == nil {
		t.Fatalf("任务 list 里没有 task-budget：%v", resp.Tasks)
	}
	lines, _ := found["lines"].([]any)
	var reqLine map[string]any
	for _, raw := range lines {
		line, _ := raw.(map[string]any)
		if line["name"] == "total_requests_per_task" {
			reqLine = line
		}
	}
	if reqLine == nil {
		t.Fatalf("缺少 total_requests_per_task：%v", lines)
	}
	used, _ := reqLine["used"].(float64)
	if used < 2 {
		t.Fatalf("used=%v want >=2（两个 host 各一次）", reqLine["used"])
	}
	lim, _ := reqLine["limit"].(float64)
	if lim <= 0 {
		t.Fatalf("limit=%v 应有上限", reqLine["limit"])
	}
	if rem, _ := reqLine["remaining"].(float64); rem >= lim {
		t.Fatalf("remaining=%v 应小于 limit=%v", rem, lim)
	}
}
