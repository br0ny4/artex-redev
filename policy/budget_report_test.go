package policy

import (
	"context"
	"testing"
)

func TestBudgetReportAggregatesHosts(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	// 两个 host 各发 3 次请求：报表应跨 host 累加，剩余 = 上限 - 6。
	for _, host := range []string{"app.example.com", "api.example.com"} {
		for i := 0; i < 3; i++ {
			if d := e.DecideRequest(context.Background(), "42", req("GET", host, "/x")); d.Action != ActionAllow {
				t.Fatalf("请求应放行，得到 %v(%s)", d.Action, d.Reason)
			}
		}
	}
	lines := e.BudgetReport("42")
	if len(lines) == 0 {
		t.Fatal("报表不该为空")
	}
	var found *BudgetLine
	for i := range lines {
		if lines[i].Name == "total_requests_per_task" {
			found = &lines[i]
		}
	}
	if found == nil {
		t.Fatal("报表缺少 total_requests_per_task")
	}
	if found.Used != 6 {
		t.Fatalf("跨 host 累加后 used=%v want 6", found.Used)
	}
	if found.Limit <= 0 || found.Remaining != found.Limit-6 {
		t.Fatalf("limit=%v remaining=%v（应为上限-6）", found.Limit, found.Remaining)
	}
	if found.Label == "" || found.Unit == "" {
		t.Fatalf("label/unit 不能为空：%+v", found)
	}
	// 没出现过的任务：用量全 0，但上限照旧展示（值班要知道"这个任务还能用多少"）。
	for _, line := range e.BudgetReport("999") {
		if line.Used != 0 {
			t.Fatalf("未使用过的任务不该有用量：%+v", line)
		}
	}
}

func TestBudgetTasksSortedAndUnattributedLast(t *testing.T) {
	e := newTestEngine(t, testEngagement(t))
	e.DecideRequest(context.Background(), "b", req("GET", "app.example.com", "/1"))
	e.DecideRequest(context.Background(), "", req("GET", "app.example.com", "/2"))
	e.DecideRequest(context.Background(), "a", req("GET", "app.example.com", "/3"))
	tasks := e.BudgetTasks()
	if len(tasks) != 3 || tasks[0] != "a" || tasks[1] != "b" || tasks[2] != "" {
		t.Fatalf("任务键排序不符：%q（期望 a,b,空）", tasks)
	}
}
