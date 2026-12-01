package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/hook"
	"github.com/br0ny4/artex-redev/policy"
)

// browserEngine 构造一个启用浏览器判定的在线引擎（browser-pentest 域包）。
func browserEngine(t *testing.T) *policy.Engine {
	t.Helper()
	cfg, err := policy.PackConfig("browser-pentest")
	if err != nil {
		t.Fatal(err)
	}
	lx, err := policy.PackLexicon("browser-pentest")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	eng := &policy.Engagement{
		ID:     "ENG-BROWSER",
		Client: "test",
		Window: policy.Window{
			StartsAt: now.Add(-time.Hour).Format(time.RFC3339),
			EndsAt:   now.Add(time.Hour).Format(time.RFC3339),
		},
		Scope: policy.EngScope{Domains: []string{"app.example.com"}},
		Accounts: []policy.Account{
			{ID: "ta-1", Username: "pentest_a"},
		},
	}
	e, err := policy.New(cfg, lx, eng, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func mcpEvent(tool string, args map[string]any) hook.Event {
	b, _ := json.Marshal(args)
	return hook.Event{Type: hook.PreToolUse, ToolName: tool, Input: b}
}

// 浏览器只读动作放行；脚本写痕迹、删除类点击、未知工具必须拦。
func TestBrowserPolicyThroughGuard(t *testing.T) {
	g := NewWithInterceptorAndPolicy(nil, browserEngine(t))

	res := g.preToolUse(context.Background(), mcpEvent("mcp__chrome-devtools__take_snapshot", map[string]any{}))
	if res.Decision == "block" {
		t.Fatalf("只读快照不应被拦：%q", res.Message)
	}

	res = g.preToolUse(context.Background(), mcpEvent("mcp__chrome-devtools__evaluate_script",
		map[string]any{"function": "fetch('/api/user/delete', {method:'POST'})"}))
	if res.Decision != "block" || !strings.Contains(res.Message, "ARTEX 平台管控") {
		t.Fatalf("脚本写痕迹应被拦，得到 decision=%q msg=%q", res.Decision, res.Message)
	}

	res = g.preToolUse(context.Background(), mcpEvent("mcp__chrome-devtools__click",
		map[string]any{"text": "确认注销"}))
	if res.Decision != "block" {
		t.Fatalf("删除/注销类点击应被拦：%q", res.Message)
	}

	res = g.preToolUse(context.Background(), mcpEvent("mcp__chrome-devtools__new_weird_tool", map[string]any{}))
	if res.Decision != "block" {
		t.Fatalf("未知浏览器工具应被拦（判不清按禁止）：%q", res.Message)
	}
}

// 非浏览器 MCP 工具（逆向、审计）不应被浏览器判定误伤。
func TestBrowserPolicyIgnoresNonBrowserMCP(t *testing.T) {
	g := NewWithInterceptorAndPolicy(nil, browserEngine(t))
	res := g.preToolUse(context.Background(), mcpEvent("mcp__radare2-mcp__list_functions", map[string]any{"path": "/tmp/a.bin"}))
	if res.Decision == "block" {
		t.Fatalf("逆向工具不是浏览器动作，不该被拦：%q", res.Message)
	}
}

// 未启用浏览器判定的域包：guard 直接放行（由 policy 层的 BrowserEnabled 决定）。
func TestBrowserPolicySkippedWhenPackDisabled(t *testing.T) {
	// 用离线包：没有 runtime.browser。
	cfg, err := policy.PackConfig("binary-re")
	if err != nil {
		t.Fatal(err)
	}
	lx, err := policy.PackLexicon("binary-re")
	if err != nil {
		t.Fatal(err)
	}
	e, err := policy.New(cfg, lx, &policy.Engagement{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	g := NewWithInterceptorAndPolicy(nil, e)
	res := g.preToolUse(context.Background(), mcpEvent("mcp__chrome-devtools__click", map[string]any{"text": "删除"}))
	if res.Decision == "block" {
		t.Fatalf("离线包未启用浏览器判定时不应由浏览器路径阻断：%q", res.Message)
	}
}
