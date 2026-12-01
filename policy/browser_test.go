package policy

import (
	"testing"
)

// 浏览器动作分类：只读/写/脚本/未知。未知必须判 unknown（fail-closed）。
func TestBrowserToolKind(t *testing.T) {
	cases := map[string]string{
		"mcp__chrome-devtools__take_snapshot":         BrowserRead,
		"mcp__chrome-devtools__list_network_requests": BrowserRead,
		"mcp__chrome-devtools__navigate_page":         BrowserRead,
		"mcp__playwright__browser_take_screenshot":    BrowserRead,
		"mcp__chrome-devtools__click":                 BrowserWrite,
		"mcp__chrome-devtools__fill":                  BrowserWrite,
		"mcp__chrome-devtools__press_key":             BrowserWrite,
		"mcp__playwright__browser_type":               BrowserWrite,
		"mcp__chrome-devtools__evaluate_script":       BrowserScript,
		"mcp__playwright__browser_run_code":           BrowserScript,
		"mcp__chrome-devtools__totally_new_tool":      BrowserUnknown,
		"mcp__some-server__delete_everything":         BrowserUnknown, // 未知动词 → 先拒，登记后再放行
	}
	for tool, want := range cases {
		if got := BrowserToolKind(tool); got != want {
			t.Errorf("BrowserToolKind(%q)=%q want %q", tool, got, want)
		}
	}
}

// 未启用浏览器判定的域包：浏览器动作一律拒（判不清按禁止处理）。
func TestBrowserPolicyDisabledByDefault(t *testing.T) {
	// binary-re 是离线域包，没有 runtime.browser（默认关闭）。
	cfg, err := PackConfig("binary-re")
	if err != nil {
		t.Fatal(err)
	}
	lx, err := PackLexicon("binary-re")
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg, lx, testEngagement(t), NewNetResolver(0))
	if err != nil {
		t.Fatal(err)
	}
	if e.BrowserEnabled() {
		t.Fatal("默认配置不应启用浏览器判定")
	}
	d := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__take_snapshot"})
	if d.Action != ActionDeny || d.Rule != "R6_browser_disabled" {
		t.Fatalf("未启用时应拒，得到 %v(%s)", d.Action, d.Rule)
	}
}

func browserEngine(t *testing.T, accounts []Account) *Engine {
	t.Helper()
	cfg, err := PackConfig("browser-pentest")
	if err != nil {
		t.Fatal(err)
	}
	lx, err := PackLexicon("browser-pentest")
	if err != nil {
		t.Fatal(err)
	}
	eng := testEngagement(t)
	eng.Accounts = accounts
	eng.Scope = EngScope{Domains: []string{"app.example.com"}, Exclude: []string{"blocked.example.com"}}
	e, err := New(cfg, lx, eng, NewNetResolver(0))
	if err != nil {
		t.Fatal(err)
	}
	if !e.BrowserEnabled() {
		t.Fatal("browser-pentest 域包应启用浏览器判定")
	}
	return e
}

// 只读动作：导航目标按 scope 判；file:/data: 一律不允许。
func TestBrowserReadTargetScope(t *testing.T) {
	e := browserEngine(t, testEngagement(t).Accounts)
	allow := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__navigate_page", URL: "https://app.example.com/login"})
	if allow.Action != ActionAllow {
		t.Fatalf("授权范围内导航应放行，得到 %v(%s)", allow.Action, allow.Reason)
	}
	deny := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__navigate_page", URL: "https://blocked.example.com/"})
	if deny.Action != ActionDeny || deny.Rule != "R1_scope" {
		t.Fatalf("显式排除的域名应拒，得到 %v(%s)", deny.Action, deny.Rule)
	}
	local := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__navigate_page", URL: "file:///etc/passwd"})
	if local.Action != ActionDeny || local.Rule != "R6_browser_scheme" {
		t.Fatalf("file: 必须拒，得到 %v(%s)", local.Action, local.Rule)
	}
	snapshot := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__take_snapshot"})
	if snapshot.Action != ActionAllow {
		t.Fatalf("快照无目标 URL 应放行，得到 %v(%s)", snapshot.Action, snapshot.Reason)
	}
}

// 页面脚本：只读取证写法放行，出现写痕迹即拒。
func TestBrowserScriptReadOnly(t *testing.T) {
	e := browserEngine(t, testEngagement(t).Accounts)
	ok := e.CheckBrowserAction("t", BrowserAction{
		Tool: "mcp__chrome-devtools__evaluate_script",
		Code: "console.log(document.domain)",
	})
	if ok.Action != ActionAllow {
		t.Fatalf("console.log 只读脚本应放行，得到 %v(%s)", ok.Action, ok.Reason)
	}
	bad := e.CheckBrowserAction("t", BrowserAction{
		Tool: "mcp__chrome-devtools__evaluate_script",
		Code: "fetch('/api/user/delete', {method:'POST'})",
	})
	if bad.Action != ActionDeny || bad.Rule != "R6_browser_eval_write" {
		t.Fatalf("写痕迹脚本应拒，得到 %v(%s)", bad.Action, bad.Rule)
	}
}

// 写动作：没有测试账号 → 拒；有账号但页面文案是删除/支付 → 拒；普通提交 → 放行。
func TestBrowserWriteRules(t *testing.T) {
	noAcc := browserEngine(t, nil)
	if d := noAcc.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__click", Text: "提交"}); d.Action != ActionDeny || d.Rule != "R5_not_test_account" {
		t.Fatalf("没有测试账号时写动作应拒，得到 %v(%s)", d.Action, d.Rule)
	}

	e := browserEngine(t, testEngagement(t).Accounts)
	del := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__click", Text: "删除账号"})
	if del.Action != ActionDeny || del.Rule != "R1_destructive" {
		t.Fatalf("删除类文案应拒，得到 %v(%s)", del.Action, del.Rule)
	}
	pay := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__click", Text: "立即支付"})
	if pay.Action != ActionDeny {
		t.Fatalf("资金类文案应拒，得到 %v(%s)", pay.Action, pay.Reason)
	}
	normal := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__fill", Text: "用户名输入框"})
	if normal.Action != ActionAllow {
		t.Fatalf("普通填写应放行，得到 %v(%s)", normal.Action, normal.Reason)
	}
}

// 未知浏览器工具：拒（新工具先登记，不允许没判过就放行）。
func TestBrowserUnknownToolDenied(t *testing.T) {
	e := browserEngine(t, testEngagement(t).Accounts)
	d := e.CheckBrowserAction("t", BrowserAction{Tool: "mcp__chrome-devtools__weird_new_action"})
	if d.Action != ActionDeny || d.Rule != "R6_browser_unknown" {
		t.Fatalf("未知工具应拒，得到 %v(%s)", d.Action, d.Rule)
	}
}
