package detecteval

import (
	"strings"
	"testing"
)

const sampleRule = `
title: Metadata 端点被 curl 访问
id: 00000000-0000-0000-0000-000000000001
level: high
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    process.name: curl
    command_line|contains: 169.254.169.254
  filter:
    user: www-data
  condition: selection and not filter
`

func mustRule(t *testing.T, yaml string) *Rule {
	t.Helper()
	r, err := ParseRule([]byte(yaml))
	if err != nil {
		t.Fatalf("ParseRule: %v", err)
	}
	return r
}

func TestEvalSelectionAndFilter(t *testing.T) {
	r := mustRule(t, sampleRule)
	if r.Title == "" || r.Logsource.Category != "process_creation" {
		t.Fatalf("规则元数据未解析：%+v", r)
	}
	logs, err := ParseJSONL([]byte(`
{"process":{"name":"curl"},"command_line":"curl http://169.254.169.254/latest/meta-data/","user":"root"}
{"process":{"name":"curl"},"command_line":"curl http://169.254.169.254/latest/meta-data/","user":"www-data"}
{"process":{"name":"wget"},"command_line":"wget http://example.com","user":"root"}

{"process.name":"curl","command_line":"curl 169.254.169.254","user":"deploy"}
`))
	if err != nil {
		t.Fatalf("ParseJSONL: %v", err)
	}
	if len(logs) != 4 {
		t.Fatalf("logs=%d want 4（空行应忽略）", len(logs))
	}
	res, err := r.Eval(logs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Total != 4 || res.Matched != 2 {
		t.Fatalf("total=%d matched=%d want 4/2", res.Total, res.Matched)
	}
	// 第 2 行被 filter 排除；第 4 条事件（空行忽略）用扁平带点键名也能读到。
	if res.Matches[0].Line != 1 || res.Matches[1].Line != 4 {
		t.Fatalf("命中行号 = %d,%d want 1,4", res.Matches[0].Line, res.Matches[1].Line)
	}
}

func TestEvalQuantifiersAndModifiers(t *testing.T) {
	rule := `
title: 多条选择器，1 of 任一
detection:
  selection_a:
    process.command_line|startswith: "powershell"
  selection_b:
    process.command_line|endswith: ".ps1"
  selection_c:
    process.command_line|re: "(?i)encodedcommand"
  selection_d:
    tags|all: [exec, encoded]
  filter_cmdline:
    user|contains: "svc-"
  condition: 1 of selection_* and not filter_cmdline
`
	r := mustRule(t, rule)
	logs, _ := ParseJSONL([]byte(`
{"process":{"command_line":"powershell -c whoami"},"user":"alice"}
{"process":{"command_line":"pwsh /tmp/a.ps1"},"user":"alice"}
{"process":{"command_line":"cmd /c x"},"user":"svc-backup"}
{"process":{"command_line":"foo"},"tags":["exec","encoded"],"user":"bob"}
{"process":{"command_line":"powershell -e"},"user":"svc-run"}
`))
	res, err := r.Eval(logs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Matched != 3 {
		t.Fatalf("matched=%d want 3（行 1/2/4；5 被 filter 排除；3 不匹配任何 selection）", res.Matched)
	}
	lines := []int{}
	for _, m := range res.Matches {
		lines = append(lines, m.Line)
	}
	if lines[0] != 1 || lines[1] != 2 || lines[2] != 4 {
		t.Fatalf("命中行=%v want [1 2 4]", lines)
	}
}

func TestEvalAllOfThemAndOrParens(t *testing.T) {
	rule := `
title: all of them / 括号
detection:
  selection:
    event.action: login
  selection_deny:
    outcome: failure
  selection_sudo:
    user: root
  condition: all of selection* or (selection and not selection_deny)
`
	r := mustRule(t, rule)
	logs, _ := ParseJSONL([]byte(`
{"event":{"action":"login"},"outcome":"failure","user":"bob"}
{"event":{"action":"login"},"outcome":"success","user":"bob"}
{"event":{"action":"login"},"outcome":"failure","user":"root"}
{"event":{"action":"x"},"outcome":"y","user":"z"}
`))
	res, err := r.Eval(logs)
	if err != nil {
		t.Fatal(err)
	}
	if res.Matched != 2 {
		if res.Matches[0].Line != 2 || res.Matches[1].Line != 3 {
			t.Fatalf("命中行=%d,%d want 2,3", res.Matches[0].Line, res.Matches[1].Line)
		}
		t.Fatalf("matched=%d want 2（行 2：成功登录；行 3：all selection* 命中）", res.Matched)
	}
}

func TestParseRuleErrors(t *testing.T) {
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"missing title", "detection:\n  selection:\n    a: 1\ncondition: selection\n", "title"},
		{"missing detection", "title: x\ncondition: selection\n", "detection"},
		{"missing condition", "title: x\ndetection:\n  selection:\n    a: 1\n", "condition"},
		{"unknown selector", "title: x\ndetection:\n  selection:\n    a: 1\ncondition: selection_nope\n", "不存在的选择器"},
		{"unknown modifier", "title: x\ndetection:\n  selection:\n    a|fuzzy: 1\ncondition: selection\n", "修饰符"},
		{"bad quantifier", "title: x\ndetection:\n  selection:\n    a: 1\ncondition: 1 of nothing*\n", "不存在"},
		{"dangling and", "title: x\ndetection:\n  selection:\n    a: 1\ncondition: selection and\n", "不完整"},
		{"unbalanced paren", "title: x\ndetection:\n  selection:\n    a: 1\ncondition: (selection\n", "括号"},
		{"nested value", "title: x\ndetection:\n  selection:\n    a:\n      b: 1\ncondition: selection\n", "嵌套结构"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseRule([]byte(c.yaml))
			if err == nil {
				t.Fatalf("应当报错（%s）", c.want)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("错误信息 %q 未包含 %q", err.Error(), c.want)
			}
		})
	}
}

func TestParseRuleAcceptsTopLevelCondition(t *testing.T) {
	r := mustRule(t, "title: top-level condition\ndetection:\n  selection:\n    a: 1\ncondition: selection\n")
	if r.Condition != "selection" {
		t.Fatalf("condition=%q", r.Condition)
	}
	if _, err := r.Eval([]map[string]any{{"a": 1}}); err != nil {
		t.Fatal(err)
	}
}

func TestParseJSONLErrors(t *testing.T) {
	if _, err := ParseJSONL([]byte("{\"a\":1}\nnot-json\n")); err == nil || !strings.Contains(err.Error(), "第 2 行") {
		t.Fatalf("应报出第 2 行非法，得到 %v", err)
	}
	if _, err := ParseJSONL([]byte("[1,2]\n")); err == nil {
		t.Fatal("数组行不是对象，应报错")
	}
	var bad *Rule
	if _, err := bad.Eval(nil); err == nil {
		t.Fatal("未解析的规则不应能回放")
	}
}
