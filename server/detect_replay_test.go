package server

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/br0ny4/artex-redev/policy"
)

// installDetectReplayPolicy 按 blue-detect 域包安装一份授权上下文，
// local_paths 指向调用方给的 evidence 根目录（回放只能读这个目录）。
func installDetectReplayPolicy(t *testing.T, root string) {
	t.Helper()
	now := time.Now()
	ctx := fmt.Sprintf(`engagement:
  id: ENG-DETECT
  client: detect-client
  title: detect-replay-test
  pack: blue-detect
  authorization_doc_sha256: %s
  window:
    starts_at: "%s"
    ends_at: "%s"
scope:
  local_paths: [%q]
test_accounts: []
report:
  channel: https://soc.example.com/report/ENG-DETECT
artifacts:
  dir: %s
compliance:
  spec_version: "2.5"
`, policy.SHA256Hex([]byte("detection-auth")), now.Add(-time.Hour).Format(time.RFC3339),
		now.Add(time.Hour).Format(time.RFC3339), root, t.TempDir())
	path := filepath.Join(t.TempDir(), "engagement.yaml")
	if err := os.WriteFile(path, []byte(ctx), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := policy.InstallFromFile(path); err != nil {
		t.Fatalf("安装 blue-detect 授权上下文失败: %v", err)
	}
	t.Cleanup(func() { policy.Install(nil) })
}

const detectTestRule = `
title: 元数据地址被 curl 访问
id: detect-test-1
level: high
logsource: {category: process_creation, product: linux}
detection:
  selection:
    process.name: curl
    command_line|contains: 169.254.169.254
  filter:
    user: www-data
  condition: selection and not filter
`

func postDetectReplay(t *testing.T, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", "/api/detect/replay", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s := &Server{}
	s.replayDetectionRule(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestDetectReplayMatchesWithLineNumbers(t *testing.T) {
	root := t.TempDir()
	logPath := filepath.Join(root, "auth.jsonl")
	logs := `{"process":{"name":"curl"},"command_line":"curl 169.254.169.254/latest","user":"root"}
{"process":{"name":"curl"},"command_line":"curl 169.254.169.254/latest","user":"www-data"}
{"process":{"name":"wget"},"command_line":"wget example.com","user":"root"}
{"process":{"name":"curl"},"command_line":"curl 169.254.169.254/latest","user":"deploy"}
`
	if err := os.WriteFile(logPath, []byte(logs), 0o600); err != nil {
		t.Fatal(err)
	}
	installDetectReplayPolicy(t, root)

	body, _ := json.Marshal(map[string]any{"rule": detectTestRule, "log_path": "auth.jsonl"})
	code, out := postDetectReplay(t, string(body))
	if code != 200 {
		t.Fatalf("code=%d body=%v", code, out)
	}
	if out["total"].(float64) != 4 || out["matched"].(float64) != 2 {
		t.Fatalf("total/matched 不对：%v", out)
	}
	ms := out["matches"].([]any)
	first := ms[0].(map[string]any)
	second := ms[1].(map[string]any)
	if first["line"].(float64) != 1 || second["line"].(float64) != 4 {
		t.Fatalf("命中行号=%v,%v want 1,4", first["line"], second["line"])
	}
	rule := out["rule"].(map[string]any)
	if rule["title"] != "元数据地址被 curl 访问" || rule["condition"] != "selection and not filter" {
		t.Fatalf("rule 回显不对：%v", rule)
	}
	// max_matches 截断：只回 1 条但 matched 仍是 2。
	body2, _ := json.Marshal(map[string]any{"rule": detectTestRule, "log_path": logPath, "max_matches": 1})
	code, out = postDetectReplay(t, string(body2))
	if code != 200 || len(out["matches"].([]any)) != 1 || out["matches_truncated"] != true || out["matched"].(float64) != 2 {
		t.Fatalf("max_matches 截断行为不对：code=%d %v", code, out)
	}
}

func TestDetectReplayRejectsPathOutsideScope(t *testing.T) {
	root := t.TempDir()
	installDetectReplayPolicy(t, root)
	outside := filepath.Join(t.TempDir(), "secret.jsonl")
	if err := os.WriteFile(outside, []byte(`{"a":1}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"rule": detectTestRule, "log_path": outside})
	code, out := postDetectReplay(t, string(body))
	if code != 403 || !strings.Contains(fmt.Sprint(out["error"]), "scope.local_paths") {
		t.Fatalf("越界路径应 403，得到 code=%d %v", code, out)
	}
	// 相对路径 `../` 逃逸同样要拦。
	body2, _ := json.Marshal(map[string]any{"rule": detectTestRule, "log_path": "../secret.jsonl"})
	code, out = postDetectReplay(t, string(body2))
	if code != 403 {
		t.Fatalf("相对路径逃逸应 403，得到 code=%d %v", code, out)
	}
}

func TestDetectReplayRuleAndLogErrors(t *testing.T) {
	root := t.TempDir()
	badLog := filepath.Join(root, "bad.jsonl")
	if err := os.WriteFile(badLog, []byte("{\"a\":1}\nnot json\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	goodLog := filepath.Join(root, "good.jsonl")
	if err := os.WriteFile(goodLog, []byte("{\"a\":1}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	installDetectReplayPolicy(t, root)

	// 规则错误：未知选择器 → 400 且带原因。
	body, _ := json.Marshal(map[string]any{"rule": "title: x\ndetection:\n  selection:\n    a: 1\n  condition: nope\n", "log_path": goodLog})
	code, out := postDetectReplay(t, string(body))
	if code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "规则解析失败") {
		t.Fatalf("坏规则应 400：code=%d %v", code, out)
	}
	// 日志行不是 JSON：400 且指出行号。
	body, _ = json.Marshal(map[string]any{"rule": detectTestRule, "log_path": badLog})
	code, out = postDetectReplay(t, string(body))
	if code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "第 2 行") {
		t.Fatalf("坏日志应 400 且报行号：code=%d %v", code, out)
	}
	// 缺字段。
	code, out = postDetectReplay(t, `{"log_path":"good.jsonl"}`)
	if code != 400 || !strings.Contains(fmt.Sprint(out["error"]), "rule") {
		t.Fatalf("缺 rule 应 400：code=%d %v", code, out)
	}
	// 未启用规范执行层：不能变成任意文件读取入口。
	policy.Install(nil)
	body, _ = json.Marshal(map[string]any{"rule": detectTestRule, "log_path": goodLog})
	code, out = postDetectReplay(t, string(body))
	if code != 409 || !strings.Contains(fmt.Sprint(out["error"]), "scope.local_paths") {
		t.Fatalf("未启用策略应 409：code=%d %v", code, out)
	}
}
