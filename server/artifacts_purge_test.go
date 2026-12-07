package server

// 规范 8.4：报告后清理产物。
//
// 这组用例守四件事：dry_run 不删东西、真实清理必须带 confirm、保留期内的产物不动、
// 危险目录（平台工作目录）直接拒绝；另外守住"报告会提醒还欠一次清理"。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/br0ny4/artex-redev/policy"
)

// installTestPolicyWithArtifacts 在最小授权上下文上追加 artifacts 段：
// 产物目录、purge_after_report、保留期。
func installTestPolicyWithArtifacts(t *testing.T, dir string, graceDays int) *policy.Engine {
	t.Helper()
	now := time.Now()
	ctx := fmt.Sprintf(`engagement:
  id: ENG-PURGE
  client: purge-client
  title: purge
  authorization_doc_sha256: %s
  window:
    starts_at: "%s"
    ends_at: "%s"
scope:
  domains: [example.com]
test_accounts:
  - id: ta-1
    username: pentest_a
    bound_contact:
      phone: "+8613800000000"
report:
  channel: https://src.example.com/report/ENG-PURGE
artifacts:
  dir: %s
  purge_after_report: true
  purge_grace_days: %d
compliance:
  spec_version: "2.5"
`,
		policy.SHA256Hex([]byte("authorization-doc")),
		now.Add(-time.Hour).Format(time.RFC3339),
		now.Add(time.Hour).Format(time.RFC3339),
		dir, graceDays,
	)
	path := filepath.Join(t.TempDir(), "engagement.yaml")
	if err := os.WriteFile(path, []byte(ctx), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := policy.InstallFromFile(path)
	if err != nil {
		t.Fatalf("安装授权上下文: %v", err)
	}
	t.Cleanup(func() { policy.Install(nil) })
	return eng
}

// agedFile 造一个"老文件"，用来跨过保留期。
func agedFile(t *testing.T, path string, age time.Duration) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("artifact"), 0o600); err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Add(-age)
	if err := os.Chtimes(path, ts, ts); err != nil {
		t.Fatal(err)
	}
}

func TestArtifactsPurgeRequiresConfirmAndRespectsGrace(t *testing.T) {
	_, _, req := trafficEvidenceServer(t)
	dir := filepath.Join(t.TempDir(), "engagement-artifacts")
	installTestPolicyWithArtifacts(t, dir, 2)

	old := filepath.Join(dir, "old.txt")
	nested := filepath.Join(dir, "sub", "old2.txt")
	fresh := filepath.Join(dir, "fresh.txt")
	agedFile(t, old, 5*24*time.Hour)
	agedFile(t, nested, 5*24*time.Hour)
	agedFile(t, fresh, time.Minute)

	// 1) dry_run 只预览，不删。
	w := req("POST", "/api/policy/artifacts/purge", `{"dry_run":true}`)
	if w.Code != 200 {
		t.Fatalf("dry_run 应 200: %d %s", w.Code, w.Body)
	}
	body := w.Body.String()
	for _, want := range []string{"old.txt", "old2.txt"} {
		if !strings.Contains(body, want) {
			t.Fatalf("dry_run 应列出 %s: %s", want, body)
		}
	}
	if strings.Contains(body, "fresh.txt") {
		t.Fatalf("保留期内的文件不应出现在清理清单: %s", body)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("dry_run 不应删除文件: %v", err)
	}

	// 2) 真实清理必须带 confirm。
	if w := req("POST", "/api/policy/artifacts/purge", `{}`); w.Code != 400 {
		t.Fatalf("无 confirm 应 400: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(old); err != nil {
		t.Fatalf("拒绝执行时不应删除文件: %v", err)
	}

	// 3) confirm 后删过期文件、保留新文件。
	w = req("POST", "/api/policy/artifacts/purge", `{"confirm":"PURGE"}`)
	if w.Code != 200 {
		t.Fatalf("confirm 后应 200: %d %s", w.Code, w.Body)
	}
	for _, p := range []string{old, nested} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s 应被清理: %v", p, err)
		}
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Fatalf("保留期内的 fresh.txt 不应被删: %v", err)
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		t.Fatalf("产物根目录本身不应被删: %v", err)
	}
}

func TestArtifactsPurgeRefusesPlatformWorkdir(t *testing.T) {
	_, _, req := trafficEvidenceServer(t)
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	installTestPolicyWithArtifacts(t, cwd, 0)

	w := req("POST", "/api/policy/artifacts/purge", `{"confirm":"PURGE"}`)
	if w.Code != 400 {
		t.Fatalf("平台工作目录必须拒绝: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "工作目录") {
		t.Fatalf("拒绝原因应说明是平台工作目录: %s", w.Body)
	}
}

func TestReportMentionsPurgePending(t *testing.T) {
	s, f, req := trafficEvidenceServer(t)
	dir := filepath.Join(t.TempDir(), "artifacts")
	installTestPolicyWithArtifacts(t, dir, 0)
	t.Setenv("ARTEX_FINDING_GATE", "off")
	fillReportFields(t, s, f.FindingID)

	taskID := findingTaskID(t, s, f.FindingID)
	ackHandshakeForTest(t, s, taskID)
	w := req("GET", "/api/report?task="+taskID, "")
	if w.Code != 200 {
		t.Fatalf("报告应 200: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Body.String(), "规范 8.4") || !strings.Contains(w.Body.String(), "artifacts/purge") {
		t.Fatalf("报告应提醒还欠一次产物清理: %s", w.Body)
	}
}
