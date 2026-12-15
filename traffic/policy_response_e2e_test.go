package traffic

// L3 响应侧端到端验收（规范 5.4 敏感命中即停 + 5.1 最小化）。
//
// 之前只有判定层用例（policy TestInspectResponse）证明"InspectResponse 会 hold"，
// 以及响应替换函数本体；缺一条**真实代理级**用例证明：
//  1) 响应回到客户端之前就被换掉（agent 看到的是平台说明，不是原文）；
//  2) 被换掉的原文没有落进流量索引（数据库里也不留——"不保存不传播"）。

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/br0ny4/artex-redev/policy"
)

// installLoopbackE2EPolicy 装一个"只允许打 127.0.0.1 的真实上游"的引擎。
//
// 正常策略把 127.0.0.0/8 当内网拒（横向预算 0）——测试要验证的是响应侧，
// 所以这里显式去掉内网/元数据 deny 段并把 127.0.0.1 写进授权 scope。
// 这是测试专用放宽，线上默认值不变。
func installLoopbackE2EPolicy(t *testing.T) {
	t.Helper()
	cfg, err := policy.PackConfig("web-pentest")
	if err != nil {
		t.Fatalf("load pack: %v", err)
	}
	cfg.Scope.InternalCIDRsDeny = nil
	cfg.Scope.MetadataDeny = nil
	lx, err := policy.PackLexicon("web-pentest")
	if err != nil {
		t.Fatalf("load lexicon: %v", err)
	}
	now := time.Now()
	eng := &policy.Engagement{
		ID: "E2E-L3-RESP", Client: "示例客户", Title: "L3 响应验收",
		Window: policy.Window{
			StartsAt: now.Add(-time.Hour).Format(time.RFC3339),
			EndsAt:   now.Add(time.Hour).Format(time.RFC3339),
		},
		Scope:      policy.EngScope{Domains: []string{"127.0.0.1"}},
		Compliance: policy.EngCompliance{SpecVersion: "2.5"},
	}
	e, err := policy.New(cfg, lx, eng, nil)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	policy.Install(e)
	t.Cleanup(func() { policy.Install(nil) })
}

func TestL3ProxyReplacesSensitiveResponseBeforeRecording(t *testing.T) {
	const secret = "AKIAIOSFODNN7EXAMPLE"
	const marker = "should-not-reach-agent"

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"aws_key":"`+secret+`","note":"`+marker+`"}`)
	}))
	defer upstream.Close()

	installLoopbackE2EPolicy(t)
	tr, err := Open(t.TempDir(), freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	if err := waitProxyUp(t, strings.TrimPrefix(tr.ProxyAddr(), "http://")); err != nil {
		t.Fatal(err)
	}

	resp, err := proxyClient(t, tr).Get(upstream.URL + "/api/config")
	if err != nil {
		t.Fatalf("代理请求失败: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want 200（请求本身合法，响应应经替换后仍以 200 返回）body=%s", resp.StatusCode, body)
	}
	if resp.Header.Get("X-ArtEx-Policy") == "" {
		t.Fatal("缺少 X-ArtEx-Policy：响应侧拦截也要标明是哪条规则")
	}
	txt := string(body)
	if !strings.Contains(txt, "响应已被截断") || !strings.Contains(txt, "敏感信息即停") {
		t.Fatalf("返回体应是平台截断说明，实际: %s", txt)
	}
	if strings.Contains(txt, secret) || strings.Contains(txt, marker) {
		t.Fatalf("原文泄露给了客户端: %s", txt)
	}

	// 流量索引里也不能留原文：replace 发生在 record 之前。
	var got string
	row := tr.DB().QueryRow(`SELECT b.resp_body FROM exchange_bodies b JOIN exchanges e ON e.id = b.id ORDER BY e.ts DESC LIMIT 1`)
	var blob []byte
	if err := row.Scan(&blob); err == nil {
		got = string(blob)
	}
	if strings.Contains(got, secret) {
		t.Fatalf("流量索引里仍保存了命中即停的原文（%q）——响应替换必须发生在落库之前", got)
	}
	if n, err := tr.Count(); err != nil || n == 0 {
		t.Fatalf("被替换的响应也应当有一条流量索引记录（只是内容已替换）: n=%d err=%v", n, err)
	}
}

// 对照组：干净响应必须原样通过——否则"响应侧永远替换"就成了另一种坏掉的代理。
func TestL3ProxyPassesCleanResponseThrough(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "hello from upstream")
	}))
	defer upstream.Close()

	installLoopbackE2EPolicy(t)
	tr, err := Open(t.TempDir(), freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	go func() { _ = tr.Start() }()
	if err := waitProxyUp(t, strings.TrimPrefix(tr.ProxyAddr(), "http://")); err != nil {
		t.Fatal(err)
	}
	resp, err := proxyClient(t, tr).Get(upstream.URL + "/hello")
	if err != nil {
		t.Fatalf("代理请求失败: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != "hello from upstream" {
		t.Fatalf("干净响应应原样返回：status=%d body=%q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-ArtEx-Policy") != "" {
		t.Fatalf("干净响应不应带管控标记: %s", resp.Header.Get("X-ArtEx-Policy"))
	}
}
