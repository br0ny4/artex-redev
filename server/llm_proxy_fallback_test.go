package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/br0ny4/artex-redev/db"
)

// TestLLMProxyOrDefault 守住「配置里代理留空 → 回落部署级 ARTEX_LLM_PROXY」。
// 这是默认 Docker 栈（L2 出网收口）里新建 LLM 配置能连通的前提：容器没有直连外网，
// 留空直连会得到 "dial tcp: lookup api.deepseek.com on 127.0.0.11:53: server misbehaving"。
func TestLLMProxyOrDefault(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROXY", "http://egress:3128")
	if got := egressProxyOrDefault(""); got != "http://egress:3128" {
		t.Fatalf("空代理应回落到 ARTEX_LLM_PROXY: %q", got)
	}
	if got := egressProxyOrDefault("  http://myproxy:8080  "); got != "http://myproxy:8080" {
		t.Fatalf("配置自己的代理优先（并去空白）: %q", got)
	}
	t.Setenv("ARTEX_LLM_PROXY", "  ")
	if got := egressProxyOrDefault(""); got != "" {
		t.Fatalf("没配 ARTEX_LLM_PROXY 时留空仍是直连: %q", got)
	}
}

// TestProfileConfigFallsBackToEnvProxy 端到端守住 DB profile → agent.Config 的代理转换：
//   - profile.Proxy 为空且设置了 ARTEX_LLM_PROXY → cfg.Proxy 取环境变量；
//   - profile.Proxy 非空 → 直接用 profile 的（用户显式覆盖）；
//   - 没有 ARTEX_LLM_PROXY → 留空仍是直连（宿主直接跑的老行为）。
func TestProfileConfigFallsBackToEnvProxy(t *testing.T) {
	f := newSideHTTPFixture(t)
	t.Setenv("ARTEX_LLM_PROXY", "http://egress:3128")
	id, err := f.m.pg.SaveProfile(&db.LLMProfile{
		Name: "env-proxy-fallback", Format: "anthropic", BaseURL: "https://api.deepseek.com/anthropic",
		APIKey: "test-only", Model: "deepseek-flash", Streaming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteProfile(id) })
	cfg, ok := f.s.loadProfileConfig(id)
	if !ok {
		t.Fatal("profile unavailable")
	}
	if cfg.Proxy != "http://egress:3128" {
		t.Fatalf("留空代理应回落到 ARTEX_LLM_PROXY，got %q", cfg.Proxy)
	}

	own, err := f.m.pg.SaveProfile(&db.LLMProfile{
		Name: "explicit-proxy", Format: "anthropic", BaseURL: "https://api.deepseek.com/anthropic",
		APIKey: "test-only", Model: "deepseek-flash", Streaming: true, Proxy: "http://own-proxy:7890",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.m.pg.DeleteProfile(own) })
	cfgOwn, ok := f.s.loadProfileConfig(own)
	if !ok || cfgOwn.Proxy != "http://own-proxy:7890" {
		t.Fatalf("profile 自己的代理应优先: %+v ok=%v", cfgOwn.Proxy, ok)
	}

	t.Setenv("ARTEX_LLM_PROXY", "")
	cfgDirect, ok := f.s.loadProfileConfig(id)
	if !ok || cfgDirect.Proxy != "" {
		t.Fatalf("没有 ARTEX_LLM_PROXY 时留空应为直连: %q ok=%v", cfgDirect.Proxy, ok)
	}
}

// TestLLMPresetsEndpointReportsProxyDefault 界面靠这个值把「留空=用部署默认出口」的提示
// 显示成真实的代理地址（而不是猜 egress:3128）。
func TestLLMPresetsEndpointReportsProxyDefault(t *testing.T) {
	t.Setenv("ARTEX_LLM_PROXY", "http://egress:3128")
	req := httptest.NewRequest(http.MethodGet, "/api/llm/presets", nil)
	rec := httptest.NewRecorder()
	(&Server{}).llmPresetList(rec, req)
	var body struct {
		ProxyDefault string `json:"proxy_default"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.ProxyDefault != "http://egress:3128" {
		t.Fatalf("proxy_default = %q", body.ProxyDefault)
	}
}

// TestWebSearchProxyFallsBackToEnvProxy 联网搜索的「独立出口代理」留空同理回落：
// 默认 Docker 栈里搜索端点（ddgs/brave/tavily）也要出网。空字段不再等于直连。
func TestWebSearchProxyFallsBackToEnvProxy(t *testing.T) {
	f := newSideHTTPFixture(t)
	t.Setenv("ARTEX_LLM_PROXY", "http://egress:3128")
	wasOn, wasBackend, wasBrave, wasTavily, wasProxy := f.m.WebSearch()
	t.Cleanup(func() {
		_ = f.m.SetWebSearch(wasOn, wasBackend, &wasBrave, &wasTavily, &wasProxy)
	})
	empty := ""
	if err := f.m.SetWebSearch(true, "ddgs", nil, nil, &empty); err != nil {
		t.Fatal(err)
	}
	o := f.m.WebSearchOpts()
	if !o.Enabled {
		t.Fatal("web search should be enabled for ddgs without a key")
	}
	if o.Proxy != "http://egress:3128" {
		t.Fatalf("空搜索代理应回落到 ARTEX_LLM_PROXY，got %q", o.Proxy)
	}
	own := "http://search-proxy:3128"
	if err := f.m.SetWebSearch(true, "ddgs", nil, nil, &own); err != nil {
		t.Fatal(err)
	}
	if got := f.m.WebSearchOpts().Proxy; got != "http://search-proxy:3128" {
		t.Fatalf("显式搜索代理应优先，got %q", got)
	}
}
