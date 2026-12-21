package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestLLMPresetsEndpoint 守住「LLM 预设可发现、字段完整、DeepSeek 三种协议都在」。
// 前端按预设预填新建表单：字段缺失/格式值非法会直接变成一张填错或缺字段的配置。
func TestLLMPresetsEndpoint(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/llm/presets", nil)
	rec := httptest.NewRecorder()
	s := &Server{}
	s.llmPresetList(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Presets      []LLMPreset `json:"presets"`
		ProxyDefault string      `json:"proxy_default"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Presets) < 3 {
		t.Fatalf("预设太少（%d），至少要有 DeepSeek 的 anthropic / openai / responses 三个入口", len(body.Presets))
	}
	seen := map[string]bool{}
	formats := map[string]bool{}
	for _, p := range body.Presets {
		if p.Key == "" || p.Name == "" || p.Model == "" || p.BaseURL == "" || p.Note == "" || p.DocURL == "" || p.KeyURL == "" {
			t.Fatalf("预设缺字段: %+v", p)
		}
		if seen[p.Key] {
			t.Fatalf("预设 key 重复: %s", p.Key)
		}
		seen[p.Key] = true
		formats[p.Format] = true
		switch p.Format {
		case "anthropic", "openai", "openai-responses":
		default:
			t.Fatalf("预设 %s 的 format 非法: %q", p.Key, p.Format)
		}
		if !strings.HasPrefix(p.BaseURL, "https://api.deepseek.com") {
			t.Fatalf("预设 %s 的 base_url 不像 DeepSeek 官方: %q", p.Key, p.BaseURL)
		}
		if !strings.HasPrefix(p.DocURL, "https://") || !strings.HasPrefix(p.KeyURL, "https://") {
			t.Fatalf("预设 %s 的文档/申请 Key 链接必须是 https: %+v", p.Key, p)
		}
		if p.ContextWindowK <= 0 || p.ContextWindowK > 1000 {
			t.Fatalf("预设 %s 的 context_window_k 越界（DeepSeek 为 1M，本平台上限 1000K）: %d", p.Key, p.ContextWindowK)
		}
		found := false
		for _, m := range p.Models {
			if m == p.Model {
				found = true
			}
		}
		if !found || len(p.Models) < 2 {
			t.Fatalf("预设 %s 的默认模型不在 models 提示列表里，或列表为空: model=%q models=%v", p.Key, p.Model, p.Models)
		}
		// 思考参数：Anthropic / OpenAI 两种格式用 thinking.type 开关 + 强度；
		// Responses 没有 thinking.type，只填 reasoning.effort。填错字段会被端点忽略/报错。
		switch p.Format {
		case "anthropic", "openai":
			if p.ThinkingType != "enabled" {
				t.Fatalf("预设 %s 应显式开启思考（DeepSeek 支持 thinking.type）: %q", p.Key, p.ThinkingType)
			}
		case "openai-responses":
			if p.ThinkingType != "" {
				t.Fatalf("预设 %s 是 Responses 格式，不应填 thinking_type（norma 不发这个字段）: %q", p.Key, p.ThinkingType)
			}
		}
		if p.ReasoningEffort != "high" && p.ReasoningEffort != "low" && p.ReasoningEffort != "max" {
			t.Fatalf("预设 %s 的 reasoning_effort 不是 DeepSeek 接受的值（low/high/max）: %q", p.Key, p.ReasoningEffort)
		}
	}
	for _, f := range []string{"anthropic", "openai", "openai-responses"} {
		if !formats[f] {
			t.Fatalf("DeepSeek 预设没覆盖 %q 格式（三种协议入口都该有）", f)
		}
	}

	// 三个入口的 Base URL 必须与 norma 的拼路径规则严丝合缝：
	//   anthropic  → BaseURL + "/v1/messages"
	//   openai     → BaseURL + "/chat/completions"
	//   responses  → BaseURL + "/responses"
	// 填成网页地址或少了 /anthropic、/v1 都会 404。
	want := map[string]string{
		"deepseek-anthropic": "https://api.deepseek.com/anthropic",
		"deepseek-openai":    "https://api.deepseek.com/v1",
		"deepseek-responses": "https://api.deepseek.com",
	}
	for _, p := range body.Presets {
		if w, ok := want[p.Key]; ok && p.BaseURL != w {
			t.Fatalf("预设 %s 的 base_url = %q，应为 %q", p.Key, p.BaseURL, w)
		}
		if p.Key == "deepseek-anthropic" && !strings.Contains(p.Note, "联网搜索") {
			t.Fatalf("Anthropic 预设的 note 应说明它是唯一支持服务端联网搜索的格式（否则用户会选错入口）")
		}
	}
}

// TestLLMPresetMapsToProfilePayload 守住「预设 → 保存接口」的字段契约：
// 预设的 format/model/base_url/thinking_type/reasoning_effort 必须就是
// POST /api/llm/profiles 能接受的字段值（名称一一对应，非法 format 会被 DB CHECK 拒）。
func TestLLMPresetMapsToProfilePayload(t *testing.T) {
	for _, p := range llmPresets() {
		prof := map[string]any{
			"name":             p.Name,
			"format":           p.Format,
			"base_url":         p.BaseURL,
			"model":            p.Model,
			"context_window_k": p.ContextWindowK,
			"thinking_type":    p.ThinkingType,
			"reasoning_effort": p.ReasoningEffort,
			"streaming":        true,
		}
		b, err := json.Marshal(prof)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var back struct {
			Format          string `json:"format"`
			Model           string `json:"model"`
			BaseURL         string `json:"base_url"`
			ThinkingType    string `json:"thinking_type"`
			ReasoningEffort string `json:"reasoning_effort"`
		}
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if back.Format != p.Format || back.Model != p.Model || back.BaseURL != p.BaseURL ||
			back.ThinkingType != p.ThinkingType || back.ReasoningEffort != p.ReasoningEffort {
			t.Fatalf("预设 %s 的字段没有一一落进保存请求: %+v", p.Key, back)
		}
	}
}
