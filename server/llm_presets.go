package server

import (
	"net/http"
	"os"
	"strings"
)

// LLMPreset 是「新建模型配置」表单的预填模板。
//
// 它只是提示与预填：不落库、不代替用户校验，保存仍走 POST /api/llm/profiles，
// 与手填完全同一条路径（用户点了预设后仍可改任何字段）。
//
// 为什么要有预设：同一个服务商的同一个模型，在 ARTEX 里有三种协议入口，
// 每种入口的 Base URL、模型名、思考参数映射都不同；填错不是报错就是静默降级
// （例如 DeepSeek 的 OpenAI 端点能对话，但不支持服务端联网搜索）。
// 预设把这些"照着官方文档抄"的常量集中到一处，并写清取舍。
type LLMPreset struct {
	Key             string   `json:"key"`
	Vendor          string   `json:"vendor"`
	Name            string   `json:"name"`
	Format          string   `json:"format"` // anthropic | openai | openai-responses
	BaseURL         string   `json:"base_url"`
	Model           string   `json:"model"`
	Models          []string `json:"models"` // 表格里可直接点选；仅作提示，不是白名单
	ContextWindowK  int      `json:"context_window_k,omitempty"`
	ThinkingType    string   `json:"thinking_type,omitempty"`
	ReasoningEffort string   `json:"reasoning_effort,omitempty"`
	Note            string   `json:"note,omitempty"`
	KeyURL          string   `json:"key_url,omitempty"`
	DocURL          string   `json:"doc_url,omitempty"`
}

// llmPresets 是内置的模型服务商预设，顺序即界面展示顺序。
//
// DeepSeek（2026-12 官方文档核实，见 docs/redev/12-llm-presets.md）：
//   - 模型：deepseek-flash（V4.1-Flash-1214，支持图片）、deepseek-v4-pro（不支持图片）；
//     两者上下文 1M、最大输出 384K，思考模式默认开启、effort 默认 high。
//   - Anthropic 兼容：base = https://api.deepseek.com/anthropic，客户端拼 /v1/messages；
//     只有这个格式能驱动 DeepSeek 服务端联网搜索（设置 → 联网搜索 → DeepSeek 官方）。
//   - OpenAI 兼容：base = https://api.deepseek.com/v1，客户端拼 /chat/completions。
//   - Responses API：base = https://api.deepseek.com，客户端拼 /responses。
//
// 三种格式的思考参数由 agent.Config → norma llm 包分别映射：
//
//	anthropic        → thinking:{type:"enabled"} + output_config:{effort:"high"}
//	openai           → thinking:{type:"enabled"} + reasoning_effort:"high"
//	openai-responses → reasoning:{effort:"high"}（Responses 格式没有 thinking.type 开关）
//
// 预设显式写上，省得用户去猜"为什么思考强度没生效"。
func llmPresets() []LLMPreset {
	const keyURL = "https://platform.deepseek.com/api_keys"
	const modelsHint = "deepseek-flash 支持图片理解；deepseek-v4-pro 文本推理更强但不收图片。两者上下文 1M（此处按上限 1000K 填）。"
	return []LLMPreset{
		{
			Key:             "deepseek-anthropic",
			Vendor:          "deepseek",
			Name:            "DeepSeek · Anthropic 兼容",
			Format:          "anthropic",
			BaseURL:         "https://api.deepseek.com/anthropic",
			Model:           "deepseek-flash",
			Models:          []string{"deepseek-flash", "deepseek-v4-pro"},
			ContextWindowK:  1000,
			ThinkingType:    "enabled",
			ReasoningEffort: "high",
			Note:            "推荐首选。官方 Anthropic 兼容接口（Base 自动拼 /v1/messages）；也是唯一支持 DeepSeek 服务端联网搜索的格式——设置 → 联网搜索 选「DeepSeek（官方）」时必须用这个预设。" + modelsHint,
			KeyURL:          keyURL,
			DocURL:          "https://api-docs.deepseek.com/zh-cn/guides/anthropic_api/",
		},
		{
			Key:             "deepseek-openai",
			Vendor:          "deepseek",
			Name:            "DeepSeek · OpenAI 兼容",
			Format:          "openai",
			BaseURL:         "https://api.deepseek.com/v1",
			Model:           "deepseek-flash",
			Models:          []string{"deepseek-flash", "deepseek-v4-pro"},
			ContextWindowK:  1000,
			ThinkingType:    "enabled",
			ReasoningEffort: "high",
			Note:            "OpenAI 兼容 Chat Completions 接口（Base 自动拼 /chat/completions），兼容面最广。该端点不支持服务端联网搜索；需要联网搜索请改用「DeepSeek · Anthropic 兼容」预设。" + modelsHint,
			KeyURL:          keyURL,
			DocURL:          "https://api-docs.deepseek.com/zh-cn/",
		},
		{
			Key:             "deepseek-responses",
			Vendor:          "deepseek",
			Name:            "DeepSeek · Responses API",
			Format:          "openai-responses",
			BaseURL:         "https://api.deepseek.com",
			Model:           "deepseek-flash",
			Models:          []string{"deepseek-flash", "deepseek-v4-pro"},
			ContextWindowK:  1000,
			ReasoningEffort: "high",
			Note:            "OpenAI Responses API 兼容（Codex 同款，Base 自动拼 /responses）。Responses 没有 thinking.type 开关，靠 reasoning.effort 控制，预设只填 effort=high，思考开关留空。遇到流式解析异常时，改用 OpenAI 兼容或 Anthropic 兼容预设。" + modelsHint,
			KeyURL:          keyURL,
			DocURL:          "https://api-docs.deepseek.com/zh-cn/guides/responses_api/",
		},
	}
}

// GET /api/llm/presets
//
// proxy_default is the deployment-level outbound proxy (ARTEX_LLM_PROXY). Under
// the default Docker compose it is http://egress:3128 and a profile whose own
// proxy field is blank falls back to it (see llmProxyOrDefault); the form shows
// it as the placeholder so users know a blank proxy is not "no internet".
func (s *Server) llmPresetList(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"presets":       llmPresets(),
		"proxy_default": strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY")),
	})
}
