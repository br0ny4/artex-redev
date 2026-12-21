# 12 · LLM 服务商预设与 DeepSeek 适配

> 状态：2026-12-21 落地。接口 `GET /api/llm/presets`；界面在「系统 → LLM → 新建模型配置」。

## 1. 为什么要有预设

同一个服务商、同一个模型，在 ARTEX 里有**三种协议入口**（Anthropic 兼容 / OpenAI 兼容 / Responses API），
每一路的 Base URL、拼路径规则、思考参数名称都不一样，而且差别不会报错——只会静默降级或 404：

| 入口 | `base_url` 填什么 | 客户端拼的路径 | 思考开关 | 思考强度 | 服务端联网搜索 |
|---|---|---|---|---|---|
| Anthropic 兼容 | `https://api.deepseek.com/anthropic` | `/v1/messages` | `thinking.type` | `output_config.effort` | ✅ 唯一支持 |
| OpenAI 兼容 | `https://api.deepseek.com/v1` | `/chat/completions` | `thinking.type` | `reasoning_effort` | ❌ |
| Responses API | `https://api.deepseek.com` | `/responses` | 无此字段 | `reasoning.effort` | ❌ |

比如把 OpenAI 入口的 `base_url` 填成 `https://api.deepseek.com/anthropic`，请求会打到
`/anthropic/chat/completions` → 404；或者用 OpenAI 格式的配置去开「设置 → 联网搜索 → DeepSeek 官方」，
搜索会失败（`server/manager.go` 的 `deepSeekSearchCreds` 只认激活配置的 Base URL + Key，不校验协议）。
预设把这些"照着官方文档抄"的常量收进后端一个列表，点一下全填好，并写明怎么选。

**预设只是预填**：不落库、不代替用户校验、保存仍走 `POST /api/llm/profiles` 与手填同一条路径，
填完后表单里任何字段都还能改。预设只在**新建**时出现，不会误改已有配置。

## 2. 三条 DeepSeek 预设（`server/llm_presets.go`）

| key | 名称 | format | base_url | 默认模型 | 思考参数 |
|---|---|---|---|---|---|
| `deepseek-anthropic` | DeepSeek · Anthropic 兼容 | `anthropic` | `https://api.deepseek.com/anthropic` | `deepseek-flash` | `thinking_type=enabled`，`reasoning_effort=high` |
| `deepseek-openai` | DeepSeek · OpenAI 兼容 | `openai` | `https://api.deepseek.com/v1` | `deepseek-flash` | 同上 |
| `deepseek-responses` | DeepSeek · Responses API | `openai-responses` | `https://api.deepseek.com` | `deepseek-flash` | 只填 `reasoning_effort=high`（无 `thinking_type`） |

每条还带：

- `models`: `["deepseek-flash", "deepseek-v4-pro"]` — 表单里可点选的提示 chips（不是白名单）。
- `context_window_k`: `1000`（DeepSeek 官方写上下文 1M；本平台的上下文窗口下拉/输入上限是 1000K）。
- `note`: 选取建议与取舍。Anthropic 那条明确写「唯一支持服务端联网搜索的格式」。
- `key_url`（`https://platform.deepseek.com/api_keys`）与 `doc_url`（官方文档对应页），界面上是外链。

模型事实（2026-12 官方文档）：`deepseek-flash`（V4.1-Flash-1214，**支持图片**）与 `deepseek-v4-pro`
（推理更强，**不支持图片**）；上下文 1M、最大输出 384K；思考模式默认开启、effort 默认 `high`。

## 3. 思考参数是怎么发出去的

由 `agent.Config` → norma `llm` 包按 format 映射（ARTEX 不自己拼参数）：

- `anthropic`：`thinking: {type: "enabled" | "disabled"}` + `output_config: {effort: "..."}`
- `openai`：`thinking: {type: ...}` + `reasoning_effort: "..."`
- `openai-responses`：只有 `reasoning: {effort: "..."}`（没有 `thinking` 开关）

所以三条预设的 `thinking_type` / `reasoning_effort` 按上表分别填。强度下拉选项是
`low / medium / high / xhigh / max`；DeepSeek 接受 `low / high / max`，预设选 `high`。

## 4. 接口与界面

- `GET /api/llm/presets` → `{"presets": [ {key, vendor, name, format, base_url, model, models,
  context_window_k, thinking_type, reasoning_effort, note, key_url, doc_url}, ... ],
  "proxy_default": "http://egress:3128"}`。`proxy_default` 是部署级 `ARTEX_LLM_PROXY`（未设为空串），
  界面用它把代理输入框的占位与帮助文案写成「留空 = 用部署默认出口 …」。
  路由在 `server/server.go`（`GET /api/llm/profiles` 之前），走登录鉴权。
- 前端类型 `LLMPreset`（`web/src/lib/types.ts`）、方法 `api.llmPresets()`（`web/src/lib/api.ts`）。
- 表单（`web/src/app/(main)/system/llm/page.tsx` 的 `ProfileSheet`）新建时顶部出现「从服务商预设开始」
  的按钮组；点了之后填 `format / base_url / model / context_window_k / thinking_type / reasoning_effort`，
  并显示 note 与外链；模型输入框下方出现该预设的模型 chips。粘贴/填 API Key → 「测试连接」→ 保存 →
  在卡片上「设为激活」。
- 选「设置 → 联网搜索 → DeepSeek 官方」时，提示里会引导到「DeepSeek · Anthropic 兼容」预设。

## 5. 测试与边界

- `server/llm_presets_test.go`：`TestLLMPresetsEndpoint`（字段完整、格式合法、三条 base_url 精确、
  思考参数按格式匹配、model 在 models 里、note 提到联网搜索）；`TestLLMPresetMapsToProfilePayload`
  （预设字段名与 `POST /api/llm/profiles` 的 JSON 对齐）。
- 不做：不自动激活新建配置（保留上游「卡片上设为激活」的显式动作）；不自动点「测试连接」；
  不调用 DeepSeek `/models` 验证模型名（预设只是提示，用户可改）；未在 `web` mock 模式加路由
  （mock 没有 LLM profile 数据，预设入口只在拉取成功时显示）。
- 上游已支持 DeepSeek 联网搜索（`server/manager.go` 的 `deepSeekSearchCreds`），本切片只补"怎么把它配对"。

## 6. 代理：留空 = 用部署默认出口（v0.5.1）

**问题**（2026-12-21 用户实测）：按 A3 点预设、填 Key、点「测试连接」报
`连接失败: Post "https://api.deepseek.com/anthropic/v1/messages": dial tcp: lookup api.deepseek.com on 127.0.0.11:53: server misbehaving`。

**根因**：默认 Docker 栈（L2 出网收口，`docker-compose.yml`）里 `artex` 只挂 `internal: true` 网络、
没有直连外网，compose 导出 `ARTEX_GLOBAL_PROXY` / `ARTEX_LLM_PROXY=http://egress:3128`。
但 `ARTEX_LLM_PROXY` 此前只有 `agent.FromEnv()`（没有 DB profile 时才走）读取；UI 保存的 profile 走
`agent.ConfigFrom(..., p.Proxy)`，而表单里「代理（可选）」留空 = 直连 → Docker 内嵌 DNS（127.0.0.11）没有上游，
解析即失败。

**改法**：`server/server.go` 新增

```go
func egressProxyOrDefault(proxy string) string {
    if p := strings.TrimSpace(proxy); p != "" { return p }
    return strings.TrimSpace(os.Getenv("ARTEX_LLM_PROXY"))
}
```

- 四个 `agent.ConfigFrom` 调用点全部改用它：`loadLLMConfig`（全局激活配置）、`loadProfileConfig`
  （`providerForProfile` 走这条，含任务/会话用的配置）、`setLLM`、`testLLM`（测试连接）。
- 优先级：profile 显式填的代理 > `ARTEX_LLM_PROXY` > 直连（host 上直接跑、没设该变量时的老行为）。
- `GET /api/llm/presets` 返回 `proxy_default`；LLM 表单占位文案变「留空 = 用部署默认出口 http://egress:3128」，
  帮助文案写明默认 Docker 栈的容器没有直连外网。
- 同类问题一并修：**联网搜索的「独立出口代理」**（`Manager.WebSearchOpts` 与
  `POST /api/settings/web-search/test`）留空 → `egressProxyOrDefault`；设置页文案同步。

**测试**：`server/llm_proxy_fallback_test.go` 四个用例：
`TestLLMProxyOrDefault`（优先级/去空白/无 env 直连）、`TestProfileConfigFallsBackToEnvProxy`
（DB profile → `loadProfileConfig`）、`TestLLMPresetsEndpointReportsProxyDefault`、
`TestWebSearchProxyFallsBackToEnvProxy`（`WebSearchOpts` 空 → env、显式优先）。

**边界**：DeepSeek 官方联网搜索由 DeepSeek 服务端执行、不经本机代理（仍走 LLM 端点，已随之修复）；
`ARTEX_LLM_PROXY` 本身设空时留空仍是直连；显式填错代理不会自动改用默认出口（用户显式选择优先）。
