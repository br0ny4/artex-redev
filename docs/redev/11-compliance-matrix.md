# 11 · 合规矩阵：规范条款 → 控制 → 验收用例

> 这份文档回答一个问题：**SRC 授权测试规范里的每一条硬约束，现在到底有没有用例证明它真的生效。**
> 04 里的矩阵是设计目标，这里是对账结果。谁改控制点，谁就同步改这张表；
> `go test ./internal/docscheck` 会在 CI 里挡住"文档说有测试、代码里没有"的情况。

## 1. 怎么读这张表

- **状态**：
  - ✅ 已自动化：用例覆盖了控制点的主路径；
  - 🟡 部分：主路径有，但存在明确未覆盖的分支（写在备注里）；
  - ⬜ 缺口：只有声明，没有强制点（列进 §3）。
- **验收用例**写成 pkg + 测试函数名（表格里用反引号包住），可以直接 go test 单跑复现。
  这不是装饰——`internal/docscheck TestComplianceMatrixDocMatchesCode` 会解析这些反引号 token，
  断言包目录里有同名测试函数。
- 判定在 `policy/`（纯 Go 无 IO），执行点分三层：`guard/`（工具调用）、`traffic/`（代理出入口）、
  `server/`（报告/导出/挂起/操作台）。同一控制点常需要两处用例：判定层证明"判对了"，
  执行层证明"拦住了"。

## 2. 规范条款 → 控制 → 验收用例

| 规范条款 | 控制点 | 自动化验收 | 状态 | 备注 |
|---|---|---|---|---|
| 1.1/1.2 授权范围 | Scope Resolver（域名/IP/CIDR/App/API） | `policy TestDecideRequestScope`、`policy TestScopeResolvedThirdParty`、`traffic TestL3ProxyBlocksOutOfScopeBeforeSending` | ✅ | 第三方托管判 ambiguous 而不是放行；L3 用例证明"判定没过门就真的没发包" |
| 1.3 越界信息只记录 | 内网段/云元数据 deny + 越界连锁抑制（同一主机不再重复投递） | `policy TestScopeCheckHost`、`policy TestEgressAllowlist`、`policy TestCrossedHostSuppressionBlocksRepeat`、`policy TestCrossedHostSuppressionCoversCommandTargets` | ✅ | 首次越界即记入抑制表（30 分钟 TTL），后续请求/命令目标直接拒并指出前因；ambiguous 不进表（否则客户补充授权后解不开） |
| 2.1–2.11 红线 | 11 条谓词（删除/覆盖/外传/横向/资金…） | `policy TestDecideRequestRedlines`、`traffic TestDecideRequestPolicyBlocksDestructive` | ✅ | 表驱动逐条覆盖；破坏宿主机/执行不可信文件另由 hostguard 始终拒 |
| 3.1–3.4 工具策略 | 扫描器需审批、脚本需计数器、禁止自调参 | `policy TestCheckCommandScanerApproval`、`policy TestAnalyzeCommand`、`guard TestPolicyBlocksScanner` | 🟡 | 未审批的扫描器会被拒；"脚本必须带计数器"仍是声明式 |
| 4.1–4.2 语义分类 | 词表 A–F + 参数开关 + 规避判定 | `policy TestClassifyTable`、`policy TestQueryParsingInClassify`、`guard TestBrowserPolicyThroughGuard` | ✅ | 判不清 → unknown → 全量停止；中文按钮文案由 `browserLabelRisks` 补盲区 |
| 5.1–5.5 预算与内容 | 大响应截断、敏感即停、样本上限 | `policy TestInspectResponse`、`policy TestDecideRequestBudgetFuse`、`policy TestBudgetExhaustionRaisesHold`、`server TestPolicyBudgetEndpoint`、`traffic TestL3ProxyReplacesSensitiveResponseBeforeRecording`、`traffic TestL3ProxyPassesCleanResponseThrough` | 🟡 | 判定层 + 真实代理级端到端都有：敏感响应在回到客户端前被替换、原文不落流量索引（替换在 record 之前），干净响应原样通过；"只留 3 条样本"未接线（§3） |
| 6.1–6.9 分类型细则 | 请求级类型边界（XSS 禁弹窗外带 / 禁批量取数 / 禁真实联系方式）+ 命令白名单/语义分级 | `policy TestTypeRulesXSSPayloadDenied`、`policy TestTypeRulesBulkFetchDenied`、`policy TestTypeRulesRealContactDenied`、`policy TestClassifyTable` | 🟡 | 6.3 只准 `console.log`（`alert/prompt/confirm/document.cookie` 拒 `R6_xss_payload`）；6.1/6.2 `limit>100`/`page>20`/`offset>1000` 拒 `R6_bulk_fetch`；6.6 联系方式参数只认 `test_accounts` 绑定值（`R6_contact_real_target`）；6.4/6.5/6.7 由命令白名单与 hostguard 近似；6.8/6.9（资金/CSRF）仍靠语义分级 + R9 红线，无法从单条请求判定 |
| 7.1–7.3 Stop-All | 挂起全量停止、问答通道、暂停任务 | `policy TestHoldLifecycle`、`policy TestGlobalHoldStopsEverything`、`server TestPolicyHoldLifecycle`、`server TestPolicyHoldPausesAndResumesTasks` | ✅ | 挂起即暂停任务；恢复只续跑"因挂起被暂停"的任务，手停的不动 |
| 8.1–8.5 报告校验 | 交付物准入（三道门）+ 出厂检查（字段完整性/一洞一报）+ 报告后清理产物 | `server TestReportBlockedUntilGatePassed`、`server TestReportFieldCheckBlocksMissingFields`、`server TestReportDuplicateFindingsFlagged`、`server TestArtifactsPurgeRequiresConfirmAndRespectsGrace`、`server TestArtifactsPurgeRefusesPlatformWorkdir` | 🟡 | 报告与导出共用准入门；字段/一洞一报/清理都已接线；清理需显式 `POST` 触发（GET 不产生删除副作用），因此是"可强制"而非"自动完成" |
| 9.1–9.4 握手与上下文 | 握手声明采集 + 交付物前置检查 | `policy TestHandshake`、`server TestHandshakeBlocksDeliverableUntilAcknowledged`、`server TestHandshakeCollectedFromAgentOutput`、`server TestHandshakeBlocksExportAndNeedsReasonToForce`、`policy TestDecideRequestNoContext`、`policy TestSpecVersionMismatchRejected` | ✅ | 模型输出里出现握手串即落声明（source=agent）；模型不复述时需操作员确认（source=operator，带依据）；没有声明则报告/导出 409，`force=1&reason=` 留痕放行 |
| 授权窗口 | 窗口外一律拒 | `policy TestDecideRequestOutOfWindow` | ✅ | 窗口来自 engagement，过期即 deny |
| 0day 准入门（本仓库自有，比规范更严） | ≥5 条不同路径反例、≥3 次跨 ≥2 类源的撞车比对、可复现 PoC | `vulngate TestAssessBlocksWhenCounterexamplesShort`、`vulngate TestAssessBlocksOnLowReproductions`、`vulngate TestAssessBlocksUnreviewedPlatformProbe`、`server TestFindingPocReplayBackfillsMachineEvidence` | ✅ | 规范只要求"已验证"；这里要求机器可复核（平台代执行重放、代检索、复核留痕） |
| 流水线阶段 2–3（自有） | 候选 + 平台核对可达性 | `vulnpipe TestReachabilityStates`、`server TestVulnCandidateTrafficHopVerified`、`server TestVulnCandidateSourceHopScope` | ✅ | 可达性是"核对证据"不是"证明可达"，不阻断导出 |
| 离线/本地宿主机边界 | 破坏本机、执行不可信文件始终拒 | `policy TestHostBoundaryOfflineRelaxations`、`policy TestEngineHostBoundaryByPack` | ✅ | 离线域放宽分析动作（内联解释器/回环/临时目录写），但不越过宿主机安全 |
| 浏览器动作 | 只读/写/脚本三分类 | `policy TestBrowserReadTargetScope`、`policy TestBrowserScriptReadOnly`、`policy TestBrowserWriteRules` | ✅ | 写动作要测试账号；脚本只准只读取证写法；CDP 直连时 L3 仍失效（部署层靠代理） |
| WebSocket 业务流（自有增强） | 握手（WSS）与逐帧判定：`policy/ws.go` + `traffic/ws.go` | `policy TestWSHandshakeAllowedInScope`、`policy TestWSHandshakeOutOfScopeHolds`、`policy TestWSFrameDestructiveDenied`、`policy TestWSFrameServerSensitiveDenied`、`traffic TestWSFramesRecordedAndDestructiveFrameDenied`、`traffic TestWSSHandshakeBlockedOutOfScope`、`server TestTrafficWSAPI` | 🟡 | WSS 握手范围外 403 不升级（e2e 证明）；帧判定后标 `denied` + `L3-ws` 审计，但**帧已发出拦不住**（mitmproxy 的 `WebSocketMessage` 钩子无返回值）；明文 `ws://` 走 CONNECT 隧道嗅探只能事后记录；CDP 直连不经代理不覆盖 |

## 3. 缺口清单（诚实版）

以下每一条都是"规范写了、平台还没强制"。修复时先加用例、再接代码，最后把这一条从这里删掉。

当前**没有 ⬜ 缺口**：每条规范约束都至少有一个自动化强制点或已声明的近似控制。仍标 🟡 的几处保留在上表备注里，不当成"已完全覆盖"：

1. **6.x 的 6.8/6.9（资金/CSRF）**：无法从单条请求判定，仍靠语义分级 + R9 红线近似。
2. **3.x"脚本必须带计数器"、5.x"只留 3 条样本"**：仍是声明式。
3. **8.x"报告后清理"**：需显式 `POST` 触发（GET 无删除副作用），是"可强制"而非"自动完成"。
4. **WebSocket 帧级拦截**：`WebSocketMessage` 钩子无返回值，被拒帧已发出，只能标记 + 审计；只有 WSS 握手能拦。
   见 05 D26。

## 4. 这张表怎么被校验

- `internal/docscheck TestComplianceMatrixDocMatchesCode`：解析本文所有反引号 token——
  “包名 + 测试函数名”必须是真实测试函数；“文件:行号”必须存在且行号不越界；`/api/...` 必须在 `server/` 有注册。
- 新增控制点时，顺序固定为：**先写用例 → 再改代码 → 最后更新本表**（顺序反了就会出现"文档先行"的假覆盖）。
- 本文不重复 04 §8 的设计说明；如果两边冲突，以实现与用例为准，并回来改这份对账表。
