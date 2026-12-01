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
| 1.3 越界信息只记录 | 内网段/云元数据 deny | `policy TestScopeCheckHost`、`policy TestEgressAllowlist` | 🟡 | 目标本身被拒；"已经闻到内网后禁止对该主机再发第二个包"没有状态机 |
| 2.1–2.11 红线 | 11 条谓词（删除/覆盖/外传/横向/资金…） | `policy TestDecideRequestRedlines`、`traffic TestDecideRequestPolicyBlocksDestructive` | ✅ | 表驱动逐条覆盖；破坏宿主机/执行不可信文件另由 hostguard 始终拒 |
| 3.1–3.4 工具策略 | 扫描器需审批、脚本需计数器、禁止自调参 | `policy TestCheckCommandScanerApproval`、`policy TestAnalyzeCommand`、`guard TestPolicyBlocksScanner` | 🟡 | 未审批的扫描器会被拒；"脚本必须带计数器"仍是声明式 |
| 4.1–4.2 语义分类 | 词表 A–F + 参数开关 + 规避判定 | `policy TestClassifyTable`、`policy TestQueryParsingInClassify`、`guard TestBrowserPolicyThroughGuard` | ✅ | 判不清 → unknown → 全量停止；中文按钮文案由 `browserLabelRisks` 补盲区 |
| 5.1–5.5 预算与内容 | 大响应截断、敏感即停、样本上限 | `policy TestInspectResponse`、`policy TestDecideRequestBudgetFuse`、`policy TestBudgetExhaustionRaisesHold`、`server TestPolicyBudgetEndpoint` | 🟡 | 截断与敏感命中已测；"只留 3 条样本""报告后清理产物"未接线（§3） |
| 6.1–6.9 分类型细则 | XSS/RCE/SQLi/SMS 等行为边界 | `policy TestClassifyTable` | 🟡 | 只到语义分类层；"RCE 只 whoami""SQLi 只 user()"由命令白名单近似，没有逐类型断言 |
| 7.1–7.3 Stop-All | 挂起全量停止、问答通道、暂停任务 | `policy TestHoldLifecycle`、`policy TestGlobalHoldStopsEverything`、`server TestPolicyHoldLifecycle`、`server TestPolicyHoldPausesAndResumesTasks` | ✅ | 挂起即暂停任务；恢复只续跑"因挂起被暂停"的任务，手停的不动 |
| 8.1–8.5 报告校验 | 交付物准入（三道门） | `server TestReportBlockedUntilGatePassed`、`server TestReportForceRequiresReason`、`server TestFindingGateBlocksUntilBothGatesSatisfied` | 🟡 | 报告与导出已共用同一道门；字段完整性/一洞一报/报告后清理未强制 |
| 9.1–9.4 握手与上下文 | 握手令牌、缺项降级 | `policy TestHandshake`、`policy TestInstallFromFileRejectsIncompleteContext`、`policy TestDecideRequestNoContext`、`policy TestSpecVersionMismatchRejected` | 🟡 | 令牌与上下文校验已测；"首响应必须以 [RULES_LOADED v2.5] 开头"没有拦截点 |
| 授权窗口 | 窗口外一律拒 | `policy TestDecideRequestOutOfWindow` | ✅ | 窗口来自 engagement，过期即 deny |
| 0day 准入门（本仓库自有，比规范更严） | ≥5 条不同路径反例、≥3 次跨 ≥2 类源的撞车比对、可复现 PoC | `vulngate TestAssessBlocksWhenCounterexamplesShort`、`vulngate TestAssessBlocksOnLowReproductions`、`vulngate TestAssessBlocksUnreviewedPlatformProbe`、`server TestFindingPocReplayBackfillsMachineEvidence` | ✅ | 规范只要求"已验证"；这里要求机器可复核（平台代执行重放、代检索、复核留痕） |
| 流水线阶段 2–3（自有） | 候选 + 平台核对可达性 | `vulnpipe TestReachabilityStates`、`server TestVulnCandidateTrafficHopVerified`、`server TestVulnCandidateSourceHopScope` | ✅ | 可达性是"核对证据"不是"证明可达"，不阻断导出 |
| 离线/本地宿主机边界 | 破坏本机、执行不可信文件始终拒 | `policy TestHostBoundaryOfflineRelaxations`、`policy TestEngineHostBoundaryByPack` | ✅ | 离线域放宽分析动作（内联解释器/回环/临时目录写），但不越过宿主机安全 |
| 浏览器动作 | 只读/写/脚本三分类 | `policy TestBrowserReadTargetScope`、`policy TestBrowserScriptReadOnly`、`policy TestBrowserWriteRules` | ✅ | 写动作要测试账号；脚本只准只读取证写法；CDP 直连时 L3 仍失效（部署层靠代理） |

## 3. 缺口清单（诚实版）

以下每一条都是"规范写了、平台还没强制"。修复时先加用例、再接代码，最后把这一条从这里删掉。

1. **报告字段完整性（8.2）**：`policy/config.go:194` 只解析 `required_fields`，
   报告生成不校验。缺 evidence/cleanup_status 也能出报告。
   下一步：报告与导出两条路径都做字段映射校验（title/vuln_class/severity/evidence 有列可查；
   repro_steps/cleanup_status 等无列字段要求正文段落，并明确这是启发式）。
2. **一洞一报（8.3）**：`policy/config.go:196` 只解析 `one_finding_one_report`，没有判定。
   下一步：同资产+端点+漏洞类的 finding 在登记时提示合并或直接拒收。
3. **报告后清理（8.4）**：`policy/config.go:199` 与 `policy/config.go:291` 解析 `purge_after_report`，
   没有任何清理动作。下一步：导出完成后按 `artifacts_dir` 清理并留 cleanup 记录。
4. **首响应握手强制（9.1）**：`server/policy_api.go:96` 只把 `[RULES_LOADED v2.5]` 展示在状态接口里，
   没有"首响应不带令牌则工具全禁"的拦截点。下一步：在 agent 首轮回复上校验，未带令牌时工具调用全部拒绝。
5. **越界连锁抑制（1.3）**：内网目标被拒，但"闻到内网后对该主机再发"没有状态机，
   靠模型自觉不再试探。
6. **分类型细则（6.x）**：当前只到语义分类 + 命令白名单，没有逐类型的"允许/禁止动作"断言。
7. **L3 响应替换端到端（5.4）**：`traffic/policy.go:75` 的替换实现已有，缺真实代理级用例
   （目前只有判定层 `policy TestInspectResponse`）。

## 4. 这张表怎么被校验

- `internal/docscheck TestComplianceMatrixDocMatchesCode`：解析本文所有反引号 token——
  “包名 + 测试函数名”必须是真实测试函数；“文件:行号”必须存在且行号不越界；`/api/...` 必须在 `server/` 有注册。
- 新增控制点时，顺序固定为：**先写用例 → 再改代码 → 最后更新本表**（顺序反了就会出现"文档先行"的假覆盖）。
- 本文不重复 04 §8 的设计说明；如果两边冲突，以实现与用例为准，并回来改这份对账表。
