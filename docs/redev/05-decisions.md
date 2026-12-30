# 05 · 决策记录（ADR）

> v0.1 · 2026-11-18 · 背景见 `01-abuse-and-status.md`（滥用与许可）、`03-redev-plan.md`（方案）、`04-policy-engine.md`（策略引擎）
> 本文件记录"为什么这么定"，便于后续复盘与交接。每条决策都写了**触发复盘的条件**。

---

## D1 · 许可路径 = A：开源分支（AGPL 全开）

**决定**：按 AGPL-3.0 继续开源，保留版权声明与变更说明；不闭源、不商用分发。

**理由**：
- v0.3.15 已发布的 AGPL 授权不可撤回，闭源商用是唯一有实质法律风险的路径；
- 版权方（微步）已公开声明闭源商用需商业授权；
- 作者 README 附加条款禁止任何实际测试，与"授权渗透"目标冲突——开源分支 + 明确 AUP 是唯一能同时满足"能用"与"能辩护"的组合。

**后果**：若作为在线服务提供，须按 AGPL §13 向使用者提供源码获取方式；商业诉求只能通过服务/支持实现，不能靠闭源。

**复盘的触发条件**：版权方发出正式授权函 / 本项目出现商业客户 / 法务意见变化。

---

## D2 · 首个域包 = `web_pentest`（在线授权测试）

**决定**：先做在线授权测试域，再做离线域（binary_re / malware_triage / source_audit）。

**理由**：
- 用户明确要保留渗透测试能力，且本次提供的规范就是在线测试口径；
- ARTEX 现有能力（资产图、流量录制、审批、复现）几乎全在 web 渗透上，复用率最高；
- 策略引擎（L1/L3/L4/L5）是该域上线的**前置条件**，正好一并做完——先在线不是"先上车后补票"，而是"先建刹车再造发动机"。

**后果**：离线域（0day 挖掘/逆向/样本分析）顺延到 P2；在此期间平台不能声称覆盖这些场景。

**复盘条件**：`web_pentest` 在授权靶场上跑通 + 11 条红线用例全过。

---

## D3 · "rea" 不绑定具体产品，用可插拔 MCP 兜底

**决定**：`rea` 的三种可能（RevEng.AI / radare2-mcp / ReVa）不阻塞开发，逆向能力按 MCP 插槽实现，MVP 用 **radare2-mcp + Ghidra headless**，IDA（Hex-Rays `ida-mcp` / `idalib-mcp`）与 RevEng.AI 作为可选后端。

**理由**：三者接口形态不同（SaaS REST、stdio MCP、Ghidra 扩展），但都落在 ARTEX 现成的 `mcp_servers` 抽象里；先做插槽才能后接任意一个。

**后果**：MVP 逆向能力是"够用"而非"最好"（无 IDA 反编译质量）。

**复盘条件**：确认 `rea` 的确切所指，或拿到 IDA Pro 授权。

---

## D4 · 语义分类器不允许 LLM 放行

**决定**：判不清一律 `hold`（挂起问询）；LLM 只能用于解释"为什么判不清"，**不得参与放行判定**。

**理由**：规范 4.1"判不清按禁止处理"；把放行权交给模型等于把软约束当硬约束。

**后果**：早期会有较多挂起（操作员需要答复），这是可接受的摩擦；靠词表迭代降低，而不是靠模型放水。

**复盘条件**：观测期 `SEMANTICS_UNCERTAIN` 占比 > 20% 且词表迭代无改善。

---

## D5 · 规范先按 `web-pentest` 单包，`internal-redteam` 延后

**决定**：`policy/web-pentest/` 承载现有规范；**不**现在拆内网红队包。

**理由**：现有规范规定"内网横向预算 0"，与内网红队作业冲突；拆包需要客户侧另一份 RoE 模板，现在没有输入。引擎已经把 scope/budget/egress 全部参数化，后加包不需要改内核。

**复盘条件**：接到内网/甲方红队项目，或客户提供内网 RoE 模板。

---

## D6 · 品牌改名延后到发布前，内部一律声明"衍生版"

**决定**：暂不改 Go module path（`github.com/Autumn-27/artex`）与镜像名；发布前统一改名 + 加 NOTICE + 声明"与 ARTEX 官方无关"。

**理由**：改 module path 要重写全部 import，风险与收益不对称；而"被误认为官方 ARTEX"的风险主要在**对外发布/部署**时，不在开发期。

**后果**：开发期产物不能直接对外分发；发布前必须完成改名清单（module path、镜像、README、UA、NOTICE）。

**复盘条件**：进入 P4 或任何对外分发动作之前。

---

## D7 · 策略引擎默认不安装，安装即 `hard`

**决定**：未配置 `ARTEX_ENGAGEMENT_FILE` 时保持上游行为（无策略）；配置后默认 `hard`（拦截），`warn` 只用于观测期。

**理由**：不破坏现有安装的升级路径；同时避免"装了但不拦"的假安全感。
注意：这与上游"默认放行"不同——**只要启用，就默认拒绝**。

**后果**：未配置的实例仍然是上游行为，README 必须显式提示"在线域请务必配置部署上下文"。

**复盘条件**：观测期误拦数据出来之后，决定是否把默认值从 hard 调整为"hard + 白名单"。

---

## D8 · 部署形态 = 单机 / on-prem 单租户

**决定**：先做单机 + 本地 PostgreSQL；多租户/RBAC 延后。

**理由**：规范本身是"单项目单授权"口径；多租户会引入跨租户数据隔离这一独立的大工程。

**复盘条件**：出现服务化需求（多人同时用、按客户隔离）。

---

## D9 · 定位守则：骨架不动，只收紧"边界"与"证据"两根轴

**决定**：上游的编排/探索图/录制核心/schema 主体/UI 作为骨架**不做重构**；本仓库的改动只允许
落在两类需求上——(a) 让授权边界成为硬约束，(b) 让结论变成机器可验证的证据。定位、资产账本、
风险登记与评审清单见 [`10-positioning.md`](10-positioning.md)。

**理由**：
- 骨架是"流量证据链 × 探索图 = 可回放的攻击过程"这一独有能力的载体，重构它换不来新能力，只会丢掉复核性；
- 历史上真正出事的是"无刹车"与"无证据断言"，不是编排不够聪明；
- 上游已闭源、无上游可合，骨架越稳，长期维护成本越低。

**后果**：新增能力优先用周边叠加（域包、MCP、gate、前端面板）实现；确需触碰核心时必须先有
失败用例。代价是"想改得爽"的路被堵住了，收益是升级与交接时能说清"哪些是上游的、哪些是我们的"。

**复盘条件**：出现骨架确实挡路的能力需求（例如要改探索图模型才能表达新证据类型），且失败用例
能证明不是用法问题。

---

# 实现进度（本次已完成）

| 项 | 状态 | 位置 |
|---|---|---|
| 规范收口（GB18030→UTF-8，哈希留痕） | ✅ | `policy/spec/` |
| 策略配置 / 语义词表 / 部署上下文模板 | ✅ | `policy/web-pentest/` |
| 敏感特征库（30 条，RE2 校验） | ✅ | `policy/patterns/secret.txt` |
| 语义分类器（A–F，含换皮/方法伪装/参数开关/中文） | ✅ | `policy/semantics.go` + 测试 |
| 范围解析（清单/排除/通配/内网/元数据/CNAME 第三方/CDN） | ✅ | `policy/scope.go` + 测试 |
| 预算引擎（5.3 表 + 熔断 + 只收紧） | ✅ | `policy/budget.go` + 测试 |
| 命令策略（扫描器白名单、内联解释器、RCE 只读、敏感读取、目标越界） | ✅ | `policy/command.go` + 测试 |
| 响应检查（体积/敏感命中/行数/PII 计数） | ✅ | `policy/content.go` + 测试 |
| 判定入口（请求/命令/挂起/握手） | ✅ | `policy/engine.go` + 测试 |
| guard L1 接入（默认关闭，安装即生效） | ✅ | `guard/guard.go` + `guard/policy_test.go` |
| 启动接线（`ARTEX_ENGAGEMENT_FILE`） | ✅ | `cmd/artex/main.go`、`policy/install.go` |
| P0 硬化：默认只绑回环 | ✅ | `cmd/artex/main.go`、`docker-compose.yml` |
| P0 硬化：登录失败限速（5 次/10 分钟 → 锁 15 分钟） | ✅ | `server/login_limiter.go` + 测试 |
| L3 代理层接线（请求前判定 + 响应侧截断） | ✅ | `traffic/policy.go` + `traffic/policy_test.go` |
| L3 强制前提：启用策略时强制开启流量录制、拒绝关闭 | ✅ | `server/manager.go` |
| 判定落库（`policy_decisions` hash chain，异步不阻塞） | ✅ | `db/policy_audit.go`、`server/policy_audit.go` |
| 判定查询/审计链校验 API | ✅ | `server/policy_api.go`（`/api/policy/{status,decisions,chain}`） |
| DNS 解析缓存（避免每个请求都解析，同时钉住判定 IP） | ✅ | `policy/install.go`（`NetResolver` TTL 缓存） |
| L2 出网强制（compose `internal` 网络 + 唯一 egress 代理） | ✅ | `deploy/egress-lockdown/` + `ARTEX_GLOBAL_PROXY` |
| 全局挂起（Stop-All）：范围不明/语义判不清/预算耗尽 → 全量停止 | ✅ | `policy/hold.go` + 测试 |
| 挂起落库与操作员答复 API | ✅ | `db/policy_holds.go`、`server/policy_hold_api.go`（`/api/policy/holds`） |
| `/api/auth/init` 一次性 setup token（启动日志/环境变量） | ✅ | `server/auth.go`、setup 页 |
| 前端操作台 `/system/policy`：挂起横幅 + 答复（记录/恢复两种）+ 判定流水 + 审计链校验 | ✅ | 顾问/蓝队可直接作业 |
| MCP 工具模板（9 个：radare2 / IDA×2 / Ghidra / ReVa / Playwright / CDP / Semgrep / VirusTotal） | ✅ | `server/mcp_presets.go` + `/api/mcp/presets` + MCP 页模板区 |
| 挂起联动任务调度：全量停止即暂停在跑任务，答复恢复后续跑（只续跑因挂起暂停的） | ✅ | `server/policy_hold_pause.go` + e2e 测试 |
| 域包抽象：`engagement.pack` 选包、未知包报错、`ARTEX_POLICY_PACK` 覆盖、状态展示 pack | ✅ | `policy/embed.go`、`policy/packs_test.go` |
| binary-re 离线域包：情报回源白名单、禁宿主模拟器、送检审授权、R12/R13 红线 | ✅ | `policy/binary-re/` + 测试（[07](07-domain-packs.md)） |
| source-audit 源码审计域包：目录清单授权（`scope.local_paths`）、零出网、禁外传命令、R14/R15 红线 | ✅ | `policy/source-audit/` + 测试（[07](07-domain-packs.md)） |
| malware-triage 分诊域包：一律不执行样本（R13 `execute_sample_at_all`）、分诊工具白名单、更紧预算 | ✅ | `policy/malware-triage/` + 测试（[07](07-domain-packs.md)） |
| 域包级部署上下文必填项（`engagement_requirements`，离线域不要求测试账号） | ✅ | `policy/config.go` |
| 策略状态进仪表盘：顶部停止横幅、规范执行（pack/状态）、近 100 条判定拦截数 | ✅ | `web/src/app/(main)/dashboard/page.tsx` |
| L3 出口端到端：真实代理拦截（403 + X-ArtEx-Policy + 落索引，未发包） | ✅ | `traffic/policy_e2e_test.go` |
| 门二机器证据：平台代执行检索（NVD + CISA KEV，命中条目落库 origin=platform，同一漏洞判定仍人工） | ✅ | `novelty/`、`server/finding_novelty_probe.go` |
| 门二复核留痕：平台代检命中必须人看过才计数（复核人/时间/依据落库，未复核阻断导出，撞车须写依据） | ✅ | `vulngate/gate.go`、`server/finding_gate.go`、`db/finding_gate.go` |
| 门三机器证据：平台代执行重放（经录制代理发包、机器判定、复现次数按实测抬高、回填真实流量 id；仅 http） | ✅ | `vulngate/replay.go`、`server/finding_poc_replay.go` |
| 离线域免录制代理启动：域包 `runtime.requires_traffic_capture`（在线域仍 fail-closed，离线域录制可关） | ✅ | `policy/engine.go`、`server/manager.go`、`server/policy_offline_pack_test.go` |
| 阶段 2 候选产物：`add_candidate` 工具 + `vuln_candidates`/`vuln_candidate_hops` 表 + 候选 API | ✅ | `vulnpipe/`、`db/vuln_candidates.go`、`server/vuln_candidates.go` |
| 阶段 3 可达性核对：traffic id 真实存在、源码在 `scope.local_paths` 内且行号有效（读取时重做） | ✅ | `server/vuln_candidates.go` + 测试 |
| 候选转结论：`report_finding` 带 `candidate_id` → 候选 converted，准入页带出证据链 | ✅ | `agent/tools.go`、`server/finding_gate.go` |
| 前端任务页「候选」Tab：可达性/逐跳核对详情/转结论/忽略 | ✅ | `web/.../tasks/detail/_tabs/candidates-tab.tsx` |
| **未做**：合规矩阵其余端到端（响应截断/预算/挂起全链路） | ⬜ | 下一个切片 |

---

## D10 · 离线域包免录制代理启动（2026-11-20）

- **决定**：域包用 `runtime.requires_traffic_capture` 声明是否需要录制代理；`web-pentest` 为
  `true`（fail-closed），`binary-re` / `source-audit` / `malware-triage` 为 `false`（免代理、录制可关）。
  未声明按在线域（最严）处理。
- **理由**：强制录制对离线域是"合规反噬分析能力"——样本/源码分析被迫先配 MITM 证书与代理环境，
  而它根本没有目标侧流量；L3 判定在线域不可放弃，所以按域包区分而不是全局放松。
- **代价**：离线域没有代理内的 L3 出口判定，边界要靠命令侧判定 + `local_paths` 清单 + L2 出网白名单。
- **复盘条件**：出现"离线域仍需按请求粒度审计外发"的需求时，应补命令/文件侧证据链，而不是重新强制代理。

---

## D11 · 离线/本地域只守宿主机边界（2026-11-24）

- **决定**：判定分两根轴——"作业边界"（范围/语义/预算，在线域）与"宿主机边界"（打坏本机/把不可信代码
  放上宿主机）。宿主机边界层 `policy/hostguard.go` 始终启用且不可配置；离线域用 `runtime.host_boundary`
  放宽 `allow_inline_interpreters`（默认 true，载荷仍扫）与 `allow_loopback`（默认 true）；
  `allow_executing_scoped_files` 默认 false（`local_paths` 是"可读清单"，不是"可执行清单"）。
- **理由**：离线分析的正常动作（`python -c` 做计算、样本里出现 `shadow`/`.env` 字样、连本机辅助服务）
  被在线域规则误拦，会让操作员关掉整个策略层——那才是真正的合规失效。收紧到"宿主机会不会坏"这一条，
  拦截率高信息量、误报低。
- **代价**：离线域不再有"命令里出现未知目标即拦"的兜底，靠 L2 出网白名单与 `local_paths` 清单；
  直接执行授权目录内文件的判定是词法级（不做符号链接解析），`cd` 只跟踪绝对路径。
- **复盘条件**：出现"离线域仍需按命令粒度审计破坏性动作以外行为"的需求（如外传），应补命令侧特征，
  而不是重新收紧内联解释器。

---

## D12 · 在线侦察域单列，并给"情报源只读"一条显式判定（2026-11-24）

- **决定**：新增 `bounty-recon` 域包（侦察/测绘/接口收割），与 `web-pentest` 共用执行层但重设预算形状：
  `engagement_requirements.test_accounts: false`（无账号即无写通道）、`vuln_samples/send_actions/test_accounts: 0`、
  `scanner_burst_max: 0`、读预算 4000 次/任务 3 rps。L3 增加 `R8_intel_read`：`egress_allowlist_extra`
  里的主机只放行 GET/HEAD/OPTIONS（POST/写入 `R8_egress_write` 拒），判定在 DNS 归属判定之前
  （`Scope.EgressIntelOnly`），仍计预算、仍受响应体截断与敏感特征替换。
- **理由**：赏金侦察的请求绝大多数是"读公开情报源 + 读目标页面"，用测试域的写预算与 5 rps
  既不必要又危险；而 crt.sh 这类主机不在 program scope 里，不放行等于侦察功能不可用——
  操作员会去手动 `curl` 绕过平台，那才是真失控。
- **代价**：白名单主机不再受范围判定保护（只受"只读方法"约束），因此该清单必须由操作员显式维护；
  公开情报源上的 POST 类查询 API 用不了（只放只读，宁可功能少一点）。
- **复盘条件**：若出现必须 POST 才能查的情报源，应先加"按主机声明允许的方法"字段，而不是整体放开读写。

---

## D13 · 浏览器动作单独成层，且"未声明即关闭"（2026-12-01）

- **决定**：新增 `policy/browser.go` 与 guard 的 `applyBrowserPolicy`，把浏览器类 MCP
  （chrome-devtools/playwright/puppeteer）的动作按"只读 / 写 / 脚本 / 未知"四类判定；
  `runtime.browser` 未声明时 `enabled: false`，浏览器工具一律拒；新增 `browser-pentest` 域包
  显式打开（允许只读脚本，写动作需测试账号）。
- **理由**：浏览器是执行层的旁路——L1 看的是 shell，L3 看的是代理，而 CDP 可以直连浏览器。
  不判的话"点一下生产按钮"和"跑一段页面代码"都没有任何约束；判了之后至少写入路径有账号与红线约束、
  脚本路径有写痕迹扫描，未知工具默认拒绝（新工具必须先登记分类）。
- **代价**：动作分类靠工具名关键词，MCP 改工具名会导致判 unknown 被拒（宁可误拒，等登记）；
  中文按钮文案依赖补充词表，覆盖不全；动作判定看不到页面实际发出的请求，CDP 直连时
  L3 的范围/预算/响应判定全部失效——所以文档要求浏览器必须挂录制代理，并承认这是缺口。
- **复盘条件**：若上游 MCP 提供稳定的动作 schema（而不是靠工具名），应改为按 schema 判定；
  WebSocket 帧捕获补上后，把页面请求重新纳入 L3 而不是只靠动作层。

---

## D14 · 预算余量只读内存快照，不做持久账本（2026-12-01）

- **决定**：`GET /api/policy/budget` 直接读引擎内存里的 `Budget` 计数器（判定热路径累加），
  按任务跨 host 汇总；接口与前端都明确写出"重启清零"。
- **理由**：预算的作用是**在判定时立刻熔断**，它天然活在热路径上；要落成持久账本就得在每次
  请求/命令前写一次库，给拦截路径加一个数据库往返——与"数据库慢不能卡住判定"的既有约束冲突。
  观测需求（值班看到余量）读内存即可满足，且内存里的数就是判定真正用的数，不会出现"账本与判定不一致"。
- **代价**：重启后计数归零，跨重启的用量不可追溯；要复盘"某任务一共发了多少请求"得看审计流水
  （`policy_decisions.budget` 里带判定时的快照）。
- **复盘条件**：若出现"重启后额度被重新刷满"的实际滥用/争议，或客户要求可审计的预算账本，
  再考虑把计数定期（而非每请求）落库并在启动时恢复。

---

## D15 · 报告与导出共用同一道准入门；矩阵文档由 CI 校验（2026-12-01）

- **决定**：`GET /api/report`（任务报告 Markdown）在渲染前调用与导出相同的
  `enforceFindingGate`；合规矩阵写成 `docs/redev/11-compliance-matrix.md`，
  并由 `internal/docscheck` 解析其中的测试锚点、代码坐标与接口，在 CI 里强制执行。
- **理由**：报告是交付物，和导出一样会把结论交到客户手里；只在导出端点设门，
  等于留了一条"换个按钮就绕过"的路。矩阵如果只写在文档里，半年后必然变成故事——
  把"我们覆盖了第 X 章"变成"这条用例必须存在"，才算工程强制。
- **代价**：有未过门 finding 的任务点"生成报告"会被 409 挡住（这是有意的），
  支持 `force=1&reason=…` 的逃生口；docscheck 会增加文档维护成本（改控制点要同步改表）。
- **复盘条件**：若客户要求"报告先行、准入后补"，把门改成"报告带未过门水印但可下载"，
  但需同时保留逐条原因，且水印必须在正文顶部。

---

## D16 · 报告出厂检查：宽松判定 + 有痕逃生口（2026-12-04）

- **决定**：`required_fields` 分两类校验——有列的字段（title/vuln_class/severity/evidence/summary）
  直接查列；无列字段（repro_steps/cleanup_status/数据最小化/产物/评级依据）只要求报告正文命中
  对应关键词。一洞一报只检测"同一资产 + 同一漏洞类"的重复条目，不判断是否语义上同一个洞。
  未通过 409，`force=1&reason=…` 放行并记日志。
- **理由**：平台不解析 Markdown 语义，过严的正文解析会把合规报告也拦下来——那只会逼人写 force，
  等于把强制变成形式。关键词命中是"这段内容被写到了"的最低证明，把判断权留给人。
  一洞一报同理：语义去重需要理解漏洞，平台只报"疑似重复"，让人决定合并还是说明差异。
- **代价**：报告正文用同义词（如"清理情况"）可能漏判关键词；重复检测对资产未关联的 finding 无效。
- **复盘条件**：若出现"关键词混过去、正文其实没写"的真实案例，升级为结构化报告字段
  （要求报告含固定小节标题）；若出现"语义相同但资产不同"的重复漏检，接入相似度检索。

---

## D17 · 报告后清理：显式触发 + 保留期 + 目录安全带（2026-12-04）

- **决定**：规范 8.4 的清理做成显式动作 `POST /api/policy/artifacts/purge`，
  两种模式：`dry_run` 出清单、`confirm:"PURGE"` 真删。只删授权目录里 mtime 超过
  `purge_grace_days` 的普通文件，不跟随符号链接，不删目录本身；目录若等于平台工作目录、
  是其祖先、家目录、根目录或系统一级目录，一律拒绝。删除结果写入同一条哈希链审计（`L5-purge`）。
  生成报告只在正文提醒"还欠一次清理"，不做隐式删除。
- **理由**：GET 请求产生删除副作用是事故源——报告是经常被反复打开的页面。
  让清理有一次显式的意图表达（confirm），既满足"可强制"，又不把误触变成数据丢失。
  保留期是给"报告刚生成、还要补图"的窗口，不是给遗忘用的。
- **代价**：清理依赖操作员记得调用；报告里只有提醒，不阻塞后续操作。
- **复盘条件**：若出现"报告出了但从没清理"的合规事故，改为在导出后置为待办并在
  `/system/policy` 顶栏常驻，直到清理完成；若保留期误删真实交付物，改为按 task 分级保留。

---

## D18 · 握手强制：平台只认"可追溯的声明"，不替模型说话（2026-12-07）

- **决定**：规范 9.1 的落地方式不是"让平台替模型补一句 [RULES_LOADED]"，而是
  "没有声明就不放行交付物"。声明有两个合法出处：任务模型输出里出现握手串
  （source=agent，由 `taskLLMRuntime` 采集）；或操作员显式确认（source=operator，
  必须写依据 note，写审计 `L5-handshake`）。报告与任务范围导出没有声明即 409，
  `force=1&reason=` 留痕放行。
- **理由**：替模型复述握手串等于伪造合规证据；而"只在提示词里要求"等于没有约束。
  把约束挪到交付物出口，是平台真正能保证的一件事——模型可以不说，但结论出不去。
  两种来源分开记录，是为了不把"操作员读过规范"记成"模型声明过"。
- **代价**：模型不复述时需要人工点一次确认（多一步操作）；`selected` 跨任务导出
  不检查（无法归因到单一任务），由报告路径与逐条导出场景兜住。
- **复盘条件**：若确认入口被当成默认流程（每个任务都靠 operator 兜底），说明提示词
  或模型能力有问题，应改注入方式而非放宽门；若出现"声明了但后续违反红线"，说明
  握手只是形式，需把声明与首轮工具调用绑定。

---

## D19 · 越界连锁抑制按主机记忆，不按任务/路径（2026-12-09）

- **决定**：内网/范围外主机首次被判越界即写入引擎级抑制表（30 分钟 TTL、上限 1024），
  后续请求与命令目标命中即拒（`R1_chain_suppressed`），原因带首次判定；
  ambiguous 不进表，仍走挂起。状态接口暴露最近 20 台。
- **理由**：模型越界失败后会换端口/URL/工具重试同一台主机，每次都是一次 LLM 调用、
  一次 DNS、一条审计——抑制表把"反复试探"变成一次决定。只记已判定越界的主机，
  是因为 ambiguous 是"信息不足"，挂起等客户补充授权才是正解，抑制会让问题解不开。
  30 分钟 TTL 覆盖一轮测试节奏，又不把后来补充授权的主机永久钉死。
- **代价**：多一份进程内状态（重启清零，和预算计数同性质）；跨任务共享，
  即一个任务闻过的主机，另一个任务同一窗口内也会被抑制（同一 engagement 下这是想要的）。
- **复盘条件**：若出现"合法主机被误抑制导致测试停摆"，把 TTL 缩短或在状态页提供手动解除；
  若越界主机数量级大到频繁清表，改为按 engagement 分区并按 last-hit 淘汰。

---

## D20 · 响应侧"命中即停"要有真实代理级用例，且原文不落索引（2026-12-15）

- **决定**：把 `traffic/policy.go` 的响应替换从"有实现"升级为"有真实代理级验收"——
  `TestL3ProxyReplacesSensitiveResponseBeforeRecording` 用 httptest 起真实上游返回 AWS key，
  经 recorder 代理后断言：客户端收到 200 + 平台截断说明（不含原文），`X-ArtEx-Policy` 标明规则，
  流量索引里也查不到原文；对照组 `TestL3ProxyPassesCleanResponseThrough` 断言干净响应原样通过。
  测试专用放宽：去掉 `internal_cidrs_deny`/`metadata_deny` 并把 `127.0.0.1` 写进 scope（仅测试）。
- **理由**：判定层用例证明不了"代理真的在 record 之前替换了"；顺序错了（先落库再替换）
  就会出现"agent 看不到，但数据库里一份原文都在"——5.4 的"不保存不传播"就落空了。
  顺序现在由用例钉死：`applyResponsePolicy` 在 `s.t.record(f)` 之前。
- **代价**：只覆盖非流式（`f.Stream` 跳过）与 `text/*`/JSON 响应；流式/二进制上下文仍靠体积截断。
- **复盘条件**：若出现"响应替换了但 agent 还能看到原文"（如流式、gzip 编码绕过），
  把该场景补成同结构用例并修 `applyResponsePolicy` 的跳过条件。

## D21 · 分类型细则只固化"能从请求本身判定"的三条，其余诚实标 🟡（2026-12-15）

- **决定**：规范第六章 6.1–6.9 里，只把三条能在**单条请求**上判定、且误判代价可接受的边界
  做成硬拒（`policy/type_rules.go`）：6.3 XSS 只准 `console.log`（拒弹窗与外带 cookie）、
  6.1/6.2 批量取数阈值（`limit>100`/`page>20`/`offset>1000`）、6.6 联系方式只认
  `test_accounts[].bound_contact`。其余条款在合规矩阵里继续标 🟡 并写明由什么近似。
- **理由**：6.8（薅羊毛止于"可重复触发"、支付只用测试账号+占位商品）与 6.9（CSRF 用自己账号和
  自己的源）依赖业务语义，机器从 URL/body 判不清——硬造谓词会误杀正常测试（比不拦更糟）。
  6.4/6.5/6.7 已有命令白名单（RCE 只读身份命令）、敏感特征与内网 deny 覆盖，不必重复造。
  规则放在语义分级**之前**：命中的原因（"XSS 只准 console.log"）比"语义判不清 → 全量停止"更准，
  也避免一次弹窗 payload 把整个任务挂起。
- **代价**：XSS 规则对任何 body/query 文本做子串匹配，若目标业务文案本身含 `alert(` 会被误拒；
  批量阈值是经验值（大导出接口可能正常需要 >100 条）；6.6 只认参数名像联系方式的键，
  写进任意 JSON 深层的号码可能漏。离线域包（`e.offline`）跳过本层。
- **复盘条件**：出现"正常请求被 R6_* 误拒"就记录现场并调阈值/键名表；若需逐域开关，
  把规则挪到域包 `semantics` 段而非全局。

## D22 · L2 出网收口从"建议叠加"变成 compose 默认（2026-12-18）

- **决定**：把 internal 网络 + 唯一 egress（squid）直接写进 `docker-compose.yml` 与
  `docker-compose.local.yml` 的默认拓扑；旧 `-f deploy/egress-lockdown/docker-compose.egress.yml`
  保留为幂等兼容 shim；另给 `docker-compose.open-egress.yml` 作明确 opt-out（给 artex/postgres
  再挂一个非 internal 的 `open` 网络）；补 `squid-allowlist.conf` 白名单示例、`verify.sh`、
  `netns-egress.sh` 与 `deploy/egress-lockdown/compose_test.go`（结构断言）。
- **理由**："默认关闭的开关 = 大多数部署没开"：此前要用户记得叠 `-f`，忘了就退回只剩 L3 一层，
  `nmap`/裸 TCP 直接绕过。默认收口后 `docker compose up -d` 一步到位，`verify.sh` 能当场证明
  "无默认路由 / 裸 TCP 被拦 / 经 egress 200"。
- **代价**：默认多一个 egress 容器（需拉 `ubuntu/squid:latest`，拉不到可用 `ARTEX_EGRESS_IMAGE`
  换镜像）；不挂白名单时 egress 是开放代理（README 已写生产要挂 `squid-allowlist.conf`）；
  opt-out 会重新打开 raw-socket 缺口；`netns-egress.sh` 只有 `bash -n`，没在 CI 起网络验证
  （容器路径才是实测过的：2026-12-18 默认栈三项 PASS，opt-out 后直连恢复）。
- **复盘条件**：默认 compose 起不来（egress 镜像拉不到 / 网络冲突）→ 先查 `ARTEX_EGRESS_IMAGE`；
  若部署普遍选择 opt-out → 说明默认值太重，改成安装向导里强制选择而不是默认开。

## D23 · Docker Desktop 端口走 portfwd 转发；README 按「fresh clone 实跑」重写（2026-12-21）

- **决定**：默认 compose 里 artex 不再自己 `ports:`；新增 `portfwd`（`alpine/socat`，同挂 `internal`
  与新的非 internal `edge` 网络）把 `127.0.0.1:8787/8788` 转给 `artex:8787/8788`。compose 透传
  `ARTEX_ENGAGEMENT_FILE` 与 `ARTEX_SETUP_TOKEN`；`.env.example` 补这两项；仓库放 `data/.gitkeep`；
  `verify.sh` 加第 4 条"宿主机 `/api/health` 200"。README 重写为「5 分钟开始（Docker A1–A6 / 源码 B）+
  常见问题 + 域包选择表」，其余章节后移。
- **理由**：2026-12-21 用户 clone 后按 README 起栈，浏览器打不开 127.0.0.1:8787。现场：Docker Desktop
  29.9.3、`docker compose up -d` 四个容器都 Up，但 artex 只显示 `8787/tcp`，`docker inspect` 里
  `HostConfig.PortBindings` 有记录而 `NetworkSettings.Ports` 是空数组 → **只挂 `internal: true` 网络的
  容器不会发布宿主机端口**（用 `nginx:alpine` 单独复现过）。`portfwd` 走一个非 internal 的 `edge`
  网络发布端口，只做两个固定目标的 TCP 转发，不做判定，不是通用代理；单条 `socat` 监听两端口需
  `entrypoint: ["/bin/sh","-c"]`（alpine/socat 的 ENTRYPOINT 是 `socat`）。另：README 之前缺
  Docker 路线的初始化口令/LLM/登录用户名/容器内路径/示例时间窗过期等关键步骤，且源码路线
  `go build` 不带前端；`latest` 镜像还是 v0.3.0（缺 bounty-recon 等）→ 同批发 v0.4.0。
- **代价**：多一个容器（需拉 `alpine/socat`，可用 `ARTEX_PORTFWD_IMAGE` 换源）；宿主机 8787 由
  portfwd 而不是 artex 持有；`edge` 网络给 portfwd 一个出网路径（portfwd 无 shell 命令注入面，只转发）。
  文档快速开始与代码/镜像版本需每次发布保持同步，否则又会"README 说有的镜像里没有"。
- **复盘条件**：Linux 上如果用户希望 artex 直接 `ports:`（少一个容器），可加 compose override 文件
  `docker-compose.direct-ports.yml`；若 Docker Desktop 修复了 internal 网络端口发布，可回到直接发布并
  保留 portfwd 作为备选。下次改 README 先用 fresh clone + `docker compose up -d` 实跑一遍再提交。


## D24 · LLM 预设只做「新建表单的预填」，DeepSeek 三条协议入口都列（2026-12-21）

- **决定**：新增 `GET /api/llm/presets`（`server/llm_presets.go`），返回 DeepSeek 的 Anthropic 兼容 /
  OpenAI 兼容 / Responses API 三条预设（格式、Base URL、默认模型、可选模型 chips、上下文 1000K、思考参数、
  note、Key 申请与官方文档链接）。「系统 → LLM → 新建」顶部按钮组点一下填表；**只改那六个字段**
  （名称仅在新建且未起名/仍是预设默认名时跟随），不清空用户已填的限速/代理/Key；只在**新建**时显示，
  不提供「对已有配置套用预设」；预设不落库，保存仍走 `POST /api/llm/profiles`。
- **理由**：同一服务商在 ARTEX 里有三种协议入口，Base URL 的拼路径规则、思考参数键名完全不同
  （anthropic → `thinking.type` + `output_config.effort`；openai → `thinking.type` + `reasoning_effort`；
  responses → 只有 `reasoning.effort`），填错不是 404 就是静默降级。用户 2026-12-21 明确要求
  「llm 预设添加 deepseek api 的适配」。三条都列是因为：Anthropic 入口是唯一支持 DeepSeek 服务端联网搜索的
  （`server/manager.go` 的 `deepSeekSearchCreds` 直接复用激活配置），OpenAI 入口兼容面广，Responses 入口
  给走 Responses 协议的网关；不替用户选，只在 note 里写清取舍。
- **代价**：DeepSeek 官方改模型名/端点时预设会过时（note 与 `models` 只是提示，可手改；单测只锁 base_url
  与字段契约，不联网验证模型是否存在）；未给 Anthropic / OpenAI 其它厂商加预设（先只做用户点名的 DeepSeek）；
  web mock 模式没有该路由（拉不到就不显示入口）。
- **复盘条件**：用户反映预设填出来跑不通 → 先查 `docs/redev/12-llm-presets.md` 的映射表是否落后于
  norma 的 llm 包；若更多厂商被点名，把 `llmPresets()` 数据化（同一结构加条目）即可，界面不用动。

## D25 · 应用侧出网（LLM / 联网搜索）的「代理留空」回落 `ARTEX_LLM_PROXY`（2026-12-21）

- **决定**：`server/server.go` 新增 `egressProxyOrDefault(proxy)`：显式代理优先，空则取
  `ARTEX_LLM_PROXY`，再空则直连。四处 `agent.ConfigFrom`（`loadLLMConfig`/`loadProfileConfig`/`setLLM`/
  `testLLM`）与联网搜索的两处（`Manager.WebSearchOpts`、`testWebSearch`）全部改用它；
  `GET /api/llm/presets` 增 `proxy_default`，LLM 表单与设置页文案写明「留空 = 用部署默认出口」。
- **理由**：v0.4 把默认 compose 改成 L2 出网收口（artex 只挂 internal 网络，唯一出口是 egress），
  compose 导出了 `ARTEX_LLM_PROXY=http://egress:3128`，但只有无 DB profile 的 `agent.FromEnv` 路径读它；
  UI 建的 profile 留空 = 直连 → 用户点完 DeepSeek 预设 + 测试连接直接得到
  `lookup api.deepseek.com on 127.0.0.11:53: server misbehaving`。**默认栈必须开箱可用**：
  要么逼用户手填 `http://egress:3128`（"又缺这个"），要么让「留空」的语义对齐部署事实（走默认出口）。
  选后者；显式代理仍优先，宿主直跑不设该 env 时留空仍是直连，不改变老行为。
- **代价**：`ARTEX_LLM_PROXY` 从「env 路径专用」变成「所有空代理的默认出口」，语义上略超出字面；
  配置文件里显式写 `proxy: ""` 无法再表达"强制直连"（要直连就在 host 上跑或别设该 env）。
  文案与 `proxy_default` 接口让"留空"的含义在 UI 可见，避免隐形默认。联网搜索的独立代理同此。
- **复盘条件**：若同时需要「默认出口 + 个别配置强制直连」，给 Profile 加三态（继承 / 无 / 自定义）或
  单独 `ARTEX_WEBSEARCH_PROXY`；若 agent 侧（工具 bash 出网）出现同样的 DNS 现象，说明还有出网路径没接
  默认出口，按同一 `egressProxyOrDefault` 原则排查（`ARTEX_GLOBAL_PROXY` 由 L3 代理兜底）。

## D26 · WebSocket 业务流量走代理侧钩子捕获 + 判定，不引 CDP shim（2026-12-30）

- **决定**：用 go-mitmproxy 已支持的 WebSocket 钩子把 WS 纳入 L3：`traffic/ws.go` 的 `Requestheaders`
  只处理 `Upgrade: websocket` 的 HTTPS 升级（`DecideWSHandshake` 非 allow → `f.Response` 403 +
  `X-ArtEx-Policy` + 落索引，攻击者不再升级）；`WebSocketStart/Message/End` 把连接与帧写进 SQLite
  `ws_connections` / `ws_frames`。`policy/ws.go`：`DecideWSHandshake`（stop-all → 时间窗 → 越界抑制 →
  范围 → 握手路径语义 → 预算 +1）与 `CheckWSFrame`（c2s 帧 `Classify`：A/B→`R1_destructive`、ClassDeny、
  HighRisk→`R9_money`；s2c 帧 `InspectResponse` 敏感信息即停；`CheckHost` 复查；unknown 不挂起）。
  新增 `GET /api/traffic/ws`、`GET /api/traffic/ws/frames?id=`；`DeleteHost`/`DeleteAll` 一并删 WS 表。
- **理由**：README 下一步第 1 条本来是"CDP WebSocket 帧捕获（小 CDP shim）"，但经代理的 WS 流量（WSS、
  明文 ws 经 CONNECT）本来就在 go-mitmproxy 的视野里，库已有钩子——不引新通道、不引 CDP shim 就能覆盖
  "工具走代理"的主路径（浏览器、curl、脚本都走 L3 代理），同一出口、同一份审计、同一套预算；CDP shim
  还需另起协议通道并防直连绕过，先做代理路径。
- **边界（诚实）**：① `WebSocketMessage` 钩子没有返回值、转发用的是局部 msg → 帧级**拦不住**，只能
  `denied` 标记 + `L3-ws` 审计；② 只有 WSS 升级能握手拦；明文 `ws://` 走 `httpsDialLazyAttack` 嗅探 →
  `webSocketHandler.handle`，没有前置钩子，只能事后记录（且 path 为空，只有 CONNECT host）；③ 帧判定的
  unknown 不挂起（否则页面每开一个 WS 都可能全量停止）；④ task 上下文与现有 L3 一致恒 `""`；⑤ CDP 直连
  不经代理仍不在覆盖内。
- **代价**：SQLite 多两张表（帧负载截断 4 KB）；WS 帧写与 `record` 共用 `wmu`；只有握手计一次
  `total_requests_per_task`（帧数不是预算维度，防长连接吃光额度；以后要限再加 counter）。
- **复盘条件**：若要"拦住某条业务帧"，只能靠握手规则/操作员挂起（Stop-All）或换能返回 error 的 WS 代理；
  若 CDP 直连成主要路径，补 CDP shim（`Network.webSocketFrameReceived` / `webSocketFrameSent`）。

## D27 · 蓝队检测工程域（blue-detect）：Sigma 子集本地回放，规则质量不代替人（2026-12-30）

- **决定**：P4 蓝队域第一刀做成 `blue-detect` 域包（离线、零出网、`scope.local_paths` 授权日志目录、
  `R14_evidence_modify` / `R15_rule_publish` 两条红线、禁外传命令，与 source-audit 同构）+ 新包
  `detecteval/`（Sigma 子集：selection 字段映射/列表、`|contains|startswith|endswith|re|all`、
  and/or/not/括号、`1 of selection*` / `any of` / `all of` / `all of them`）+ `POST /api/detect/replay`
  （`rule` + `log_path` → `total`/`matched`/`matches[]` 带 1 起始行号；`log_path` 必须落在
  `scope.local_paths` 内；未启用规范执行层 409；日志上限 64 MB，默认回 20 条最多 100 条）。
- **理由**：P4 的"检测工程"最缺的不是生成规则（模型很会写），是**验证**——字段拼错或条件永远为假，
  报告里照样写"可检出"。回放让平台自己跑样本、给行号，把"能检出"变成可复算证据；选 Sigma 子集而不是
  接 sigma-cli/后端，是因为纯 Go、无外部依赖、可单测，且能明确报"超出子集"而不是静默不命中。
  路径授权复用 `localScopeRoots` / `resolveInRoots`（与源码位置核对同一套），不新开文件读取口子。
- **边界（诚实）**：① 不是完整 Sigma：聚合/关联、`timeframe`、CIDR/通配字段值、多修饰符链未实现，
  `detection.timeframe` 被忽略；② 只判"规则在样本上命中哪几行"，不评规则质量/覆盖/误报率，也不进
  三道准入门（findings 门仍是 vulngate）；③ 没有 UI（先用 curl/API）；④ blue-detect 的
  R14/R15 沿用 source-audit 的 `deny_when` 谓词字面（红线按谓词生效，不是按 id）。
- **代价**：多一个包（detecteval + 测试）要维护；Sigma 语义不完备意味着"回放通过"只覆盖子集。
- **复盘条件**：若要覆盖关联/时间窗，接 sigma-cli 或换后端回放并把 detecteval 定位成"快检"；
  若要 UI 检测规则工作台，再加页面；若蓝队域要进三道门，再定义检测规则的准入门（覆盖率/误报）。

---

# 下一步（自主执行顺序）

1. **CDP 直连时的 WebSocket 帧捕获**：代理路径（WSS 握手 + 帧记录/判定，2026-12-30，见 D26）已落地；
   剩下 chrome-devtools-mcp 走 CDP 直连、不经代理时——需要小 CDP shim（`Network.webSocketFrameReceived`）。
2. **P4 其余**：多域报告、测评台（XBOW 104）；蓝队检测工程后续——完整 Sigma/后端回放、从红队作业
   自动产出检测规则、agentic 攻击者检测规则包（`blue-detect` + `detecteval` 已落地，见 D27）。
3. 规范 6.8/6.9（资金/CSRF）与 3.x 计数器、5.x 样本仍是声明式近似（见 11 §3）。
4. 首启引导：未配 LLM / 未启用策略时在页面上直接提示（现在只在日志里），减少"任务不跑"的困惑。
