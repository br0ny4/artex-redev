<div align="center">

# ARTEX-redev

**ARTEX 的二次开发版（fork）** · 授权范围内的 AI 安全作业台

从「一条指令打到穿」走向「有硬边界的作业台 + 离线分析域」：在线授权测试、二进制逆向、
源码审计、恶意样本分析、蓝队检测，共用一套策略执行层与证据链。

[![ci](https://github.com/br0ny4/artex-redev/actions/workflows/ci.yml/badge.svg)](https://github.com/br0ny4/artex-redev/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26-00ADD8.svg)](go.mod)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](docs/redev/05-decisions.md)

</div>

---

> **第一次用？** 直接看 [5 分钟开始](#5-分钟开始照做就行)：A1–A6 跟着敲完，你会得到一个能登录、能配模型、
> 能建任务、带授权范围与出网收口的实例。报错对照 [常见问题](#卡住了常见问题)。
> 想知道"这是什么、为什么 fork、和上游差在哪"：看 [这是什么](#这是什么) 往下。

## 5 分钟开始（照做就行）

推荐 **Docker** 路线（A）：数据库、出网收口、端口转发全都替你配好，两条命令起栈。
要改代码或不想用 Docker，看 [路线 B](#b--源码运行要改代码--不想用-docker)。

### 你需要什么

| 路线 | 前提 |
|---|---|
| **A · Docker（推荐）** | Docker Desktop，或 Linux 上的 Docker Engine + Compose v2（`docker compose version` 有输出）；能访问 ghcr.io 与 Docker Hub；空闲磁盘约 3 GB |
| **B · 源码** | Go 1.26+、Node 20+（推荐 22，自带 npm）、rsync；PostgreSQL 16（没有就用 B 里那一行 `docker run` 起） |

### A · Docker（推荐）

#### A1. clone → 填一个密码 → 起栈

```bash
git clone https://github.com/br0ny4/artex-redev.git
cd artex-redev
cp .env.example .env      # 打开 .env，把 POSTGRES_PASSWORD=change-me-please 改成你自己的密码（唯一必填）
docker compose up -d      # 首次会拉 4 个镜像（artex / postgres / egress / portfwd），等 20–60 秒
```

> `.env.example` 里 `ARTEX_TAG` 已钉在本次发布（`v0.5.1`），所以新 clone 不会捡到本机残留的旧 `latest` 缓存；
> 以后升级把 `ARTEX_TAG` 改成新版本（或 `latest`）再 `docker compose pull && docker compose up -d`。

确认起来了：

```bash
docker compose ps                     # 期望 4 个容器 Up：artex、postgres(healthy)、egress、portfwd
curl -s http://127.0.0.1:8787/api/health
# {"ok":true,"service":"artex","version":"0.5.0"}
```

> 之前装过旧版、或 `curl` 回来 `"version":"0.3.0"` / 页面上没有新功能？`docker compose up -d` 只在本地**没有**镜像时才拉；
> `latest` 缓存旧了要先 `docker compose pull && docker compose up -d`（或 `.env` 里固定 `ARTEX_TAG=v0.5.1`）。
>
> 为什么有 4 个容器：`postgres` 是数据库；`egress` 是唯一出网口（squid，默认就收口，见 [L2 出网收口](#l2-出网收口默认开启)）；
> `portfwd` 只负责把宿主机 `127.0.0.1:8787/8788` 转发进 `artex`。Docker Desktop 下，只挂 `internal`
> 网络的容器发布不了端口，所以 artex 不自己发布端口，统一走 portfwd——这是默认拓扑的一部分，不需要你动手。

#### A2. 拿初始化口令，设置管理员密码

```bash
docker compose logs artex | grep 初始化口令
# [auth] 初始化口令（首次 /setup 需要；可用 ARTEX_SETUP_TOKEN 覆盖）：5f3c…（32 位十六进制）
```

浏览器打开 <http://127.0.0.1:8787> → 粘贴口令 → 设管理员密码 → 进入控制台。
以后登录：**用户名固定 `ARTEX`**（登录页已填好），密码是你刚设的。

- 不想翻日志：在 `.env` 里加 `ARTEX_SETUP_TOKEN=你自定的口令`，再 `docker compose up -d`。
- 忘了密码：`./reset-password.sh -m docker`。

#### A3. 配一个 LLM（不配的话任务不会跑）

界面：**系统 → LLM → 新建**。表单顶部有服务商预设，**用 DeepSeek 就直接点**：

| 预设 | 协议 | Base URL | 何时选 |
|---|---|---|---|
| **DeepSeek · Anthropic 兼容** | Anthropic | `https://api.deepseek.com/anthropic` | 推荐首选；**要用 DeepSeek 官方联网搜索就必须选它**（设置 → 联网搜索 → DeepSeek 官方） |
| DeepSeek · OpenAI 兼容 | OpenAI | `https://api.deepseek.com/v1` | 兼容面广，但该端点不支持服务端联网搜索 |
| DeepSeek · Responses API | OpenAI Responses | `https://api.deepseek.com` | 仅当你的网关/工具链走 Responses 协议时 |

点预设会填好格式、Base URL、模型（`deepseek-flash`，可改 `deepseek-v4-pro`）与思考参数（`thinking=enabled`、
`effort=high`），**你只需要补 API Key** → 「测试连接」→ 保存 → **在卡片上点「设为激活」**（新建不会自动激活）。
预设只是预填，任何字段都能再改；细节见 [`docs/redev/12-llm-presets.md`](docs/redev/12-llm-presets.md)。
不点预设也可以手填「名称 / 格式（Anthropic 或 OpenAI）/ 模型 / Base URL / API Key」。

> **「代理」一栏留空 = 用部署默认出口，不是直连。** 默认 Docker 栈里 `artex` 只挂 `internal` 网络、
> 没有直连外网（L2 出网收口），所以 LLM 请求必须经 `egress`。配置里的「代理」留空时服务端会自动使用
> `ARTEX_LLM_PROXY`（默认 compose 里是 `http://egress:3128`），面板上也会直接把留空的含义写成
> 「留空 = 用部署默认出口 …」——**点预设 + 填 API Key 就能连通**，不用手填代理。只有本机直跑（没有
> `ARTEX_LLM_PROXY` 环境变量）时留空才是直连。要换别的出口就在「代理」里显式填。
> 设置 → 联网搜索的「独立出口代理」同理：留空 → 同一个默认出口。

也可以写进 `.env`（选一种；改完 `docker compose up -d`）：

```bash
ANTHROPIC_API_KEY=sk-ant-...
# 或 OpenAI 兼容网关：
OPENAI_API_KEY=sk-...
ARTEX_LLM_PROVIDER=openai          # anthropic | openai
ARTEX_LLM_MODEL=gpt-4o
ARTEX_LLM_BASE_URL=https://api.openai.com/v1
```

没配好时日志里会有一行 `no LLM provider configured`，任务不会跑。

#### A4. 跑第一个任务

**任务 → 新建任务** → 填「描述」（测什么、背景）与「目标」（要达成什么）→ 开始。

> 此时还没启用规范执行层（见 A5），平台保持上游行为：只记录不拦截。**真要对授权目标动手，先做 A5。**

#### A5. 启用规范执行层（做授权测试 / 离线分析前必做）

不启用也能跑，但范围 / 语义 / 预算 / 审计都不生效（启动日志会写 `未配置 ARTEX_ENGAGEMENT_FILE`）。
启用 = 在 `data/` 放一份**部署上下文** + 在 `.env` 里指向它（Docker 里写**容器内路径** `/app/data/...`）：

```bash
# 1) 抄一份模板（在线授权测试用 web-pentest；其它六种域包见「该用哪个域包」）
cp policy/web-pentest/deployment-context.example.yaml data/engagement.yaml

# 2) 编辑 data/engagement.yaml：
#    - window.starts_at / ends_at 改成覆盖【现在】的时间窗
#      （模板里是 2026-11 的示例，过期后每条请求都会被 R0_out_of_window 拒）
#    - scope.domains / test_accounts / report.channel / artifacts.dir 按你的授权填

# 3) .env 里加一行（注意是容器内路径），重建 artex 让它生效
echo 'ARTEX_ENGAGEMENT_FILE=/app/data/engagement.yaml' >> .env
docker compose up -d
docker compose logs artex | grep policy | tail -5
```

看到这两行即成功：

```
[policy] 已启用 engagement=ENG-2026-001 模式=hard 规范版本=2.5 握手串="[RULES_LOADED v2.5]"
[policy] 规范执行层已启用：强制开启流量录制（否则 L3 判定会被绕过）
```

之后打开 **系统 → 规范执行**（`/system/policy`）：状态、挂起、判定流水、审计链校验都在这。

#### A6. 验收 L2 出网收口（建议跑一次）

```bash
./deploy/egress-lockdown/verify.sh artex    # 参数 = compose 项目名（默认是目录名）
# 4 条 PASS：无默认路由 / 裸 TCP 被拦 / 经 egress 200 / 宿主机 8787 可达
```

### B · 源码运行（要改代码 / 不想用 Docker）

```bash
# 1) 起一个本地 PostgreSQL（用你已有的也可以；记住 DSN）
docker run -d --name artex-pg -p 5433:5432 -e POSTGRES_PASSWORD=artex -e POSTGRES_DB=artex postgres:16-alpine
export ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:5433/artex?sslmode=disable'

# 2) 一键构建：npm ci → 前端静态导出 → 同步到 server/webui/dist → 内嵌进二进制
./build.sh                # 产物：dist/artex-<os>-<arch>/artex（Windows 为 .exe）

# 3) 启动（默认只监听 127.0.0.1:8787；初始化口令打印在终端）
./dist/artex-darwin-arm64/artex     # 换成你的 os/arch，例如 linux-amd64、windows-amd64/artex.exe
```

之后同 A2–A6；启用规范执行层用 shell 环境变量 + 宿主机路径：

```bash
export ARTEX_ENGAGEMENT_FILE=./policy/web-pentest/deployment-context.yaml
./dist/artex-darwin-arm64/artex
```

- 若改用手工 `go build -o artex ./cmd/artex`：能编译，但**不带前端**，页面会显示
  「前端未内嵌到此二进制」——要带 UI 必须 `-tags embedui` 且 `server/webui/dist` 存在（`./build.sh` 都做了）。
- 只开发前端：`cd web && npm run dev`（API 仍需 `./artex` 在 8787）。
- 需要 Go 1.26（见 `go.mod`）；Windows / 其它 shell 用等价的 export 写法。

### 卡住了？常见问题

| 症状 | 原因与解法 |
|---|---|
| `docker compose up` 报 `required variable POSTGRES_PASSWORD is missing` | 没 `cp .env.example .env`，或没改里面的 `POSTGRES_PASSWORD`（唯一必填项） |
| `docker compose up` 报 `Bind for 127.0.0.1:8787 failed: port is already allocated` | 8787 被别的栈/程序占着（`lsof -nP -iTCP:8787 -sTCP:LISTEN`）。停掉占用者或改 `portfwd.ports` 左半；**已冲突过再重试仍打不开** → `docker compose up -d --force-recreate portfwd`（首次失败时 portfwd 只挂上了 internal 网络，`up -d` 不会自动重建它） |
| `127.0.0.1:8787` 打不开 | 先 `docker compose ps` 看 4 个容器是否都 Up（首启等 20–60 秒）；`curl -s http://127.0.0.1:8787/api/health` 应为 200；不行看 `docker compose logs artex`。端口只绑回环，远程访问要改 `portfwd.ports` 的绑定 |
| 日志 `[policy] 未配置 ARTEX_ENGAGEMENT_FILE` | `.env` 里没加 `ARTEX_ENGAGEMENT_FILE=`，或文件不在 `./data/engagement.yaml`；Docker 必须写容器内路径 `/app/data/engagement.yaml` |
| `/api/health` 版本是 0.3.0 / 日志 `[policy] 未启用：…未知域包` | 镜像不是最新（本机 `latest` 缓存旧了；v0.3.0 没有 bounty-recon 等新域包）：`docker compose pull && docker compose up -d`，或 `.env` 里设 `ARTEX_TAG=v0.5.1` |
| 页面显示「前端未内嵌到此二进制」 | 你是源码 `go build` 的，没带 `-tags embedui` 或没先构建前端；用 `./build.sh`（路线 B）或 Docker |
| 不知道初始化口令 / 填口令 403 | `docker compose logs artex \| grep 初始化口令`；或 `.env` 里设 `ARTEX_SETUP_TOKEN=` 后 `docker compose up -d` |
| 登录报「用户名或密码错误」 | 用户名固定大写的 `ARTEX`；忘了密码 → `./reset-password.sh -m docker` |
| 任务不跑 / 日志 `no LLM provider configured` | 还没配 LLM：系统 → LLM → 新建 → **设为激活**（A3） |
| 测试连接报 `连接失败: dial tcp: lookup api.deepseek.com on 127.0.0.11:53: server misbehaving` | 容器里直连外网失败（127.0.0.11 是 Docker 内嵌 DNS，没有上游可达）。默认 Docker 栈没有直连外网，LLM 必须经 `egress`：**v0.5.1 起「代理」留空会自动回落 `ARTEX_LLM_PROXY`（默认栈即 `http://egress:3128`）**，升级即可（`docker compose pull && docker compose up -d`）。v0.5.0 及更早：在 LLM 配置的「代理」里填 `http://egress:3128` → 保存 → 测试连接；或换直连环境先跑 `docker compose -f docker-compose.yml -f deploy/egress-lockdown/docker-compose.open-egress.yml up -d`（放弃出网收口） |
| 联网搜索「测试搜索」失败 / DNS 解析失败 | 同上一行：搜索端点也要出网。v0.5.1 起「设置 → 联网搜索 → 独立出口代理」留空会自动用 `ARTEX_LLM_PROXY`；更早版本手填 `http://egress:3128`。DeepSeek 官方联网搜索不经本机代理，由其服务端执行 |
| 每个请求都 `R0_out_of_window` | `data/engagement.yaml` 的 `window` 没改（模板是 2026-11 的示例时间） |
| 一直挂起 `SCOPE_UNCERTAIN` | 目标不在 `scope.domains` 或 DNS 解析失败。去 **系统 → 规范执行** 看挂起问题并答复；在授权范围内就补进 scope 再 `docker compose up -d` |
| 导出 409（0day 准入） | 三道门没补齐：PoC ≥2 次复现 + ≥5 条反例 + ≥3 次跨源撞车（平台代检记录要有人复核）。到漏洞详情 →「准入」页录入；要出草稿用 `force=1&reason=…` |
| 改了 `.env` / engagement 不生效 | `docker compose up -d` 重建（`restart` 不会重读 `.env`）；只改 engagement 文件则 `docker compose restart artex` |
| 8787 被占用 | 改 `docker-compose.yml` 里 `portfwd.ports` 的左半：`"127.0.0.1:18787:8787"` |
| 拉不动 ghcr / egress / portfwd 镜像 | `.env` 里设 `ARTEX_IMAGE=`、`ARTEX_EGRESS_IMAGE=`、`ARTEX_PORTFWD_IMAGE=` 换源 |
| 想放开直连（opt-out） | `docker compose -f docker-compose.yml -f deploy/egress-lockdown/docker-compose.open-egress.yml up -d`，见 [`deploy/egress-lockdown/README.md`](deploy/egress-lockdown/README.md) |
| 想彻底重来 | `docker compose down -v`（连数据库一起删）→ `docker compose up -d` |

### 该用哪个域包（选包 → 模板 → 启用）

| 你要做什么 | 域包（`engagement.pack`） | 模板文件（都在 `policy/<包>/`） |
|---|---|---|
| 授权网站 / 接口渗透测试（可以打点） | `web-pentest` | `deployment-context.example.yaml` |
| 赏金 / 众测前期侦察（只看不动） | `bounty-recon` | 同上 |
| 浏览器 / 单页应用（CDP 工具） | `browser-pentest` | 同上 |
| 二进制逆向 / 固件 / 需要动态运行样本 | `binary-re` | 同上 |
| 源码审计 / 0day 挖掘 | `source-audit` | 同上 |
| 恶意样本批量分诊（不执行） | `malware-triage` | 同上 |
| 蓝队检测工程（Sigma 规则 + 本地日志回放） | `blue-detect` | 同上 |

Docker 通用启用步骤（源码路线把 `data/engagement.yaml` 换成 `./policy/<包>/...` 并 `export`）：

```bash
cp policy/<包>/deployment-context.example.yaml data/engagement.yaml
# 编辑 data/engagement.yaml：至少填授权时间窗 + scope
#   web-pentest / bounty-recon / browser-pentest → scope.domains
#   binary-re / malware-triage                 → scope.domains（情报源）+ scope.local_paths（样本目录）
#   source-audit / blue-detect                 → scope.local_paths
echo 'ARTEX_ENGAGEMENT_FILE=/app/data/engagement.yaml' >> .env
docker compose up -d && docker compose logs artex | grep "已启用"
```

`engagement.pack` 在 yaml 里（模板已填好）；`GET /api/policy/status` 的 `pack` 与 **系统 → 规范执行**
页面会显示当前生效的域策略。未知包名在启动时直接报错，不会静默回退。各域包细则见
[七个域包](#七个域包详解)。

---

## 深入：规范执行层与域包

### 执行层拦什么（启用策略后）

只填一个部署上下文文件（[A5](#a5-启用规范执行层做授权测试--离线分析前必做)），平台就在三个出口强制判定：

| 出口 | 行为 |
|---|---|
| **L1** 命令/工具 | 扫描器未审批、内联解释器、RCE 只读白名单、敏感文件读取、命令目标越界 → 拦截 |
| **L3** 请求 | 范围外 / 删除类 / 覆盖类 / 资金类 / 未标注测试账号 → **不发包**，回平台管控 403 |
| **L3** 响应 | 源码、配置、密钥、超限响应 → 截断，原文不进模型上下文 |
| **L3** WebSocket | 握手（WSS）范围外 → 403 不升级；帧逐条判定：客户端删除/覆盖/资金语义 → 标 `denied` + 审计（**已发出的帧拦不回**）；服务端敏感帧 → 标 `denied` |
| **L2** 出网 | 容器只有 `internal` 网络（无默认路由）+ 唯一 egress squid；`nmap`/裸 TCP 也出不去 |

查看判定与证据链：`GET /api/policy/status`、`/api/policy/decisions`、`/api/policy/chain`。

**WebSocket 业务流量**（`policy/ws.go` + `traffic/ws.go`，2026-12-30 起）：握手走 `DecideWSHandshake`
（stop-all → 时间窗 → 越界抑制 → 范围 → 握手路径语义 → 预算 +1），拒绝就回 403 + `X-ArtEx-Policy`、不升级；
建连后每帧走 `CheckWSFrame`（c2s 按语义分级 / s2c 走 `InspectResponse` 敏感即停，unknown **不**挂起，免得每个
页面 WS 都变全量停止）。**能拦的是 WSS 握手；帧只能事后标记**——go-mitmproxy 的钩子没有返回值，而且明文
`ws://` 经 CONNECT 隧道嗅探的路径没有前置钩子。记录：`GET /api/traffic/ws`、`GET /api/traffic/ws/frames?id=…`；
`DELETE /api/traffic/hosts`（或 `/api/traffic/all`）会把该 host 的 WS 记录一并清掉。CDP 直连（不经代理）仍不在覆盖内。

**需要人确认时全量停止**（规范 7.3）：范围归属不明 / 接口语义判不清 / 预算耗尽时，平台挂起整个
engagement，把问题原样转给操作员；未获明确答复前所有请求与命令都被挡下。挂起时还会**暂停正在运行
的任务**（等答复可能几小时，不暂停就是空烧 token），答复并恢复后自动续跑——只续跑因挂起被暂停的
任务，操作员自己暂停的不动。

页面入口：**系统 → 规范执行**（`/system/policy`）——答复挂起、看判定流水、校验审计链；
仪表盘顶部会在全量停止时亮红，系统状态卡显示执行层状态与当前域包。

```bash
curl /api/policy/holds                        # 看当前挂起与问题
curl -X POST /api/policy/holds/{id}/answer \
     -d '{"answer":"已确认在授权范围内","resume":true}'   # 明确答复后才恢复
```

### 七个域包详解

#### web-pentest（在线授权测试）

在线域的红线按请求本身判定：范围外 / 归属不明 / 删除覆盖类 / 资金类 / 未标注测试账号的写操作都直接拦；
响应命中源码、配置、密钥时替换成平台说明，原文不进模型。测试账号写在 `test_accounts`，
写操作要标注账号。模板：`policy/web-pentest/deployment-context.example.yaml`。

#### binary-re（离线逆向 / 固件 / 恶意代码）

逆向与病毒分析不做 HTTP 测试，红线也不同（不能把样本送外网、不能在业务主机上跑样本），
所以是一套独立域包：

```bash
cp policy/binary-re/deployment-context.example.yaml data/engagement.yaml
# 填：产物目录（scope.local_paths）、情报源（VT/MB/OTX）、沙箱声明、授权时间窗
# .env: ARTEX_ENGAGEMENT_FILE=/app/data/engagement.yaml
docker compose up -d                     # 启动日志会打印 pack=binary-re
```

- 出网只允许情报回源（其余全禁）；`wine`/`qemu` 等能在宿主机跑样本的工具默认禁用；
- 情报查询 200 次/任务、1 rps；送检（upload/submit/detonate）归 D 类需显式授权，未声明即拒绝；
- 离线域包**不需要录制代理即可启动**（在线域没有代理直接拒绝启动），录制默认关、可随时开；
- 离线/本地域只守**宿主机边界**，不按在线作业边界高频拦截：
  - **始终拒绝**：`rm -rf /`、`dd of=/dev/sda`、`mkfs`、`shutdown`、`chmod -R 777 /`（含藏在
    `python -c` 载荷里的同类动作）；直接执行 `scope.local_paths` 内的样本/被审计脚本；
    读 `~/.ssh/id_rsa`、`/etc/shadow` 这类宿主机凭据。
  - **离线域放行**（`runtime.host_boundary`）：`python -c` 做一次性计算、样本里出现 `shadow`/`.env`
    字样（敏感判定只认路径形态）、命令连 `127.0.0.1` 本地辅助服务。
  - 仍有边界在人工侧：经脚本/编码把产物外传，依赖 L2 出网白名单阻挡目的地。

详见 [`docs/redev/07-domain-packs.md`](docs/redev/07-domain-packs.md) §2.2。

#### source-audit（源码审计 / 0day 挖掘）

授权范围是**目录清单**而不是域名：

```bash
cp policy/source-audit/deployment-context.example.yaml data/engagement.yaml
# 填：scope.local_paths（只读副本目录）、产物目录、报告出口、授权时间窗
```

- 默认**零出网**：审计工具（semgrep / Joern / ast-grep / rg / tree-sitter）本地跑，只有报告通道可用；
  需要拉规则/查 CVE 要显式加白名单。
- 被审计源码只读：原地改源码命中红线，补丁与 PoC 只能写进产物目录。
- `ssh`/`scp`/`rsync`/`nc`/`curl`/`wget` 等外传类命令默认禁用；`git push` 归 D 类需显式授权。
- 接 `semgrep mcp` / 本地 MCP 审计服务器见 [MCP 工具模板](#mcp-工具模板逆向--审计工具)；工具调用仍走 guard 判定。
- **提交 0day 前必须过三道门**（漏洞详情 → 「准入」页录入，或直接调接口）：一份可复现的 PoC
  （≥2 次连续复现）、≥5 条反例、≥3 次跨 ≥2 类信息源的撞车比对；未过门的 finding 导出报告
  会被 409 拦下。规则见 [`docs/redev/08-0day-pipeline.md`](docs/redev/08-0day-pipeline.md)。
- **结论从哪来可回溯**：Worker 发现可疑点先用 `add_candidate` 登记候选（位置 + 入口→sink 路径），
  平台逐跳核对——在线域每跳必须是真实抓到的流量 id，离线域必须是授权目录内的源码位置（行号有效）——
  再算可达性；之后 `report_finding` 带 `candidate_id` 转为结论，任务页「候选」Tab 看证据链。
- **撞车比对可让平台代检**：平台真的请求 NVD 与 CISA KEV，命中条目落库并标注「平台代检」；
  是否同一个漏洞仍由人复核并留下复核人/依据（未复核会阻断导出）。
- **PoC 可让平台代跑**：填 `expect_status`（可选 `expect_body_contains`）后点「平台重放」，
  平台经录制代理真实发包（仍受范围/语义/预算判定），按机器实测抬高复现次数并用真实流量 id 回填证据。

#### malware-triage（样本分诊）

批量钓鱼/勒索样本的第一小时：不执行样本，只做"是什么、什么家族、什么能力、IOC 清单"。

```bash
cp policy/malware-triage/deployment-context.example.yaml data/engagement.yaml
```

- **一律不执行样本**（`R13 execute_sample_at_all`）：需要动态行为请换 `binary-re` 并走沙箱审批。
- 出网只允许情报回源；样本本体不得上传未声明的第三方服务（`R12`）。
- 分诊工具（file/hash/strings/exiftool/olevba/capa/YARA/FLOSS/diec）默认可用；
  `wine`/`qemu`/`gdb`/`strace` 默认禁用。
- 预算更紧：情报查询 100 次/任务（批量分诊时每个样本都要省着查）。

#### bounty-recon（在线侦察：只看不动）

赏金/众测的日常是"先测绘、后打点"：子域、JS、接口、变化监控。侦察域把这段工作从
`web-pentest` 里分出来，用更紧的读写比与更低速率。

```bash
cp policy/bounty-recon/deployment-context.example.yaml data/engagement.yaml
# 填 program scope（domains 支持 *.example.com 通配）、授权窗口、报告通道
```

- **只看不动**：不申请测试账号，C/D/E 类（写）动作在语义层没有合法通道，直接拒；
  预算里 `vuln_samples`、`send_actions` 都是 0。
- **公开情报源只读**：`crt.sh` / `urlscan.io` / `otx.alienvault.com` 在 egress 白名单里，
  只放行 GET/HEAD/OPTIONS（`R8_intel_read`）；向其 POST/写入直接拒（`R8_egress_write`）。
- **更慢的读**：默认 4000 次/任务、3 rps、并发 2；扫描器（nuclei/nmap/masscan/zmap…）默认禁用。
- **通配授权**：`*.example.com` 按 scope 规则匹配，归属不明仍按范围外、必要时全量停止。

#### browser-pentest（浏览器 / 单页应用测试）

浏览器工具不走 shell，CDP 还可能直连浏览器——不判就是一条绕过执行层的通道。浏览器出口
单独判定：只读动作放行、写动作要测试账号、页面脚本只准只读取证写法、未知工具一律拒。

```bash
cp policy/browser-pentest/deployment-context.example.yaml data/engagement.yaml
# 填登录态测试资产（app.example.com / api.example.com）与 2 个测试账号
```

- **动作三分类**：`take_snapshot`/`navigate_page` 等只读；`click`/`fill`/`submit` 等写动作；
  `evaluate_script`/`browser_run_code` 是脚本。未知工具先拒，登记分类后再放行。
- **脚本只读取证**：`console.log`/读 DOM 可以；出现 `fetch(`、`localStorage.setItem`、
  `document.cookie=`、表单提交等写痕迹直接拒。
- **写动作要账号**：没有 `test_accounts` 就拒（`R5_not_test_account`）；按钮文案命中
  删除/注销/支付/提现这类红线也拒（中文文案靠补充词表兜底）。
- **必须挂录制代理**：CDP 直连时页面请求绕开代理，L3 范围/预算/响应判定全部失效。
  把浏览器代理指向 ARTEX 录制代理，否则只剩动作判定一层。
- **边界**：WebSocket 帧级流量还抓不到（需 CDP shim），前端 0day 的"能点不能看"是已知缺口。

#### blue-detect（蓝队检测工程 / Sigma 规则回放）

目标不是网络资产，而是**本地日志 / 告警 / 流量证据**；产物是**检测规则**与可复算的回放结论。
与 `source-audit` 同构：离线（不强制录制代理）、零出网、`scope.local_paths` 目录清单授权；
原始证据只读（`R14_evidence_modify`）、把规则发布到远端等同外发（`R15_rule_publish`）。

```bash
cp policy/blue-detect/deployment-context.example.yaml data/engagement.yaml
# 填 scope.local_paths：挂载进容器的日志/告警/规则目录（原始证据只读）
```

- **规则回放**：`POST /api/detect/replay`，输入 `{"rule": "<Sigma YAML>", "log_path": "evidence/auth.jsonl"}`
  （`log_path` 必须在 `scope.local_paths` 内；未启用规范执行层时 409，不能当任意文件读取用）。
  返回 `total` / `matched` / `matches[]`（1 起始行号 + 事件原文，默认最多 20 条，可设 `max_matches`）。
- **只覆盖 Sigma 子集**：`selection` 字段映射/列表、`|contains|startswith|endswith|re|all`、
  `and/or/not`、括号、`1 of selection*` / `any of` / `all of` / `all of them`；`condition` 可写在
  `detection` 里或顶层。**超出子集直接 400 报错**（未知修饰符/选择器/括号不配对），不会静默当"不命中"。
- **不判规则好不好**：它只回答"在这批样本上命中了哪几行"。规则质量与报告结论仍由人或
  报告流程负责；`detection.timeframe` 被忽略，聚合/关联语义未实现——完整规则请跑 `sigma-cli` 或
  后端回放。

#### MCP 工具模板（逆向 / 审计工具）

**系统 → MCP → 工具模板** 里预置了 9 个常用服务器，点"使用"会预填命令与参数，保存前可改：

| 类别 | 模板 | 说明 |
|---|---|---|
| 逆向 | radare2 MCP（MIT）、IDA MCP（idalib 无头）、IDA MCP（Hex-Rays 官方）、Ghidra MCP（无头）、ReVa | 只读反汇编/反编译、函数与 xref、结构体重命名；IDA 两个模板需商业授权（IDA 8.3+/9.4+） |
| 浏览器 | Playwright MCP、Chrome DevTools MCP | 前端挖掘与网络/性能取证；两者都不是安全边界，工具调用仍走 guard 审批 |
| 审计 | Semgrep MCP | 规则化 SAST、变体搜索 |
| 情报 | VirusTotal MCP（托管 http） | 样本/域名/IP 情报；哈希会外发，客户内部样本先确认授权 |

模板只做预填，**不替你决定命令**：这些工具自身在快速演进，每条模板都带安装方式与注意事项。
工具接进来后仍受 L1 判定约束（内联解释器、敏感文件读取、目标越界等），不是绕开策略的旁路。

### L2 出网收口（默认开启）

只靠代理挡不住 `nmap`/裸 TCP。`docker compose up -d` **默认**就把容器出口收口到唯一 egress 代理
（`internal` 网络无默认路由 + `egress` squid，代理变量默认指向它）：

```bash
docker compose up -d                       # 默认就收口，不需要叠 -f
./deploy/egress-lockdown/verify.sh artex   # 四条验收：无默认路由 / 裸 TCP 被拦 / 经代理 200 / 宿主机 8787 可达
```

生产建议再给 egress 挂 `deploy/egress-lockdown/squid-allowlist.conf` 出站白名单；
明确知道风险要放开直连时叠 `deploy/egress-lockdown/docker-compose.open-egress.yml`（opt-out）。
裸机部署用 `netns-egress.sh`（netns + nftables default drop）。
原理、验收、白名单与限制见 [`deploy/egress-lockdown/README.md`](deploy/egress-lockdown/README.md)。

---

## 这是什么

本仓库是开源项目 **ARTEX v0.3.15**（作者 [Autumn-27](https://github.com/AUTUMN-27)）的
**二次开发（fork）版本**，依 **AGPL-3.0** 继续开源。

- **上游已于 2026-10-08 闭源并删除仓库**，本仓库基于其最后一个开源版本（v0.3.15，2026-10-07）；
- 本仓库与原作者、版权方**无关**，不代表其立场，也不提供任何商业版本；
- 上游 README 原文存档在 [`README.upstream.md`](README.upstream.md)，改动说明见 [`NOTICE`](NOTICE)。

> ⚠️ **不要使用任何第三方预构建镜像。** 上游下线后已出现带 root 后门的镜像
> （`tomicdd/artex`，9000+ 次拉取），详见 [`docs/redev/01-abuse-and-status.md`](docs/redev/01-abuse-and-status.md)。
> 本仓库的镜像只从本仓库源码构建，并走 GHCR。

## 为什么做这个 fork

ARTEX 自 2026-08 起被多个威胁行为者当作攻击基础设施使用：FBI 于 2026-11-13 发布
FLASH 通报，全球金融/政府/科技/国防等行业受影响；公网上有 1400+ 台无鉴权控制台可被接管。
这件事本身说明两件事：

1. **自主 Agent 的能力是真的**（正因如此才需要它）；
2. **上游的安全边界是假的**——授权范围校验已被移除、无规则命中即放行、LLM 裁判失败即允许、
   默认监听所有网卡、未认证即可抢占实例。

所以这个 fork 不做"更强的攻击工具"，而是把**边界做成真的**，并把能力从"在线打点"扩展到
安全从业者真正的工作面（挖洞、逆向、审计、样本、蓝队）。

## 与上游的差异

| 方面 | 上游 v0.3.15 | 本仓库 |
|---|---|---|
| 模块路径 | `github.com/Autumn-27/artex` | `github.com/br0ny4/artex-redev` |
| 授权范围（RoE） | **已移除**，无范围校验 | `engagement` 数据模型 + 网络层强制（L2）+ 代理层语义判定（L3） |
| 默认放行 | 无规则命中 → 放行；裁判失败 → allow | 启用策略后**默认拒绝**；判不清 → 挂起问询 |
| 监听地址 | `:8787` 全网卡 | **`127.0.0.1:8787`**（compose 同样只绑回环） |
| 登录爆破 | 无限制 | 同 IP 10 分钟失败 5 次 → 锁 15 分钟 |
| 流量录制 | 可关闭（关掉即绕过一切代理层判定） | 启用策略后**强制开启且不可关闭**；无代理则拒绝启动（离线域包除外） |
| 响应内容 | 原样交给模型 | 命中源码/配置/密钥 → **截断，原文不进上下文** |
| 审计 | 工具调用审计环 | 判定全量落 `policy_decisions`（hash chain），可校验完整性 |
| 文档 | — | `docs/redev/`：滥用态势、代码地图、工具选型、策略引擎设计、决策记录 |

更细的差异见 [`docs/redev/09-diff-from-upstream.md`](docs/redev/09-diff-from-upstream.md)（逐项对照）
与 [`docs/redev/05-decisions.md`](docs/redev/05-decisions.md)（决策记录）。

## 定位与守则

上游的骨架（多角色编排、探索图、全量流量录制、findings 与流量快照绑定）我们**一行没改**——
那是它真正的价值，也是"结论可回放到具体请求"的前提。这个 fork 只在两根轴上收紧：

1. **边界为真**：没有授权记录就发不出包，判不清就全量停止，录制不可关闭；
2. **证据机器化**：0day 结论必须过三道门（PoC 可复现 + ≥5 条反例 + ≥3 次跨源撞车比对），
   其中 PoC 可由平台经录制代理重放、撞车检索可由平台代查 NVD / CISA KEV。

为什么这样切、守什么/改什么、以及诚实的风险登记，见
[`docs/redev/10-positioning.md`](docs/redev/10-positioning.md)。该文档里的代码坐标、接口与
测试锚点由 `internal/docscheck` 在 CI 里校验——改代码不改文档会红，避免"定位"变成过时叙事。

## 进展与计划

> 本节**每次提交都更新**：记录"现在到哪、下一步做什么"。最近更新：2026-12-30（**P4 蓝队域第一刀**：`blue-detect` 域包 + `detecteval` Sigma 子集本地回放 + `POST /api/detect/replay`，读文件受 `scope.local_paths` 授权，见 05 D27）。此前同日：WebSocket 业务流量纳入 L3（WSS 握手 403 + 帧级记录/审计，05 D26）；2026-12-21 v0.5.1 修默认 Docker 栈下 LLM / 联网搜索的代理回落，v0.5.0 加 DeepSeek 服务商预设（[12](docs/redev/12-llm-presets.md)）。
> 状态：✅ 已完成 · 🚧 进行中 · 📋 计划中

### 当前状态

- **版本线**：**Fork-0.5.1 已发布**（5 平台二进制 + GHCR 多架构镜像，`latest` 即 v0.5.1；相对 v0.5.0 修了默认 Docker 栈里 LLM / 联网搜索的代理回落，相对 v0.4.0 多了 DeepSeek LLM 预设）。
- **开箱可用**：fresh clone → `cp .env.example .env` → `docker compose up -d` 四容器起栈（artex / postgres / egress / portfwd），
  `curl 127.0.0.1:8787/api/health` 即刻 200；`verify.sh` 四条验收通过（2026-12-21 实测）。
  Docker Desktop 下只挂 `internal` 网络的容器不发布宿主机端口 → 改由 `portfwd`（socat）转发
  `127.0.0.1:8787/8788`；`ARTEX_ENGAGEMENT_FILE` / `ARTEX_SETUP_TOKEN` 进 compose env，
  `data/.gitkeep` 随仓库存在（之前 fresh clone 没有 data 目录）。
- **域包（7 个）**：`web-pentest`（在线测试）、`bounty-recon`（在线侦察，只看不动）、
  `browser-pentest`（浏览器/单页应用）、`binary-re`（离线逆向）、`source-audit`（源码审计）、
  `malware-triage`（样本分诊）、`blue-detect`（蓝队检测工程 + Sigma 子集本地回放）。
- **执行层**：L1 命令出口（含宿主机边界）、浏览器动作出口（只读/写/脚本三分类）、
  L2 出网收口（**默认开启**）、L3 请求/响应判定、预算与 Stop-All、哈希链判定审计；
  未配置 engagement 时保持上游行为。
- **证据链**：三道准入门（PoC 可复现 ≥2 次 / 反例 ≥5 条 / 跨源撞车 ≥3 次且复核留痕，未复核阻断）；
  候选与逐跳可达性工件（证据由平台核对，不采信自称）。
- **可观测**：`GET /api/policy/budget` 返回按任务的预算余量（仪表盘与 `/system/policy` 有进度条，内存计数，重启清零）。
- **首响应握手**：任务模型输出里采集 `[RULES_LOADED v2.5]`，没有声明则报告/导出 409，`force=1&reason=` 留痕放行。
- **L3 响应替换端到端**：命中即停的响应在回到 agent 前就被换成平台说明，且替换发生在落库之前。
- **越界连锁抑制**：范围外主机一旦判过越界记进抑制表（30 分钟 TTL），后续请求与命令直接拒。
- **分类型细则（规范第六章）**：XSS 只准 `console.log`、禁翻页拉全量、禁向真实用户联系方式发消息
  （`policy/type_rules.go`，在线域生效）。
- **报告后清理**：`POST /api/policy/artifacts/purge`（先 `dry_run` 再 `confirm:"PURGE"`），审计链留痕。
- **报告出厂检查**：`required_fields` 与一洞一报在报告/导出两条交付路径上强制。
- **合规对账**：`docs/redev/11-compliance-matrix.md` 逐条对照规范条款到验收用例，由 docscheck 在 CI 校验。
- **前端**：`/system/policy` 规范执行操作台、仪表盘停止横幅/拦截统计/预算余量、漏洞详情「准入」页、
  任务详情「候选」页。
- **LLM 预设**：新建模型配置时一键预填 DeepSeek 三种协议入口（`GET /api/llm/presets`；Anthropic 兼容那条
  是唯一支持 DeepSeek 服务端联网搜索的；思考参数按协议的 `thinking.type` / `reasoning_effort` / `reasoning.effort`
  分别填好）。预设只预填不落库，保存仍走原接口。
- **WebSocket 业务流量纳入 L3**：代理侧 HTTP Upgrade 握手（WSS）走 `DecideWSHandshake`——范围/时间窗/预算照旧，
  带删除/覆盖语义的握手路径直接 403 不升级；连接建立后每一帧都判定并落 SQLite（`ws_connections` / `ws_frames`）：
  客户端→服务端帧按 A–F 语义分级（`delete` 等标 `denied` 并计 `L3-ws` 审计），服务端→客户端帧走敏感信息即停。
  `GET /api/traffic/ws` 与 `GET /api/traffic/ws/frames?id=…` 可查（帧负载截断 4 KB）。**帧级拦不住**（mitmproxy
  的 `WebSocketMessage` 钩子没有返回值，被拒的帧已经发出，只做标记+审计）；明文 `ws://` 只能事后记录。
- **默认栈开箱连通（v0.5.1）**：UI 建的 LLM 配置与联网搜索的「代理」留空时自动回落 `ARTEX_LLM_PROXY`
  （默认 compose 即 `http://egress:3128`）；此前留空=直连，在只挂 internal 网络的容器里必 DNS 失败
  （`127.0.0.11:53 server misbehaving`）。显式填的代理仍然优先；本机直跑且没设该 env 时留空照旧直连。
  面板会显示「留空 = 用部署默认出口 …」。根因与取舍见 05-decisions D25。

### 里程碑

| 阶段 | 内容 | 状态 |
|---|---|---|
| P0 | 安全硬化：默认回环、登录限速、fail-closed 开关、镜像自建 | ✅ |
| P1 | 内核：engagement 数据模型、**域包（domain pack）抽象**、产物模型扩展 | ✅ 域包抽象已落地（[07](docs/redev/07-domain-packs.md)） |
| P1.5 | **规范执行层**：L1 命令/工具、L3 请求与响应、L2 出网强制、判定审计链 | ✅ |
| P1.6 | hold 生命周期（全量停止 → 操作员答复 → 恢复 → 任务暂停/续跑）、操作台 | ✅ |
| P1.7 | `/api/auth/init` 一次性 setup token + 前端配合 | ✅ |
| P2 | 离线域包：`binary_re`、`source_audit`、`malware_triage`；离线域只守宿主机边界 | ✅ |
| P2.5 | 0day 流水线：候选 → 可达性 → 触发验证 → **三道准入门** | ✅ 门与候选均落地（[08](docs/redev/08-0day-pipeline.md)） |
| P3 | 在线域包：`web_pentest` ✅、`bounty_recon` ✅、`browser_pentest` + CDP 浏览器动作判定 ✅、WebSocket 帧捕获（代理路径）✅ | ✅ |
| P4 | 蓝队域包（检测工程 + agentic 攻击者检测规则）、多域报告、测评台（XBOW 104） | 🚧 `blue-detect` + `detecteval` Sigma 本地回放 ✅；其余 📋 |

### 下一步（按优先级）

1. **CDP 直连时的 WebSocket 帧捕获**：代理路径（WSS 握手 + 帧记录/判定，2026-12-30，见 05 D26）已落地；
   剩下 chrome-devtools-mcp 走 CDP 直连、不经代理时——需要小 CDP shim（`Network.webSocketFrameReceived`）。
2. **P4 其余**：多域报告、测评台（XBOW 104）；蓝队检测工程的后续——完整 Sigma/后端回放
   （`detecteval` 目前是子集）、从红队作业自动产出检测规则、agentic 攻击者检测规则包。
3. 规范 6.8/6.9（资金/CSRF）与 3.x 计数器、5.x 样本仍是声明式近似，见 [`docs/redev/11-compliance-matrix.md`](docs/redev/11-compliance-matrix.md) §3。
4. 安装体验继续打磨：首启引导（未配 LLM / 未启用策略时的页面提示）、Windows 原生支持说明。

已落地的实现与"为什么这么定"记录在 [`docs/redev/05-decisions.md`](docs/redev/05-decisions.md)；
设计细节见 [`docs/redev/04-policy-engine.md`](docs/redev/04-policy-engine.md)。

---

## 目录结构

```
agent/       Agent 运行时：目标拆解 → 规划 → 执行 → 复测
policy/      规范执行层：范围/语义分级/预算/命令/响应检查/审计（纯 Go，可单测）
             web-pentest/  在线测试域包（授权范围/测试账号/扫描器审批）
             bounty-recon/ 在线侦察域包（只看不动/情报源只读/扫描器突发 0）
             browser-pentest/ 浏览器域包（动作只读/写/脚本三分类，写需测试账号）
             binary-re/    离线二进制分析域包（情报回源白名单/禁宿主模拟器/送检审批）
             source-audit/ 源码审计域包（目录清单授权/零出网/禁外传命令）
             malware-triage/ 样本分诊域包（一律不执行样本/情报回源/批量分诊预算）
             blue-detect/   蓝队检测工程域包（日志目录清单授权/零出网/规则发布红线）
detecteval/  检测规则回放引擎（Sigma 子集：selection/修饰符/and-or-not/quantifier）
             patterns/secret.txt   敏感特征（RE2）
traffic/     录制代理（mitmproxy）+ L3 判定出口
guard/       工具调用前置钩子（L1：命令出口 + 浏览器动作出口）
intercept/   可配置拦截规则 + 人工审批
db/          PostgreSQL（schema.sql 幂等迁移）
server/      HTTP API / 任务引擎 / MCP 编排 / 通知 / 策略 API
web/         Next.js 前端
deploy/      部署补充（egress-lockdown = L2 出网强制：默认 compose 收口 + 验收脚本/白名单/netns 脚本）
docs/redev/  设计与决策文档（必读；12 为 LLM 预设说明）
skills/      内置 skill
data/        运行时数据（挂载到容器 /app/data；engagement.yaml、产物、密钥都在这里）
```

## 合规与边界

- **许可证**：AGPL-3.0（见 [`LICENSE`](LICENSE)）。修改后分发、或通过网络提供服务，须按 §5/§13
  提供完整对应源码并保留版权声明；本仓库不提供闭源商用授权。
- **允许用途**：**仅限获得明确书面授权的资产**，或本地隔离环境中的研究与样本分析。
- **明确不做**：免杀/规避检测、反取证、无人工确认的自动化利用、"输入目标列表即自动出洞"、
  大规模凭据窃取与数据外传。这些既是上游被滥用的核心机制，也会让项目无法辩护。
- **不提供担保**：按现状提供，使用者自负全部法律责任。
- **上游附加条款**：上游 README 声明"禁止任何实际测试（含授权资产）"，与本 fork 的授权测试定位
  存在张力；AGPL 本身不限制用途，但请在动手前自行完成法律评估。

## 维护

- 分支：`main` 保持可构建、可测试；功能在 `feat/*` 分支开发后合入。
- 提交规范：`type(scope): summary`（feat/fix/refactor/docs/test/chore/security）。
- 每个安全相关改动**必须带回归测试**；策略层改动还要补合规矩阵用例。
- **每次提交都要更新 README「进展与计划」**（当前状态 / 里程碑 / 下一步），保证文档不是过时叙事。
- 改 README 里的命令/路径后，请在 fresh clone 上照做一遍（v0.4.0/0.5.0 的快速开始就是这么验的）。
- 提交前跑：`go build ./... && go vet ./... && go test ./...`（需要 PostgreSQL；CI 的串行策略与
  已知 flake 清单见 [`docs/redev/06-ci.md`](docs/redev/06-ci.md)）。
- 安全问题请走私密渠道（见 [`SECURITY.md`](SECURITY.md)），不要公开提 issue。

## 致谢

上游 [ARTEX](https://github.com/Autumn-27/ARTEX) 作者 Autumn-27，以及 ScopeSentry、norma 等
上游组件；设计参考了 AIxCC 参赛系统、Strix、Google Big Sleep / Naptime 等公开工作（见
[`docs/redev/02-tooling-survey.md`](docs/redev/02-tooling-survey.md)）。
