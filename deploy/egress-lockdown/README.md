# L2 出网强制：把容器出口收口到唯一代理（**默认已开启**）

> 对应 `docs/redev/04-policy-engine.md` §2 的 L2，以及规范"红线 8（数据只能进报告通道）"。
> 目的：**让 raw socket 也出不去**。只靠 L3（mitmproxy addon）有一个致命缺口——
> `nmap`、自定义 TCP、reverse shell 这类不认 `HTTP_PROXY` 的连接会直接绕过判定。
> 这里用 Docker `internal` 网络让容器**没有默认路由**，唯一出口是 egress 代理容器。

从 v0.4 起，`docker-compose.yml` 与 `docker-compose.local.yml` **默认**就是这个拓扑：
`docker compose up -d` 起来就收口，不需要再叠 `-f deploy/egress-lockdown/...`。
§"怎么关闭" 给了 opt-out 文件（明确知道风险再用）。

## 结构

```
┌────────────── internal（internal: true，无外网）──────────────┐
│  artex  ──HTTP_PROXY──►  traffic 录制代理 ──上游──►  egress │
│    │                                              │        │
│    └──► postgres                                  │        └──► 互联网（唯一出口）
└───────────────────────────────────────────────────┘
        ▲  portfwd（socat，同时挂 internal + edge）把 127.0.0.1:8787/8788 转给 artex

- `artex` 与 `postgres` 只接 `internal`，没有默认路由 → `nmap`/裸 TCP/直连 IP 全部不可达；
- 所有 HTTP(S) 走 ARTEX 自己的录制代理（L3 判定），代理再把上游指到 `egress`
  （`ARTEX_GLOBAL_PROXY=http://egress:3128`）；
- LLM 调用走 `ARTEX_LLM_PROXY=http://egress:3128`（同一个唯一出口）。

**为什么还有 `portfwd`**：Docker Desktop 29.x（macOS）实测——只挂 `internal: true` 网络的容器
**不会**发布宿主机端口（`docker inspect` 里 `HostConfig.PortBindings` 有记录，但
`NetworkSettings.Ports` 是空的 `{"8787/tcp":[]}`，`docker ps` 只显示 `8787/tcp`，`curl 127.0.0.1:8787` 连不上）。
所以 artex 自己不 `ports:`，改由 `portfwd`（`alpine/socat`，同时挂 `internal` 与一个普通的
`edge` 网络）把 `127.0.0.1:8787 → artex:8787`、`127.0.0.1:8788 → artex:8788` 转进去。
它只做这两个固定目标的 TCP 转发，不做任何判定，也不是通用代理。Linux 上同样走 portfwd，行为一致。

## 用法（默认开启）

```bash
# 仓库根目录
cp .env.example .env          # 填 POSTGRES_PASSWORD
docker compose up -d          # 默认就起 artex + postgres + egress + portfwd，网络是 internal
```

`docker-compose.local.yml`（本地 build）同理，也默认收口。

### 验收（一条命令）

```bash
./deploy/egress-lockdown/verify.sh artex     # 项目名默认 artex，-p 指定过就传它
```

脚本做四件事并逐项 PASS/FAIL：① artex 容器没有默认路由；② 裸 socket 直连 `1.1.1.1:443`
被 `Network is unreachable` 拦住；③ 经 `egress:3128` 的 HTTP 200；④ 宿主机 `127.0.0.1:8787/api/health` 可达
（这条抓的就是 Docker Desktop 下"容器起来了但端口没发布"的坑）。也可以手动跑：

```bash
docker compose exec artex sh -c 'cat /proc/net/route'      # 只应看到 internal 网段
docker compose exec artex python3 -c 'import socket; socket.create_connection(("1.1.1.1",443),timeout=5)'
#   → OSError: [Errno 101] Network is unreachable
docker compose exec artex python3 - <<'PY'
import urllib.request
op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://egress:3128"}))
print(op.open("http://example.com", timeout=15).status)      # 200
PY
```

> 2026-12-18 实测记录（默认 compose，镜像 v0.2.0）：无默认路由 PASS、裸 TCP `Network is
> unreachable` PASS、`egress:3128` HTTP 200 PASS；叠 opt-out 文件后 artex 出现默认路由、
> 直连 `1.1.1.1:443` 成功（反证 opt-out 真的生效）。

## 怎么关闭（opt-out）

明确只在离线实验室 / 内网靶场 / 接受残留风险时用：

```bash
docker compose -f docker-compose.yml \
  -f deploy/egress-lockdown/docker-compose.open-egress.yml up -d
```

它会再给 artex/postgres 挂一个非 internal 的 `open` 网络 → 有默认路由、可直连互联网
（L3 的 raw-socket 缺口重新打开）。恢复收口：不带 `-f` 重新 `up -d`。
旧命令 `-f docker-compose.yml -f deploy/egress-lockdown/docker-compose.egress.yml`
仍然可用（兼容 shim，幂等）。

## 生产：给 egress 加出站白名单

默认 egress 是 `ubuntu/squid:latest` 的出厂配置——internal 网段可经它访问任意外网，
被拿下后仍是一个开放代理。生产把同目录 `squid-allowlist.conf` 挂进去，只放行
**授权目标 + 模型厂商**（示例里是 `.example.com`、`.anthropic.com`、`.openai.com`、
`.deepseek.com`、`.googleapis.com`，按 engagement 增删）：

```yaml
# docker-compose.override.yml
services:
  egress:
    volumes:
      - ./deploy/egress-lockdown/squid-allowlist.conf:/etc/squid/squid.conf:ro
```

改完 `docker compose up -d egress` 重建。改完先校验语法（需要 Docker）：

```bash
docker run --rm -v "$PWD/deploy/egress-lockdown/squid-allowlist.conf:/tmp/squid.conf:ro" \
  --entrypoint squid ubuntu/squid:latest -k parse -f /tmp/squid.conf
```

（这份配置在 Squid 6.13 / ubuntu/squid:latest 上实跑 `-k parse` 通过。）

## 裸机 / 非 compose：netns 脚本

没有 compose 时用 `deploy/egress-lockdown/netns-egress.sh`（Linux + root + iproute2 + nftables）：
建 netns，只给一条指向 egress 的默认路由，nftables OUTPUT 默认 drop，只放行 lo、
到 egress 的 tcp/3128 与 DNS 53。

```bash
sudo ./deploy/egress-lockdown/netns-egress.sh up inet 10.200.0.1 3128
sudo ./deploy/egress-lockdown/netns-egress.sh exec inet -- env \
  ARTEX_GLOBAL_PROXY=http://10.200.0.1:3128 ARTEX_LLM_PROXY=http://10.200.0.1:3128 ./artex
sudo ./deploy/egress-lockdown/netns-egress.sh show inet
sudo ./deploy/egress-lockdown/netns-egress.sh down inet
```

前置：宿主机需 `net.ipv4.ip_forward=1` 且允许 FORWARD 到 egress 代理（或把 egress 代理
就跑在宿主机上）。**该脚本无法在本仓库 CI 里起网络验证**（只有 `bash -n` 语法检查）。
容器部署请直接用默认 compose，不要用这个脚本。

## 限制（必须知道）

1. **代理容器本身不做范围判定**。它只是"唯一出口"，范围/语义/预算仍在 ARTEX 的 L3
   与 guard 的 L1 上执行。若有人绕过 L3 直接配了 `ARTEX_GLOBAL_PROXY` 之外的出口，
   `internal` 网络会拦住。
2. **DNS**：`internal` 网络下外部域名仍可解析（Docker 内嵌 DNS 转发），所以"能解析但连不上"
   是预期现象；不要把它误当成放行。
3. **egress 是开放代理**：不加 `squid-allowlist.conf` 时 internal 网段能经它访问任意外网。
4. **opt-out 会重开 raw socket 缺口**：见上面"怎么关闭"。
5. 结构断言钉在 `deploy/egress-lockdown/compose_test.go`（CI 跑）：默认 compose 的
   artex/postgres 只能挂 internal、egress 必须同时挂 internal+egress、代理变量默认指向
   `http://egress:3128`、opt-out 文件必须真的接 `open` 网络。谁把网格改回 bridge 了会红。
