#!/usr/bin/env bash
# L2 出网收口验收：默认 compose 起栈后跑这三件事，必须全部成立：
#   1) artex 容器没有默认路由（只有 internal 网段的 route）
#   2) 裸 socket 直连外网失败（Network is unreachable）
#   3) 经 egress（squid）的 HTTP 请求成功
#
# 用法：
#   docker compose up -d            # 默认就会起 egress 与 internal 网络
#   ./deploy/egress-lockdown/verify.sh [compose-project]
#
# compose 项目名默认是目录名（artex）；用 -p 指定过就把它作为参数传进来。
set -euo pipefail

PROJECT="${1:-artex}"
CT="$(docker compose -p "$PROJECT" ps -q artex 2>/dev/null | head -1 || true)"
if [ -z "$CT" ]; then
  echo "找不到项目 $PROJECT 的 artex 容器（先 docker compose up -d，或用 -p 指定项目名）" >&2
  exit 2
fi

fail=0
pass() { echo "  PASS  $1"; }
bad()  { echo "  FAIL  $1"; fail=1; }

echo "== 1) 容器路由：不应有默认路由 =="
routes="$(docker exec "$CT" sh -c 'cat /proc/net/route' || true)"
if echo "$routes" | awk 'NR>1 && $2=="00000000" {found=1} END {exit !found}'; then
  bad "artex 有默认路由（L2 未生效）：$(echo "$routes" | awk 'NR>1{print $1,$2}' | tr '\n' ' ')"
else
  pass "artex 无默认路由（只有 internal 网段）"
fi

echo "== 2) 裸 socket 直连外网必须失败 =="
out="$(docker exec -i "$CT" python3 - <<'PY' 2>&1 || true
import socket
try:
    socket.create_connection(("1.1.1.1", 443), timeout=5)
    print("LEAK")
except Exception as e:
    print("BLOCKED", type(e).__name__, e)
PY
)"
if echo "$out" | grep -q "BLOCKED"; then
  pass "裸 TCP 被拦：$out"
else
  bad "裸 TCP 没被拦（L2 未生效）：$out"
fi

echo "== 3) 经 egress 代理的 HTTP 必须成功 =="
out="$(docker exec -i "$CT" python3 - <<'PY' 2>&1 || true
import urllib.request
op = urllib.request.build_opener(urllib.request.ProxyHandler({"http": "http://egress:3128"}))
try:
    r = op.open("http://example.com", timeout=15)
    print("OK", r.status)
except Exception as e:
    print("ERR", type(e).__name__, e)
PY
)"
if echo "$out" | grep -q "^OK 2"; then
  pass "经 egress:3128 的 HTTP 成功：$out"
else
  bad "经 egress 代理失败：$out"
fi

echo "== 4) 宿主机入口：http://127.0.0.1:8787/api/health 应 200 =="
code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/api/health || true)"
if [ "$code" = "200" ]; then
  pass "宿主机 127.0.0.1:8787 可达（portfwd 转发生效）"
else
  bad "宿主机 127.0.0.1:8787/api/health 返回 ${code:-无响应}：docker compose ps 看 portfwd 是否在跑；Docker Desktop 下只挂 internal 网络的容器发布不了端口，默认 compose 靠 portfwd 转发"
fi

if [ "$fail" -ne 0 ]; then
  echo "L2 出网收口验收失败" >&2
  exit 1
fi
echo "L2 出网收口验收通过"
