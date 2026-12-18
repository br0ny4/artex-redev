#!/usr/bin/env bash
# 裸机 / 非 compose 部署的 L2 出网收口：netns + nftables default drop
#
# 前提：Linux、root、iproute2、nftables。egress 代理（squid 或等价物）已在别处
# 跑着（宿主机上的 compose egress 容器，或另一台机器）。
#
# 用法：
#   sudo ./netns-egress.sh up   <netns> <egress-ip> [egress-port] [dns-ip]
#   sudo ./netns-egress.sh exec <netns> -- <command...>     # 在 netns 里跑 artex
#   sudo ./netns-egress.sh show <netns>
#   sudo ./netns-egress.sh down <netns>
#
# 之后给 artex 配：ARTEX_GLOBAL_PROXY=http://<egress-ip>:<egress-port>
#                  ARTEX_LLM_PROXY=http://<egress-ip>:<egress-port>
#
# 设计：netns 里只有一条默认路由指向宿主 veth；nftables OUTPUT 默认 drop，仅放行
# lo、到 egress 的 tcp/<port>、到 DNS 的 53。raw socket/nmap/直连 IP 全部出不去。
# 放行名单写死在 chain 里——要改就改这个脚本再重跑 up。
set -euo pipefail

usage() { sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }

cmd="${1:-}"; shift || true
case "$cmd" in
  up)
    ns="${1:?netns 名}"; egress="${2:?egress 代理 IP}"; port="${3:-3128}"; dns="${4:-$egress}"
    hostveth="artex-${ns}-h"; nsveth="artex-${ns}-n"
    # 已存在就删了重建，保证幂等
    ip netns del "$ns" 2>/dev/null || true
    ip link del "$hostveth" 2>/dev/null || true
    ip netns add "$ns"
    ip link add "$hostveth" type veth peer name "$nsveth"
    ip link set "$nsveth" netns "$ns"
    ip addr add 10.200.254.1/30 dev "$hostveth"
    ip link set "$hostveth" up
    ip netns exec "$ns" ip addr add 10.200.254.2/30 dev "$nsveth"
    ip netns exec "$ns" ip link set "$nsveth" up
    ip netns exec "$ns" ip link set lo up
    ip netns exec "$ns" ip route replace default via 10.200.254.1
    ip netns exec "$ns" nft 'delete table inet art' 2>/dev/null || true
    ip netns exec "$ns" nft -f - <<NFT
add table inet art
add chain inet art out { type filter hook output priority 0; policy drop; }
add rule inet art out oif lo accept
add rule inet art out ip daddr $egress tcp dport $port accept
add rule inet art out ip daddr $dns udp dport 53 accept
add rule inet art out ip daddr $dns tcp dport 53 accept
add rule inet art out ct state established,related accept
NFT
    echo "netns $ns 就绪：唯一出口是 $egress:$port（DNS $dns:53）"
    echo "在 netns 里跑 artex： sudo $0 exec $ns -- ./artex"
    echo "注意：宿主机需转发（net.ipv4.ip_forward=1）且允许 FORWARD 到 egress 代理。"
    ;;
  exec)
    ns="${1:?netns 名}"; shift
    [ "${1:-}" = "--" ] && shift
    [ "$#" -gt 0 ] || usage
    exec ip netns exec "$ns" "$@"
    ;;
  show)
    ns="${1:?netns 名}"
    ip netns exec "$ns" ip route
    ip netns exec "$ns" nft list chain inet art out 2>/dev/null || true
    ;;
  down)
    ns="${1:?netns 名}"
    ip netns del "$ns" 2>/dev/null || true
    ip link del "artex-${ns}-h" 2>/dev/null || true
    echo "netns $ns 已删除"
    ;;
  *) usage ;;
esac
