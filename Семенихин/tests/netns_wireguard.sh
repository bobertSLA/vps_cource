#!/usr/bin/env bash
set -euo pipefail

tmp=$(mktemp -d)
node="cwn$$"
a="cwa$$"
b="cwb$$"
cleanup() {
  for ns in "$a" "$b" "$node"; do ip netns del "$ns" 2>/dev/null || true; done
  rm -f -- "$tmp/"{node,a,b}.{key,pub}
  rmdir -- "$tmp"
}
trap cleanup EXIT
umask 077
for name in node a b; do wg genkey | tee "$tmp/$name.key" | wg pubkey > "$tmp/$name.pub"; done
for ns in "$node" "$a" "$b"; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  ip -n "$ns" link add wglab type wireguard
done
ip -n "$node" link add a0 type veth peer name link0 netns "$a"
ip -n "$node" link add b0 type veth peer name link0 netns "$b"
ip -n "$node" addr add 192.168.11.1/24 dev a0
ip -n "$node" addr add 192.168.12.1/24 dev b0
ip -n "$node" link set a0 up
ip -n "$node" link set b0 up
ip -n "$node" addr add 10.18.0.1/24 dev wglab
ip netns exec "$node" wg set wglab listen-port 51820 private-key "$tmp/node.key"
ip -n "$node" link set wglab up
ip netns exec "$node" sysctl -w net.ipv4.ip_forward=0
for spec in "$a a 11 2 1" "$b b 12 3 2"; do
  read -r ns name segment host id <<< "$spec"
  ip -n "$ns" addr add "192.168.$segment.2/24" dev link0
  ip -n "$ns" link set link0 up
  ip -n "$ns" addr add "10.18.0.$host/24" dev wglab
  ip netns exec "$ns" wg set wglab private-key "$tmp/$name.key" peer "$(cat "$tmp/node.pub")" \
      endpoint "192.168.$segment.1:51820" allowed-ips 10.18.0.0/24
  ip -n "$ns" link set wglab up
  ip netns exec "$node" python3 -c 'import sys; from agent.main import WireGuard; WireGuard("wglab").apply({"id": int(sys.argv[1]), "material": sys.argv[2]})' "$id" "$(cat "$tmp/$name.pub")"
  ip netns exec "$ns" ping -c 1 -W 3 10.18.0.1
done
if ip netns exec "$a" ping -c 1 -W 2 10.18.0.3; then exit 1; fi
ip netns exec "$node" python3 -c 'import sys; from agent.main import WireGuard; WireGuard("wglab").remove({"material": sys.argv[1]})' "$(cat "$tmp/a.pub")"
if ip netns exec "$a" ping -c 1 -W 2 10.18.0.1; then exit 1; fi