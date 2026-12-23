#!/usr/bin/env bash
# Runs the tests against a real OpenSASE quick start container. Usage: scripts/acceptance.sh [version]
set -euo pipefail
cd "$(dirname "$0")/.."
image="ghcr.io/yuky2020/opensase-quickstart:${1:-1.2.0}"
name="opensase-tf-acc-$$"
tmp="$(mktemp -d)"
trap 'docker rm -fv "$name" >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
docker run -d --name "$name" --cap-add NET_ADMIN --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --device /dev/net/tun --sysctl net.ipv4.ip_forward=1 -p 127.0.0.1::9443 \
  -e OPENSASE_PUBLIC_HOST=localhost -e OPENSASE_TENANT=tf -e CATEGORIES_URL= "$image" >/dev/null
# "sh -c" with the token inside the container: it does not appear in the host's process list.
ctl='OPENSASE_URL=https://localhost:9443 OPENSASE_CA=/data/pki/root.crt OPENSASE_ADMIN_TOKEN="$(cat /data/admin-token)" opensasectl'
for _ in $(seq 60); do
  docker exec "$name" test -s /data/quickstart.env 2>/dev/null && break
  [ "$(docker inspect -f '{{.State.Running}}' "$name")" = true ] || { docker logs "$name" >&2; exit 1; }
  sleep 1
done
# The quick start writes a sample policy; the tests need a tenant without one.
docker exec "$name" sh -c "echo '{\"defaultAction\":\"allow\",\"rules\":[]}' > /tmp/p.json && $ctl policy set -tenant tf -f /tmp/p.json && $ctl admin-token add -tenant tf -name acc -role admin -token-out /tmp/tf-token" >/dev/null
docker exec "$name" cat /data/pki/root.crt > "$tmp/ca.pem"
OPENSASE_TOKEN="$(docker exec "$name" cat /tmp/tf-token)"
OPENSASE_URL="https://localhost:$(docker port "$name" 9443/tcp | head -1 | sed 's/.*://')"
export OPENSASE_TOKEN OPENSASE_URL OPENSASE_CA="$tmp/ca.pem" OPENSASE_ACC=1
go test -count=1 ./internal/provider
