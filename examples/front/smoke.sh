#!/usr/bin/env bash
# Smoke test for one forward-auth example: starts it in block mode, checks the answers through the proxy, then
# switches XDefend to observe mode and checks that the proxy itself keeps routing-override headers from the app, and
# last stops XDefend and checks that the proxy fails closed.
# Usage (from the repository root):   bash examples/front/smoke.sh nginx|traefik|caddy|envoy
set -euo pipefail
p="${1:?proxy: nginx, traefik, caddy or envoy}"
dir="$(cd "$(dirname "$0")/$p" && pwd)"
dc() { docker compose -f "$dir/docker-compose.yml" "$@"; }
fail() { echo "::error::$p: $1"; dc logs --no-color || true; dc down -v || true; exit 1; }
export XDEFEND_MODE=block
dc up -d --build
code() { curl -s --path-as-is -o /dev/null -w '%{http_code}' "$@" || true; }
for i in $(seq 1 60); do [ "$(code http://127.0.0.1:8080/)" = "200" ] && break; sleep 1; done
expect() { local want="$1" what="$2"; shift 2; local got; got="$(code "$@")"; [ "$got" = "$want" ] || fail "$what: want $want, got $got"; echo "ok   $p  $what -> $got"; }
# any deny: XDefend's 403, or the proxy refusing the target itself (400); never 2xx (the stand-in app answers 200 to all)
denied() { local what="$1"; shift; local got; got="$(code "$@")"; case "$got" in 4??|5??) ;; *) fail "$what: want a deny, got $got" ;; esac; echo "ok   $p  $what -> $got"; }
U=http://127.0.0.1:8080
expect 200 "normal path"                    "$U/"
expect 200 "normal path with a query"       "$U/?q=hello+world"
expect 403 "secret file probe"              "$U/.env"
expect 403 "SQL injection in the query"     "$U/item?id=1+UNION+SELECT+null%2Cnull"
expect 403 "probe sent with POST"           -X POST "$U/.git/config"
expect 403 "scanner User-Agent (headers passed)" -A "sqlmap/1.8" "$U/"
expect 403 "unsigned JWT (Authorization passed)" -H "Authorization: Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIn0." "$U/"
expect 403 "client-written URI headers ignored" -H "X-Original-URI: /" -H "X-Forwarded-Uri: /" -H "X-Original-Method: GET" -H "X-Forwarded-Method: GET" "$U/.env"
expect 403 "spoofed client IP headers"     -H "X-Forwarded-For: 6.6.6.6" -H "X-Real-IP: 6.6.6.6" -H "Forwarded: for=6.6.6.6" "$U/.env?spoof=1"
expect 403 "routing override X-Original-URL" -H "X-Original-URL: /.env" "$U/"
expect 403 "routing override X-Rewrite-URL"  -H "X-Rewrite-URL: /admin" "$U/"
expect 403 "method override to another method" -X POST -H "X-HTTP-Method-Override: DELETE" "$U/"
denied "encoded dot segment"                "$U/%2e%2e/.env"
denied "double slash"                       "$U//.env"
denied "path parameter"                     "$U/.env;x"
[ "$(docker inspect -f '{{.Config.User}}' "$(dc ps -q xdefend)")" = "node" ] || fail "xdefend does not run as node"
LOGS="$(dc logs --no-color xdefend 2>&1)"
case "$LOGS" in *'"front":"auth"'*) ;; *) fail "xdefend did not start in forward-auth mode" ;; esac
case "$LOGS" in *'"xdefend":"blocked"'*) ;; *) fail "no match log line" ;; esac
case "$LOGS" in *'"ip":"6.6.6.6"'*) fail "a client-written forwarding header chose the client IP" ;; esac
case "$LOGS" in *'front.auth-untrusted-peer'*|*'front.auth-misconfigured'*) fail "the proxy's checks were refused (trusted proxies or headers)" ;; esac
case "$LOGS" in *'front.auth-routing-override'*) ;; *) fail "no routing-override log line" ;; esac

# observe mode: XDefend lets every request through, so the proxy's own strip is what keeps these headers from the app
XDEFEND_MODE=observe dc up -d xdefend
for i in $(seq 1 60); do [ "$(code -H "X-Original-URL: /x" "$U/__headers")" = "200" ] && break; sleep 1; done
SEEN="$(curl -s -H "X-Original-URL: /admin" -H "X-Rewrite-URL: /admin" -H "X-Forwarded-Prefix: /admin" -H "X-Original-Host: admin.internal" -H "X-Host: admin.internal" "$U/__headers" || true)"
case "$SEEN" in *host*) ;; *) fail "observe mode: the app did not answer /__headers (got: $SEEN)" ;; esac
for h in x-original-url x-rewrite-url x-forwarded-prefix x-original-host x-host; do
  if printf '%s\n' "$SEEN" | grep -qx "$h"; then fail "observe mode: $h reached the app"; fi
done
echo "ok   $p  routing-override headers stripped before the app (observe mode)"

# XDefend down: every example fails closed (front/README.md, "When XDefend is down or slow")
dc stop xdefend
case "$p" in nginx|traefik) w=500 ;; caddy) w=502 ;; envoy) w=403 ;; esac
expect "$w" "XDefend down: fails closed" -m 15 "$U/"
dc down -v
echo "PASS $p"
