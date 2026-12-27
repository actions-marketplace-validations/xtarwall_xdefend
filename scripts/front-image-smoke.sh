#!/usr/bin/env bash
# Smoke test for the front-door image (front/proxy/Dockerfile), used by CI on every pull request and by the release
# workflow on the exact digest it pushed. Needs docker and curl; uses only a local docker network.
#   scripts/front-image-smoke.sh <image ref>      e.g. xdefend-front:ci or ghcr.io/xtarwall/xdefend-front@sha256:...
# Checks: runs as the non-root user `node`, no package manager left in the image, a read-only root file system with no
# capabilities, health answered, an ordinary request reaches the app, attacks are blocked (403) in block mode and never
# reach it, an h2c upgrade / a compressed body / a dot-segment path are refused, a match line is logged, a clean stop
# on SIGTERM, and the HEALTHCHECK reports healthy.
set -euo pipefail
IMG="${1:?usage: front-image-smoke.sh <image ref>}"
NET="xdsmoke-$$"
APP="xdsmoke-app-$$"
XD="xdsmoke-xd-$$"
PORT="${SMOKE_PORT:-18080}"
cleanup() { docker rm -f "$XD" "$APP" >/dev/null 2>&1 || true; docker network rm "$NET" >/dev/null 2>&1 || true; }
trap cleanup EXIT
fail() { echo "::error::$1"; docker logs "$XD" 2>&1 | tail -40 || true; exit 1; }

# image facts
user="$(docker image inspect -f '{{.Config.User}}' "$IMG")"
[ "$user" = "node" ] || fail "image user is '$user', expected node"
[ "$(docker run --rm --entrypoint id "$IMG" -u)" != "0" ] || fail "the default run is root"
if docker run --rm --entrypoint sh "$IMG" -c 'command -v npm || command -v npx || command -v corepack || command -v yarn'; then
  fail "a package manager is left in the image"
fi
docker image inspect -f '{{json .Config.Healthcheck}}' "$IMG" | grep -q '__xdefend/health' || fail "no HEALTHCHECK on the health path"

docker network create "$NET" >/dev/null
docker run -d --name "$APP" --network "$NET" python:3.13-alpine@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56 python -m http.server 8000 >/dev/null
docker run -d --name "$XD" --network "$NET" -p "127.0.0.1:$PORT:8080" \
  --read-only --cap-drop ALL --security-opt no-new-privileges \
  --health-interval 2s --health-start-period 2s \
  -e XDEFEND_UPSTREAM="http://$APP:8000" -e XDEFEND_MODE=block "$IMG" >/dev/null

code() { curl -s -o /dev/null -w '%{http_code}' "$@" || true; }
U="http://127.0.0.1:$PORT"
# wait until the app answers THROUGH the proxy (the health path is the proxy's own and says nothing of the app)
for _ in $(seq 1 30); do [ "$(code "$U/")" = "200" ] && break; sleep 1; done
[ "$(code "$U/__xdefend/health")" = "200" ] || fail "health path"
[ "$(code "$U/")" = "200" ] || fail "/ should reach the app"
[ "$(code "$U/.env")" = "403" ] || fail "/.env should be blocked"
[ "$(code "$U/item?id=1+UNION+SELECT+null%2Cnull")" = "403" ] || fail "SQL injection probe should be blocked"
h2c="$(code --http1.1 -H 'Connection: Upgrade, HTTP2-Settings' -H 'Upgrade: h2c' -H 'HTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA' "$U/")"
[ "$h2c" = "400" ] || fail "an h2c upgrade should be refused (got $h2c)"
gz="$(code -X POST -H 'Content-Type: application/json' -H 'Content-Encoding: gzip' --data '{"a":1}' "$U/")"
[ "$gz" = "415" ] || fail "a compressed body should be refused in block mode (got $gz)"
dd="$(code --path-as-is "$U/x/..%2fadmin")"
[ "$dd" = "400" ] || fail "a dot-segment path should be refused (got $dd)"
APPLOG="$(docker logs "$APP" 2>&1)"
case "$APPLOG" in *'/.env'*|*'UNION'*) fail "a blocked request reached the app" ;; esac
LOGS="$(docker logs "$XD" 2>&1)"
case "$LOGS" in *'"xdefend":"blocked"'*) ;; *) fail "no match log line" ;; esac
for _ in $(seq 1 20); do [ "$(docker inspect -f '{{.State.Health.Status}}' "$XD")" = "healthy" ] && break; sleep 1; done
[ "$(docker inspect -f '{{.State.Health.Status}}' "$XD")" = "healthy" ] || fail "HEALTHCHECK did not report healthy"
docker stop -t 15 "$XD" >/dev/null
[ "$(docker inspect -f '{{.State.ExitCode}}' "$XD")" = "0" ] || fail "no clean stop on SIGTERM"
echo "front-door image smoke: all checks passed ($IMG)"
