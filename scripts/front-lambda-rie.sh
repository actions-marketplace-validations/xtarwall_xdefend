#!/usr/bin/env bash
# The AWS Lambda front door (front/aws-lambda) inside AWS's own Lambda runtime, with no AWS account: AWS's published
# Node.js 22 base image carries the Lambda Runtime Interface Emulator (RIE), which answers invocations on a local port.
# Used by CI on every pull request (.github/workflows/front-door.yml, job lambda-emulator). Needs docker, curl and node.
#   scripts/front-lambda-rie.sh
# The npm tarball is packed here and installed offline, exactly as a customer installs it; the functions import the
# package path "@xtarwall/xdefend/front/aws-lambda" only (no path into this checkout). Three functions, block mode:
#   app.handler   withXDefend(handler): an HTTP API (payload 2.0) event passes; a /.env probe and a SQL injection probe
#                 are answered 403 in the event's own shape and the handler never runs
#   fwd.handler   the ready-made origin forwarder: what passes is forwarded to a stand-in origin on a local docker
#                 network; a probe is answered 403 and never reaches the origin
#   edge.handler  createEdgeHandler (Lambda@Edge, CloudFront viewer-request): the request is handed back, or a 403
# Ports bind to 127.0.0.1 only. Real AWS (API Gateway, function URLs, ALB, a CloudFront distribution) is not run here.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# AWS's Lambda Node.js 22 base image (multi-arch index), pinned by digest (public.ecr.aws/lambda/nodejs:22, 29 Dec 2026)
BASE="public.ecr.aws/lambda/nodejs@sha256:18cfc8420afe1eab075764dbca56f9694fcd7ddbe717161db3ef581f65227fec"
ORIGIN_IMG="python:3.13-alpine@sha256:8451adc2cf05f2fb0c76ef80e3a9f9b6866b1d20137f6d39e9dc955c41cb7f56"
IMG="xdefend-lambda-rie:$$"
NET="xdrie-$$"
ORIGIN="xdrie-origin-$$"
APP="xdrie-app-$$"; FWD="xdrie-fwd-$$"; EDGE="xdrie-edge-$$"
P_APP="${RIE_PORT_APP:-19001}"; P_FWD="${RIE_PORT_FWD:-19002}"; P_EDGE="${RIE_PORT_EDGE:-19003}"
CTX="$(mktemp -d)"
cleanup() {
  docker rm -f "$APP" "$FWD" "$EDGE" "$ORIGIN" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker image rm -f "$IMG" >/dev/null 2>&1 || true
  rm -rf "$CTX"
}
trap cleanup EXIT
fail() { echo "::error::$1"; for c in "$APP" "$FWD" "$EDGE"; do echo "--- $c"; docker logs "$c" 2>&1 | tail -30 || true; done; exit 1; }

# the package as a customer gets it: npm pack, then an offline install of the tarball into the function's folder
TGZ="$(cd "$ROOT" && npm pack --silent --ignore-scripts --pack-destination "$CTX" | tail -1)"
(cd "$CTX" && npm init -y >/dev/null && npm install --offline --ignore-scripts --no-audit --no-fund "./$TGZ" >/dev/null)
rm -f "$CTX/$TGZ"
cat > "$CTX/app.mjs" <<'JS'
import { withXDefend } from "@xtarwall/xdefend/front/aws-lambda";
export const handler = withXDefend(async (event) => ({ statusCode: 200, headers: { "content-type": "text/plain" }, body: `hello from the handler ${event.rawPath}` }));
JS
cat > "$CTX/fwd.mjs" <<'JS'
export { handler } from "@xtarwall/xdefend/front/aws-lambda/forwarder";
JS
cat > "$CTX/edge.mjs" <<'JS'
import { createEdgeHandler } from "@xtarwall/xdefend/front/aws-lambda";
export const handler = createEdgeHandler({ mode: "block" });
JS
cat > "$CTX/Dockerfile" <<DOCKER
FROM $BASE
COPY . \${LAMBDA_TASK_ROOT}/
DOCKER
docker build -q -t "$IMG" "$CTX" >/dev/null

docker network create "$NET" >/dev/null
docker run -d --name "$ORIGIN" --network "$NET" "$ORIGIN_IMG" python -m http.server 8000 >/dev/null
docker run -d --name "$APP" --network "$NET" -p "127.0.0.1:$P_APP:8080" -e XDEFEND_MODE=block "$IMG" app.handler >/dev/null
docker run -d --name "$FWD" --network "$NET" -p "127.0.0.1:$P_FWD:8080" -e XDEFEND_MODE=block -e "XDEFEND_UPSTREAM=http://$ORIGIN:8000" "$IMG" fwd.handler >/dev/null
docker run -d --name "$EDGE" --network "$NET" -p "127.0.0.1:$P_EDGE:8080" "$IMG" edge.handler >/dev/null

# an HTTP API (payload 2.0) event, as API Gateway or a function URL sends it
v2() { printf '{"version":"2.0","routeKey":"$default","rawPath":"%s","rawQueryString":"%s","headers":{"host":"abc123.lambda-url.us-east-1.on.aws","user-agent":"curl/8.5.0","x-forwarded-proto":"https"},"requestContext":{"http":{"method":"GET","path":"%s","protocol":"HTTP/1.1","sourceIp":"203.0.113.20","userAgent":"curl/8.5.0"},"requestId":"rie","stage":"$default"},"isBase64Encoded":false}' "$1" "${2:-}" "$1"; }
# a CloudFront viewer-request event (Lambda@Edge)
cf() { printf '{"Records":[{"cf":{"config":{"distributionDomainName":"d111111abcdef8.cloudfront.net","eventType":"viewer-request","requestId":"rie"},"request":{"clientIp":"203.0.113.40","method":"GET","uri":"%s","querystring":"","headers":{"host":[{"key":"Host","value":"d111111abcdef8.cloudfront.net"}]}}}}]}' "$1"; }
invoke() {   # invoke <port> <event json>: the function's result as JSON (the RIE's invocation API)
  curl -sS --max-time 30 -X POST "http://127.0.0.1:$1/2015-03-31/functions/function/invocations" -H 'content-type: application/json' --data-binary "$2"
}
# the value at a dotted path of a JSON document (stdin), "" when absent
field() { node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>{let v=JSON.parse(s);for(const k of process.argv[1].split("."))v=v==null?undefined:v[k];process.stdout.write(v==null?"":String(v))})' "$1"; }

# wait for the three emulators (an invocation of the health-free path; the RIE listens once the container is up)
for p in "$P_APP" "$P_FWD" "$P_EDGE"; do
  for _ in $(seq 1 60); do curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$p/" && break; sleep 0.5; done
done

# 1. withXDefend: a pass, then two probes answered 403 in the HTTP API shape (the handler never runs for them)
r="$(invoke "$P_APP" "$(v2 /hello)")"
[ "$(field statusCode <<<"$r")" = "200" ] || fail "withXDefend: an ordinary request did not pass: $r"
[ "$(field body <<<"$r")" = "hello from the handler /hello" ] || fail "withXDefend: the handler's answer did not come back: $r"
r="$(invoke "$P_APP" "$(v2 /.env)")"
[ "$(field statusCode <<<"$r")" = "403" ] || fail "withXDefend: a /.env probe was not answered 403: $r"
case "$(field body <<<"$r")" in *"hello from the handler"*) fail "withXDefend: the handler ran for a blocked probe: $r";; esac
r="$(invoke "$P_APP" "$(v2 /item 'id=1+UNION+SELECT+null%2Cnull')")"
[ "$(field statusCode <<<"$r")" = "403" ] || fail "withXDefend: a SQL injection probe was not answered 403: $r"
docker logs "$APP" 2>&1 | grep -q '"xdefend":"blocked"' || fail "withXDefend: no match line in the function's log"

# 2. the origin forwarder: what passes reaches the origin (its directory listing), a probe never does
r="$(invoke "$P_FWD" "$(v2 /)")"
[ "$(field statusCode <<<"$r")" = "200" ] || fail "forwarder: an ordinary request did not reach the origin: $r"
case "$(field body <<<"$r")" in *"Directory listing"*) ;; *) fail "forwarder: the origin's answer did not come back: $r";; esac
r="$(invoke "$P_FWD" "$(v2 /.env)")"
[ "$(field statusCode <<<"$r")" = "403" ] || fail "forwarder: a /.env probe was not answered 403: $r"
sleep 0.5
docker logs "$ORIGIN" 2>&1 | grep -q '/.env' && fail "forwarder: the probe reached the origin"
docker logs "$ORIGIN" 2>&1 | grep -q '"GET / HTTP' || fail "forwarder: the origin never saw the ordinary request"

# 3. Lambda@Edge: the request comes back for CloudFront to send on; a probe is a 403 response
r="$(invoke "$P_EDGE" "$(cf /picture.jpg)")"
[ "$(field uri <<<"$r")" = "/picture.jpg" ] || fail "edge: an ordinary request was not handed back: $r"
r="$(invoke "$P_EDGE" "$(cf /.env)")"
[ "$(field status <<<"$r")" = "403" ] || fail "edge: a /.env probe was not a 403 response: $r"

echo "front-lambda-rie: withXDefend, the origin forwarder and Lambda@Edge passed in the Lambda runtime image (RIE)"
