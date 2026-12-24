#!/usr/bin/env node
// XDefend forward-auth, started from environment variables. See front/README.md, "Forward-auth".
// The proxy image runs this when XDEFEND_FRONT_MODE=auth (or run it directly: node front/auth/server.js).
//   XDEFEND_AUTH_PROXY          required: nginx | traefik | caddy | envoy (which headers describe the original request)
//   XDEFEND_TRUSTED_PROXIES     required: your proxy's addresses / CIDR ranges, or "loopback" / "private"; checks from
//                               any other address are refused (403 in block mode)
//   XDEFEND_MODE                observe (default) | block
//   PORT / XDEFEND_PORT         port to listen on (default 8080); XDEFEND_HOST (default 0.0.0.0)
//   XDEFEND_AUTH_ENVOY_PREFIX   Envoy only: the http_service path_prefix (default /__xdefend/check)
//   XDEFEND_AUTH_ALLOW_HEADERS  headers your app really uses, otherwise denied in block mode: any of x-original-host,
//                               x-host, x-http-method-override, x-http-method, x-method-override (default: none)
//   XDEFEND_DISABLE             rule ids to leave out, comma-separated
//   XDEFEND_HEALTH_PATH         default /__xdefend/health
//   XDEFEND_SHUTDOWN_SECONDS    grace for checks in flight on SIGTERM / SIGINT (default 10)
//   XDEFEND_LOG                 matches (default: one JSON line per rule match) | off
//   XDEFEND_DECOY_ROUTES, XDEFEND_CANARY_KEYS[_FILE], XDEFEND_CANARY_HEADERS, XDEFEND_BLOCK_SECONDS, XDEFEND_REPEAT_LIMIT
//                               trap settings, as on the reverse proxy (front/README.md "Trap settings"). The tripwire,
//                               honey records and strict uploads need the body or the response: set here, they stop the server
import { createAuth } from "./auth.js";
import { trapOptions } from "../traps.js";
import { parseMode, parseList } from "../shared.js";

const env = process.env;
const num = (v, d) => (v !== undefined && v !== "" && Number.isFinite(Number(v)) ? Number(v) : d);

let auth, traps;
try {
  traps = await trapOptions(env, "auth");
  auth = createAuth({
    proxy: env.XDEFEND_AUTH_PROXY,
    trustedProxies: env.XDEFEND_TRUSTED_PROXIES,
    mode: parseMode(env.XDEFEND_MODE, (m) => console.warn(m)),
    envoyPrefix: env.XDEFEND_AUTH_ENVOY_PREFIX || undefined,
    allowHeaders: env.XDEFEND_AUTH_ALLOW_HEADERS || undefined,
    healthPath: env.XDEFEND_HEALTH_PATH || undefined,
    log: /^(?:off|0|false|no)$/i.test(env.XDEFEND_LOG || "") ? false : undefined,
    guardOptions: { disable: parseList(env.XDEFEND_DISABLE), ...traps.guardOptions },
    onError: (e) => console.error(`xdefend: ${e && e.message ? e.message : e}`),
  });
} catch (e) {
  console.error(e && e.message ? e.message : String(e));
  process.exit(2);
}

const port = num(env.XDEFEND_PORT, num(env.PORT, 8080));
const host = env.XDEFEND_HOST || "0.0.0.0";
auth.server.listen(port, host, () => {
  console.log(JSON.stringify({ t: new Date().toISOString(), xdefend: "listening", front: "auth", proxy: auth.proxy, port: auth.server.address().port, mode: auth.guard.mode(), traps: traps.summary }));
});

let stopping = false;
async function stop(sig) {
  if (stopping) return;
  stopping = true;
  console.log(JSON.stringify({ t: new Date().toISOString(), xdefend: "stopping", signal: sig }));
  await auth.close(num(env.XDEFEND_SHUTDOWN_SECONDS, 10) * 1000);
  process.exit(0);
}
process.on("SIGTERM", () => stop("SIGTERM"));
process.on("SIGINT", () => stop("SIGINT"));
