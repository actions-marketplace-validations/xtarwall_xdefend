// `xdefend login` (bin of @xtarwall/xdefend-console: `npx @xtarwall/xdefend-console login`): link this terminal's sign-in approval to the
// Xtarwall console account with the device flow, storing nothing on this machine (RFC 8628 style). The same contract and words as `xwatch login`.
//
//   1. POST <console>/api/leads/device/start with {"product":"xdefend"} and nothing else: no email, no git config, no
//      host name, no user name, no MAC address. Nothing about this machine is read or sent.
//   2. Print the sign-in page, always <console>/auth/device (the console's verification_uri is ignored), and the short
//      code. Never a link that carries the code: a one-click link makes a phished approval easy, so the code is always
//      typed by hand on the page.
//   3. POST <console>/api/leads/device/poll with {"device_code": ...} every `interval` seconds (5 more after each
//      slow_down) until the console says approved, the code expires or is unknown.
//   4. Print the console's notice and Privacy Policy link. Nothing is written to disk: the device code lives in memory only.
//
// The console is https://console.xtarwall.com unless XDEFEND_CONSOLE_URL says otherwise (https only; plain http just
// for localhost, 127.0.0.1 or [::1]). Not imported by index.js: the reporters (and a Workers bundle) never load it.
//
// Exit codes: 0 signed in, 1 not signed in (not open yet, expired, unknown code, too many tries), 2 error, off-line or
// bad arguments.
const LOGIN_USAGE = "usage: xdefend login   (npx @xtarwall/xdefend-console login: links this terminal's sign-in approval to the console account in the browser; stores nothing on this machine; sends only the product name)";
const DEFAULT_CONSOLE_URL = "https://console.xtarwall.com";
const DEFAULT_PRIVACY = "https://xtarwall.com/privacy/";
const PRODUCT = "xdefend";
const NAME = "XDefend";
const CMD = "xdefend login";
const ENV = "XDEFEND_CONSOLE_URL";
const USER_CODE_RE = /^[A-Z]{4}-[A-Z]{4}$/;
const DEVICE_CODE_RE = /^[A-Za-z0-9_-]{20,128}$/;
const REQUEST_TIMEOUT_MS = 15e3;
const MAX_BODY = 64 * 1024;
const USER_AGENT = "xtarwall-login/1";
function clean(v, max = 200) {
  return typeof v === "string" ? v.replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g, "").slice(0, max) : "";
}
function consoleOrigin(env) {
  const raw = env[ENV] ?? DEFAULT_CONSOLE_URL;
  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  if (u.username || u.password) return null;
  const loop = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (u.protocol !== "https:" && !(u.protocol === "http:" && loop)) return null;
  return u.origin;
}
// Read at most MAX_BODY bytes of an answer, then cancel the rest: a hostile console cannot make us read more.
async function readCapped(body) {
  if (!body) return "";
  const reader = body.getReader();
  const buf = new Uint8Array(MAX_BODY);
  let n = 0;
  try {
    while (n < MAX_BODY) {
      const { done, value } = await reader.read();
      if (done || !value) break;
      const take = Math.min(value.byteLength, MAX_BODY - n);
      buf.set(value.subarray(0, take), n);
      n += take;
    }
  } finally {
    reader.cancel().catch(() => { /* already closed */ });
  }
  return new TextDecoder().decode(buf.subarray(0, n));
}
function privacyLink(v) {
  try {
    const u = new URL(String(v));
    if (u.protocol === "https:" && !u.username && !u.password) return clean(u.href, 300);
  } catch {
  }
  return DEFAULT_PRIVACY;
}
function noticeLine(body) {
  const n = clean(body.notice, 300);
  return `${n ? `${n} ` : ""}Privacy Policy: ${privacyLink(body.privacy)}
`;
}
async function runLogin(args, env, io, seams = {}) {
  if (args.length === 1 && (args[0] === "--help" || args[0] === "-h")) {
    io.stdout(LOGIN_USAGE + "\n");
    return 0;
  }
  if (args.length) {
    io.stderr(`${CMD}: takes no arguments. ${LOGIN_USAGE}
`);
    return 2;
  }
  const origin = consoleOrigin(env);
  if (!origin) {
    io.stderr(`${CMD}: ${ENV} must be an https:// URL (plain http only for localhost, 127.0.0.1 or [::1]) with no user name. Nothing was sent.
`);
    return 2;
  }
  const doFetch = seams.fetch ?? globalThis.fetch;
  const sleep = seams.sleep ?? ((ms) => new Promise((ok) => setTimeout(ok, ms)));
  const now = seams.now ?? (() => Date.now());
  const post = async (path, body) => {
    const res = await doFetch(`${origin}${path}`, { method: "POST", headers: { "content-type": "application/json", accept: "application/json", "accept-encoding": "identity", "user-agent": USER_AGENT }, body: JSON.stringify(body), signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS), redirect: "error" });
    const text = await readCapped(res.body);
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
    return { status: res.status, body: parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {} };
  };
  const offline = () => {
    io.stderr(`${CMD}: could not reach ${origin} (off-line?). Nothing was stored. Try again when you are online.
`);
    return 2;
  };
  const notOpen = () => {
    io.stderr(`${CMD}: sign-in from the terminal is not open yet on ${origin}. Nothing was stored.
`);
    return 1;
  };
  let start;
  try {
    start = await post("/api/leads/device/start", { product: PRODUCT });
  } catch {
    return offline();
  }
  if (start.status === 404 || start.status === 401 || start.status === 403 || start.status === 405) return notOpen();
  if (start.status === 429) {
    io.stderr(`${CMD}: too many sign-in attempts from this network. Try again in an hour. Nothing was stored.
`);
    return 1;
  }
  const deviceCode = start.body.device_code, userCode = start.body.user_code;
  if (start.status !== 200 || typeof deviceCode !== "string" || !DEVICE_CODE_RE.test(deviceCode) || typeof userCode !== "string" || !USER_CODE_RE.test(userCode)) {
    io.stderr(`${CMD}: the console gave an answer this version does not understand (HTTP ${start.status}). Nothing was stored.
`);
    return 2;
  }
  const num = (v, lo, hi, dflt) => typeof v === "number" && Number.isFinite(v) ? Math.min(hi, Math.max(lo, Math.floor(v))) : dflt;
  let interval = num(start.body.interval, 1, 60, 5);
  const ttl = num(start.body.expires_in, 1, 3600, 600);
  const deadline = now() + ttl * 1e3;
  io.stdout(`Sign in ${NAME} to Xtarwall. Only the product name was sent; nothing about this machine.
Open this page in your browser and sign in to the console:
  ${origin}/auth/device
Then type this code: ${userCode}
The code works for ${Math.max(1, Math.round(ttl / 60))} minute(s). Never type a code someone else sent you.
` + noticeLine(start.body) + `Waiting for you to approve in the browser (Ctrl+C to stop)...
`);
  let misses = 0;
  for (; ; ) {
    await sleep(interval * 1e3);
    if (now() >= deadline) {
      io.stderr(`${CMD}: the code expired before it was approved. Run \`${CMD}\` again. Nothing was stored.
`);
      return 1;
    }
    let r;
    try {
      r = await post("/api/leads/device/poll", { device_code: deviceCode });
    } catch {
      if (++misses >= 3) return offline();
      continue;
    }
    const st = r.body.status;
    if (r.status === 200 && st === "approved") {
      const who = clean(r.body.email, 254) || clean(r.body.login, 100) || "your console account";
      io.stdout(`Approved: ${who} is now linked to ${NAME} in the console. Nothing was stored on this machine.
` + noticeLine(r.body));
      return 0;
    }
    if (r.status === 200 && st === "pending") {
      misses = 0;
      continue;
    }
    if (r.status === 429 || r.status === 200 && st === "slow_down") {
      misses = 0;
      interval = Math.min(60, interval + 5);
      continue;
    }
    if (r.status === 410) {
      io.stderr(`${CMD}: the code expired before it was approved. Run \`${CMD}\` again. Nothing was stored.
`);
      return 1;
    }
    if (r.status === 404) {
      if (st === "unknown") {
        io.stderr(`${CMD}: this code is no longer valid (already used, expired or unknown). Run \`${CMD}\` again. Nothing was stored.
`);
        return 1;
      }
      return notOpen();
    }
    if (r.status >= 500) {
      if (++misses >= 3) {
        io.stderr(`${CMD}: the console is not answering right now (HTTP ${r.status}). Try again later. Nothing was stored.
`);
        return 2;
      }
      continue;
    }
    io.stderr(`${CMD}: the console gave an answer this version does not understand (HTTP ${r.status}). Nothing was stored.
`);
    return 2;
  }
}
export {
  DEFAULT_CONSOLE_URL,
  LOGIN_USAGE,
  clean,
  consoleOrigin,
  runLogin
};
