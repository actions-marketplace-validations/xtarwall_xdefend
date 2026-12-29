// W13Y-2a: `xdefend login` against a fake console (node:http on an ephemeral loopback port); the same cases as
// xwatch's engine/test/w13y2a-login.test.ts. Engine contract: engine/src/api/leads.ts on xtarwall main.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, readdirSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runLogin, LOGIN_USAGE } from "../login.js";
const DEVICE = "d".repeat(43);
const NOTICE = "We'll email you about Xtarwall products. Unsubscribe any time.";
const PRIVACY = "https://xtarwall.com/privacy/";
async function fakeConsole(start, polls) {
  const seen = [];
  let origin = "";
  const srv = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
    });
    req.on("end", () => {
      let body = null;
      try {
        body = JSON.parse(raw);
      } catch {
        body = raw;
      }
      seen.push({ path: req.url ?? "", body, headers: req.headers });
      const r = req.url === "/api/leads/device/start" ? start(origin) : req.url === "/api/leads/device/poll" ? polls.shift() ?? { status: 200, json: { status: "pending", interval: 5 } } : { status: 404, json: { error: "not found" } };
      res.writeHead(r.status, { "content-type": "application/json" });
      res.end(JSON.stringify(r.json));
    });
  });
  await new Promise((ok) => srv.listen(0, "127.0.0.1", () => ok()));
  const a = srv.address();
  if (!a || typeof a === "string") throw new Error("no port");
  origin = `http://127.0.0.1:${a.port}`;
  return { origin, seen, close: () => new Promise((ok) => srv.close(() => ok())) };
}
const startOk = (origin) => ({ status: 200, json: { device_code: DEVICE, user_code: "BCDF-GHJK", verification_uri: `${origin}/auth/device`, expires_in: 600, interval: 5, notice: NOTICE, privacy: PRIVACY } });
async function run(origin, args = []) {
  let out = "", err = "";
  const sleeps = [];
  let t = 0;
  const home = mkdtempSync(join(tmpdir(), "xw-login-"));
  const code = await runLogin(
    args,
    { XDEFEND_CONSOLE_URL: origin },
    { stdout: (s) => {
      out += s;
    }, stderr: (s) => {
      err += s;
    } },
    { sleep: async (ms) => {
      sleeps.push(ms);
      t += ms;
    }, now: () => t }
  );
  return { code, out, err, sleeps, home };
}
test("happy path: start sends {product:'xdefend'} only, prints the page and code (never a link with the code), polls, prints notice + privacy", async () => {
  const c = await fakeConsole(startOk, [{ status: 200, json: { status: "pending", interval: 5 } }, { status: 200, json: { status: "approved", product: "xdefend", email: "dev@example.com", login: "dev", notice: NOTICE, privacy: PRIVACY } }]);
  try {
    const r = await run(c.origin);
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(c.seen[0].body, { product: "xdefend" });
    assert.equal(c.seen[0].path, "/api/leads/device/start");
    for (const s of c.seen.slice(1)) {
      assert.equal(s.path, "/api/leads/device/poll");
      assert.deepEqual(s.body, { device_code: DEVICE });
    }
    assert.equal(c.seen.length, 3);
    assert.match(r.out, new RegExp(`${c.origin}/auth/device\\n`));
    assert.match(r.out, /BCDF-GHJK/);
    assert.ok(!/https?:\/\/\S*BCDF-GHJK/.test(r.out + r.err), "no URL carries the user code");
    assert.ok(r.out.includes(NOTICE) && r.out.includes(PRIVACY));
    assert.match(r.out, /Approved: dev@example\.com is now linked to XDefend in the console\. Nothing was stored on this machine\.\n/);
    assert.ok(!r.out.includes(DEVICE) && !r.err.includes(DEVICE), "device code never printed");
    assert.deepEqual(r.sleeps, [5e3, 5e3]);
    assert.deepEqual(readdirSync(r.home), [], "nothing stored");
    for (const s of c.seen) for (const k of Object.keys(s.headers)) assert.ok(!/^x-|authorization|cookie/i.test(k), k);
  } finally {
    await c.close();
  }
});
test("a verification_uri carrying the code (query, fragment, path or another origin) is never printed: the plain page is", async () => {
  const variants = [(o) => `${o}/auth/device?user_code=BCDF-GHJK`, (o) => `${o}/auth/device#BCDF-GHJK`, (o) => `${o}/auth/device/bcdf-ghjk`, () => "https://evil.example/auth/device"];
  for (const v of variants) {
    const c = await fakeConsole((o) => {
      const s = startOk(o);
      s.json.verification_uri = v(o);
      return s;
    }, [{ status: 410, json: { status: "expired", interval: 5 } }]);
    try {
      const r = await run(c.origin);
      assert.equal(r.code, 1);
      assert.ok(!/https?:\/\/\S*BCDF-GHJK/i.test(r.out + r.err), r.out);
      assert.ok(!r.out.includes("evil.example"));
      assert.match(r.out, new RegExp(`${c.origin}/auth/device\\n`));
    } finally {
      await c.close();
    }
  }
});
test("slow_down (200 or 429) adds 5 s to the wait; pending keeps it", async () => {
  const c = await fakeConsole(startOk, [{ status: 200, json: { status: "slow_down", interval: 5 } }, { status: 429, json: { status: "slow_down" } }, { status: 200, json: { status: "pending", interval: 5 } }, { status: 200, json: { status: "approved", product: "xdefend", email: null, login: "octo", notice: NOTICE, privacy: PRIVACY } }]);
  try {
    const r = await run(c.origin);
    assert.equal(r.code, 0, r.err);
    assert.deepEqual(r.sleeps, [5e3, 1e4, 15e3, 15e3]);
    assert.match(r.out, /Approved: octo is now linked to XDefend/);
  } finally {
    await c.close();
  }
});
test("410 expired and 404 unknown end with exit 1 and a plain message", async () => {
  for (const [poll, word] of [[{ status: 410, json: { status: "expired", interval: 5 } }, /expired/], [{ status: 404, json: { status: "unknown", interval: 5 } }, /no longer valid/]]) {
    const c = await fakeConsole(startOk, [poll]);
    try {
      const r = await run(c.origin);
      assert.equal(r.code, 1);
      assert.match(r.err, word);
      assert.match(r.err, /xdefend login/);
    } finally {
      await c.close();
    }
  }
});
test("DH_LEADS off (404 on start), a console without the routes (401) and a 429 start: plain message, exit 1, nothing polled", async () => {
  for (const [rep, word] of [[{ status: 404, json: { error: "not found" } }, /not open yet/], [{ status: 401, json: { error: "unauthorized" } }, /not open yet/], [{ status: 429, json: { error: "too many requests; try again later" } }, /too many/i]]) {
    const c = await fakeConsole(() => rep, []);
    try {
      const r = await run(c.origin);
      assert.equal(r.code, 1);
      assert.match(r.err, word);
      assert.equal(c.seen.length, 1);
    } finally {
      await c.close();
    }
  }
});
test("off-line: a console that cannot be reached gives a plain message and exit 2", async () => {
  const c = await fakeConsole(startOk, []);
  const origin = c.origin;
  await c.close();
  const r = await run(origin);
  assert.equal(r.code, 2);
  assert.match(r.err, /could not reach/);
  assert.match(r.err, /Nothing was stored/);
});
test("the deadline (expires_in) ends the wait even while the console keeps saying pending", async () => {
  const c = await fakeConsole((o) => {
    const s = startOk(o);
    s.json.expires_in = 12;
    return s;
  }, []);
  try {
    const r = await run(c.origin);
    assert.equal(r.code, 1);
    assert.match(r.err, /expired/);
    assert.ok(r.sleeps.length <= 3);
  } finally {
    await c.close();
  }
});
test("console URL: https only, plain http just for loopback, no user name; terminal escapes from the server are stripped", async () => {
  for (const bad of ["http://console.example", "http://localhost.evil.com", "http://user@127.0.0.1:1", "ftp://x"]) {
    const r = await run(bad);
    assert.equal(r.code, 2, bad);
    assert.match(r.err, /XDEFEND_CONSOLE_URL/);
  }
  const c = await fakeConsole(startOk, [{ status: 200, json: { status: "approved", product: "xdefend", email: "a\x1B]8;;https://evil\x07b@example.com", login: null, notice: "hi\x1B[2J", privacy: "javascript:alert(1)" } }]);
  try {
    const r = await run(c.origin);
    assert.equal(r.code, 0, r.err);
    assert.ok(!/[\u0000-\u0008\u000b-\u001f\u007f-\u009f]/.test(r.out), JSON.stringify(r.out));
    assert.ok(!r.out.includes("javascript:"));
    assert.ok(r.out.includes(PRIVACY));
  } finally {
    await c.close();
  }
});
test("arguments: --help prints usage (0), anything else is refused (2)", async () => {
  const h = await run("https://console.invalid", ["--help"]);
  assert.equal(h.code, 0);
  assert.ok(h.out.includes(LOGIN_USAGE));
  const b = await run("https://console.invalid", ["--email", "x@y.z"]);
  assert.equal(b.code, 2);
  assert.ok(b.err.includes(LOGIN_USAGE));
});
test("source guard: the login command reads no machine identity (no os, child_process, hostname, user name, MAC or git config)", () => {
  const code = readFileSync(new URL("../login.js", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
  assert.ok(!/node:os|["']os["']|child_process|hostname\(|userInfo|networkInterfaces|\bgit\b|\.gitconfig|env\.(USER|LOGNAME|HOME|USERNAME)\b|readFile|writeFile|node:fs/.test(code));
  const dh = readFileSync(new URL("../cli.js", import.meta.url), "utf8");
  assert.match(dh, /cmd === "login"/);
  assert.match(dh, /xdefend login/);
});

// ---- W13Y-2aF: fixes from REVIEW-LOGIN-PR54-138.md ----
const UA = "xtarwall-login/1";

test("W13Y-2aF item 1: every request carries the one fixed user-agent, nothing about the runtime", async () => {
  const c = await fakeConsole(startOk, [{ status: 410, json: { status: "expired", interval: 5 } }]);
  try {
    const r = await run(c.origin);
    assert.equal(r.code, 1, r.err);
    assert.equal(c.seen.length, 2);
    for (const s of c.seen) assert.equal(s.headers["user-agent"], UA);
  } finally { await c.close(); }
});

test("W13Y-2aF item 2: the page printed is always <console>/auth/device, whatever verification_uri says", async () => {
  for (const v of [(o) => `${o}/auth/device/BCDF%2DGHJK`, (o) => `${o}/auth/device/BCDFGHJK`, (o) => `${o}/other/page`]) {
    const c = await fakeConsole((o) => { const s = startOk(o); s.json.verification_uri = v(o); return s; }, [{ status: 410, json: { status: "expired", interval: 5 } }]);
    try {
      const r = await run(c.origin);
      assert.equal(r.code, 1);
      assert.ok(r.out.includes(`:\n  ${c.origin}/auth/device\n`), r.out);
      assert.ok(!/https?:\/\/\S*BCDF/i.test(r.out + r.err), r.out);
      assert.ok(!r.out.includes("/other/page"));
    } finally { await c.close(); }
  }
});

test("W13Y-2aF item 3: an endless console body is cut at 64 KB at once, not read until the 15 s timeout", async () => {
  const srv = createServer((req, res) => {
    req.resume();
    res.on("error", () => {});
    res.writeHead(200, { "content-type": "application/json" });
    const chunk = "x".repeat(16384);
    const pump = () => { while (!res.destroyed && res.write(chunk)) { /* fill */ } };
    res.on("drain", pump);
    pump();
  });
  await new Promise((ok) => srv.listen(0, "127.0.0.1", () => ok()));
  const a = srv.address();
  if (!a || typeof a === "string") throw new Error("no port");
  try {
    const t0 = Date.now();
    const r = await run(`http://127.0.0.1:${a.port}`);
    assert.equal(r.code, 2);
    assert.match(r.err, /does not understand/);
    assert.ok(Date.now() - t0 < 10000, "cut early");
  } finally { srv.closeAllConnections(); await new Promise((ok) => srv.close(() => ok())); }
});

test("W13Y-2aF items 5 + 8: bidi and invisible characters are stripped; the success line says approved and linked", async () => {
  const c = await fakeConsole(startOk, [{ status: 200, json: { status: "approved", product: "xdefend", email: "a\u061cb\u200bc\u200dd\u2028e\u2029f\ufeffg@example.com", login: null, notice: NOTICE, privacy: "https://Xtarwall.com/pri vacy/\u00e9" } }]);
  try {
    const r = await run(c.origin);
    assert.equal(r.code, 0, r.err);
    assert.ok(r.out.includes("Approved: abcdefg@example.com is now linked to XDefend in the console. Nothing was stored on this machine.\n"), JSON.stringify(r.out));
    assert.ok(!r.out.includes("Signed in"));
    assert.ok(r.out.includes("Privacy Policy: https://xtarwall.com/pri%20vacy/%C3%A9\n"), "same normalised link as the Python port");
  } finally { await c.close(); }
});

test("W13Y-2aF item 10: Ctrl+C in xdefend login (cli.js) prints the Python port's line and exits 1", async () => {
  const c = await fakeConsole(startOk, []);
  try {
    const child = spawn(process.execPath, [fileURLToPath(new URL("../cli.js", import.meta.url)), "login"], { env: { PATH: process.env.PATH ?? "/usr/bin:/bin", XDEFEND_CONSOLE_URL: c.origin }, stdio: ["ignore", "pipe", "pipe"] });
    let out = "", err = "";
    child.stdout.on("data", (d) => { out += d; if (out.includes("Waiting for you")) child.kill("SIGINT"); });
    child.stderr.on("data", (d) => { err += d; });
    const [code, sig] = await new Promise((ok) => child.on("close", (cd, sg) => ok([cd, sg])));
    assert.ok(out.includes("Waiting for you"), out + err);
    assert.equal(code, 1, `code ${code} signal ${sig} ${err}`);
    assert.ok(err.endsWith("xdefend login: stopped. Nothing was stored.\n"), err);
  } finally { await c.close(); }
});
