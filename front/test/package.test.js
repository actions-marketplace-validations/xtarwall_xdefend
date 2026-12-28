// The front door as it ships on npm: `npm pack` must carry every file the `xdefend-front` command needs, and the packed
// tarball, installed into an empty folder outside this checkout, must start and guard a local upstream.
// No network beyond 127.0.0.1: the tarball has no dependencies and is installed with --offline.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, existsSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const NPM = process.platform === "win32" ? "npm.cmd" : "npm";
const FRONT_FILES = [
  "front/server.js", "front/shared.js", "front/traps.js", "front/traps-core.js",
  "front/proxy/proxy.js", "front/proxy/server.js", "front/proxy/honeytokens.js", "front/auth/auth.js", "front/auth/server.js",
  "front/aws-lambda/index.js", "front/aws-lambda/index.d.ts", "front/aws-lambda/forwarder.js",
];
const cleanups = [];
after(async () => { for (const c of cleanups.reverse()) await c(); });

function npm(args, cwd) {
  return execFileSync(NPM, args, { cwd, encoding: "utf8", env: { ...process.env, npm_config_audit: "false", npm_config_fund: "false", npm_config_update_notifier: "false" } });
}

test("npm pack lists the front-door command and every file it imports, and no tests", () => {
  const [info] = JSON.parse(npm(["pack", "--dry-run", "--json", "--ignore-scripts"], ROOT));
  const paths = info.files.map((f) => f.path);
  for (const f of [...FRONT_FILES, "index.js", "guard.js", "rules.js", "package.json"]) assert.ok(paths.includes(f), `${f} missing from the package`);
  assert.deepEqual(paths.filter((p) => /^front\/(?:test|azure|cloudflare|gcp)\//.test(p) || /Dockerfile/.test(p)), [], "only the proxy, forward-auth and AWS Lambda pieces ship");
});

test("the packed tarball installs offline and `xdefend-front` guards a local upstream (health, one pass, one block)", async () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "xdefend-front-pkg-")));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  const [info] = JSON.parse(npm(["pack", "--json", "--ignore-scripts", "--pack-destination", dir], ROOT));
  const tgz = join(dir, info.filename);
  const app = join(dir, "app");
  mkdirSync(app);
  npm(["init", "-y"], app);
  npm(["install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", tgz], app);
  const bin = join(app, "node_modules", ".bin", "xdefend-front");
  assert.ok(existsSync(bin), "npm linked node_modules/.bin/xdefend-front");

  // the stand-in app: records what reaches it
  const seen = [];
  const upstream = http.createServer((req, res) => { seen.push(req.url); res.end("hello from the app"); });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  cleanups.push(() => new Promise((r) => { upstream.closeAllConnections(); upstream.close(() => r()); }));

  // POSIX: run the linked bin itself, so its shebang and exec bit are what start it (as `npx xdefend-front` does);
  // Windows has no shebangs (npm links a .cmd shim there), so node runs the file
  const [cmd, args] = process.platform === "win32" ? [process.execPath, [bin]] : [bin, []];
  const child = spawn(cmd, args, {
    cwd: app,
    env: { PATH: process.env.PATH, XDEFEND_UPSTREAM: `http://127.0.0.1:${upstream.address().port}`, XDEFEND_MODE: "block", XDEFEND_HOST: "127.0.0.1", XDEFEND_PORT: "0" },
    stdio: ["ignore", "pipe", "pipe"],
  });
  let out = "", err = "";
  child.stderr.on("data", (c) => { err += c; });
  const exited = new Promise((r) => child.on("exit", (code, sig) => r({ code, sig })));
  cleanups.push(async () => { if (child.exitCode === null) { child.kill("SIGKILL"); await exited; } });
  const port = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`no "listening" line in 10 s; stdout=${out} stderr=${err}`)), 10_000);
    child.stdout.on("data", (c) => {
      out += c;
      const m = /"xdefend":"listening","port":(\d+)/.exec(out);
      if (m) { clearTimeout(t); resolve(Number(m[1])); }
    });
    child.on("exit", (code) => { clearTimeout(t); reject(new Error(`exited ${code} before listening; stderr=${err}`)); });
  });

  const get = (path) => new Promise((resolve, reject) => {
    http.get({ host: "127.0.0.1", port, path, agent: false }, (res) => {
      let body = "";
      res.on("data", (c) => { body += c; });
      res.on("end", () => resolve({ status: res.statusCode, body }));
    }).on("error", reject);
  });

  assert.equal((await get("/__xdefend/health")).status, 200);
  const ok = await get("/hello");
  assert.equal(ok.status, 200);
  assert.equal(ok.body, "hello from the app");
  assert.equal((await get("/.env")).status, 403, "a secret-file probe is blocked");
  assert.equal((await get("/item?id=1+UNION+SELECT+null%2Cnull")).status, 403, "a SQL injection probe is blocked");
  assert.deepEqual(seen, ["/hello"], "only the ordinary request reached the app");
  assert.match(out, /"xdefend":"blocked"/, "a match line was logged");

  child.kill("SIGTERM");
  const { code } = await exited;
  assert.equal(code, 0, "clean stop on SIGTERM");
});

test("the packed tarball's AWS Lambda front door imports by its package path and guards a Lambda event (pass, block, forwarder export)", () => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "xdefend-lambda-pkg-")));
  cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
  const [info] = JSON.parse(npm(["pack", "--json", "--ignore-scripts", "--pack-destination", dir], ROOT));
  const app = join(dir, "app");
  mkdirSync(app);
  npm(["init", "-y"], app);
  npm(["install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", join(dir, info.filename)], app);
  // a stand-in Lambda: the handler as a customer writes it, against the installed package only (no path into this checkout)
  const script = `
    import { withXDefend, createEdgeHandler } from "@xtarwall/xdefend/front/aws-lambda";
    import * as fwd from "@xtarwall/xdefend/front/aws-lambda/forwarder";
    const ev = (path) => ({ version: "2.0", rawPath: path, rawQueryString: "", headers: { host: "x.lambda-url.us-east-1.on.aws" },
      requestContext: { http: { method: "GET", path, protocol: "HTTP/1.1", sourceIp: "203.0.113.20" } }, isBase64Encoded: false });
    let ran = 0;
    const h = withXDefend(async () => { ran++; return { statusCode: 200, body: "hello from the handler" }; }, { mode: "block", log: false });
    const ok = await h(ev("/hello"), {});
    const blocked = await h(ev("/.env"), {});
    const edge = createEdgeHandler({ mode: "block", log: false });
    const cf = (uri) => ({ Records: [{ cf: { config: { eventType: "viewer-request" }, request: { clientIp: "203.0.113.40", method: "GET", uri, querystring: "", headers: {} } } }] });
    const edgeOk = await edge(cf("/a.jpg")), edgeBlocked = await edge(cf("/.env"));
    console.log(JSON.stringify({ ok: ok.statusCode, okBody: ok.body, blocked: blocked.statusCode, ran, edgeOk: edgeOk.uri, edgeBlocked: edgeBlocked.status, fwd: typeof fwd.handler }));
  `;
  const out = execFileSync(process.execPath, ["--input-type=module", "-e", script], { cwd: app, encoding: "utf8", env: { PATH: process.env.PATH, XDEFEND_UPSTREAM: "http://127.0.0.1:9" } });
  const r = JSON.parse(out.trim().split("\n").pop());
  assert.deepEqual(r, { ok: 200, okBody: "hello from the handler", blocked: 403, ran: 1, edgeOk: "/a.jpg", edgeBlocked: "403", fwd: "function" });
});
