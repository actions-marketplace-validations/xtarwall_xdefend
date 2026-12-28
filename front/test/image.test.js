// The front-door image's release wiring, checked without Docker (0.1.10 list item 28, REVIEW-XD-PR99 LOWs):
//  - every file front/proxy/Dockerfile copies in is in release-front-image.yml's pull_request paths filter, so a PR that
//    changes what the image runs gets the arm64 build and smoke too (front-door.yml's image job covers amd64 only);
//  - a release is tagged :<major>.<minor> as well as :0 (under 0.x a minor may break, so :0.1 is the tag to follow);
//  - the HEALTHCHECK probes the address the server listens on: XDEFEND_HOST when it names one host, 127.0.0.1 for the
//    wildcard default (an IPv6-only or container-IP bind reported unhealthy before).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawn } from "node:child_process";
import http from "node:http";

const root = new URL("../../", import.meta.url);
const dockerfile = readFileSync(new URL("front/proxy/Dockerfile", root), "utf8");
const workflow = readFileSync(new URL(".github/workflows/release-front-image.yml", root), "utf8");

function prPaths() {
  const block = /\n {2}pull_request:\n {4}paths:[^\n]*\n((?: {6}- .*\n)+)/.exec(workflow);
  assert.ok(block, "release-front-image.yml has an on.pull_request.paths list");
  return block[1].trim().split("\n").map((l) => l.replace(/^\s*- /, "").replace(/^["']|["']$/g, ""));
}
const covered = (file, paths) => paths.some((p) => p === file || (p.endsWith("/**") && file.startsWith(p.slice(0, -2))));

test("every file the image copies in is in the PR paths filter (the arm64 build + smoke runs when it changes)", () => {
  const paths = prPaths();
  const copied = [];
  for (const line of dockerfile.split("\n")) {
    const m = /^COPY\s+(.+)\s+\S+$/.exec(line.trim());
    if (m) copied.push(...m[1].split(/\s+/).filter((f) => !f.startsWith("--")));
  }
  assert.ok(copied.length >= 10, `read the COPY lines (${copied.length} files)`);
  const missing = copied.filter((f) => !covered(f, paths));
  assert.deepEqual(missing, [], "files the image runs but the PR paths filter misses");
  for (const f of ["front/proxy/Dockerfile", "front/proxy/Dockerfile.dockerignore", "scripts/front-image-smoke.sh", ".github/workflows/release-front-image.yml"]) {
    assert.ok(covered(f, paths), f);
  }
});

test("a release is tagged :<version>, :<major>.<minor> and :<major>", () => {
  const line = workflow.split("\n").find((l) => l.includes('echo "tags='));
  assert.ok(line && line.includes("release=true"), "the release tags line");
  const tags = /tags=([^"]+)"/.exec(line)[1];
  assert.match(tags, /-t \$IMAGE:\$v(?:\s|$)/);
  assert.match(tags, /-t \$IMAGE:\$\{v%\.\*\}/, ":<major>.<minor> (0.1.12 -> 0.1)");
  assert.match(tags, /-t \$IMAGE:\$\{v%%\.\*\}/, ":<major> (0.1.12 -> 0)");
  // the shell expansions mean what the test says
  const v = "0.1.12";
  assert.equal(v.replace(/\.[^.]*$/, ""), "0.1"); // ${v%.*}
  assert.equal(v.replace(/\..*$/, ""), "0"); // ${v%%.*}
});

function healthScript() {
  const m = /HEALTHCHECK[^\n]*\\\n\s*CMD (\[.*\])/.exec(dockerfile);
  assert.ok(m, "the HEALTHCHECK CMD line");
  const argv = JSON.parse(m[1]);
  assert.deepEqual(argv.slice(0, 2), ["node", "-e"]);
  return argv[2];
}
async function probe(host, env) {
  const srv = http.createServer((req, res) => { res.statusCode = req.url === "/__xdefend/health" ? 200 : 404; res.end(); });
  try {
    await new Promise((resolve, reject) => { srv.once("error", reject); srv.listen(0, host, resolve); });
  } catch {
    return null; // this host cannot bind that address (no IPv6 loopback): nothing to check
  }
  try {
    const child = spawn(process.execPath, ["-e", healthScript()], { env: { PATH: process.env.PATH, XDEFEND_PORT: String(srv.address().port), ...env }, stdio: "ignore" });
    return await new Promise((resolve) => child.on("exit", (code) => resolve(code)));
  } finally {
    srv.closeAllConnections();
    await new Promise((r) => srv.close(() => r()));
  }
}

test("the HEALTHCHECK probes XDEFEND_HOST when it names one host, else 127.0.0.1", async (t) => {
  assert.equal(await probe("127.0.0.1", {}), 0, "default host: 127.0.0.1");
  assert.equal(await probe("127.0.0.1", { XDEFEND_HOST: "0.0.0.0" }), 0, "0.0.0.0: 127.0.0.1");
  assert.equal(await probe("127.0.0.1", { XDEFEND_HOST: "127.0.0.1" }), 0, "an IPv4 host");
  const v6 = await probe("::1", { XDEFEND_HOST: "::1" });
  if (v6 === null) t.diagnostic("no IPv6 loopback here: the ::1 case was not run");
  else assert.equal(v6, 0, "an IPv6-only bind (::1) is probed on ::1, not 127.0.0.1");
});
