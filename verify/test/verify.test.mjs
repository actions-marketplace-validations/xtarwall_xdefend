import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { cases } from "./cases.mjs";
import { main, canonical, verifyLedger, verifyTracePack, publicKeyFromPem } from "../xtarwall-verify.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fx = join(here, "fixtures");
const cli = join(here, "..", "xtarwall-verify.mjs");
const run = (args) => {
  let out = "";
  const code = main(args, (s) => { out += s + "\n"; }, (s) => { out += s + "\n"; });
  return { code, out };
};
const read = (p) => readFileSync(join(fx, p), "utf8");

for (const [name, args, code, text] of cases) {
  test(name, () => {
    const isPath = (a, i) => !a.startsWith("--") && a !== "trace" && !(i > 0 && args[i - 1] === "--json");
    const r = run(args.map((a, i) => (isPath(a, i) ? join(fx, a) : a)));
    assert.equal(r.code, code, r.out);
    assert.ok(r.out.includes(text), `expected "${text}" in:\n${r.out}`);
  });
}

test("the CLI runs as a script with --json and the documented exit codes", () => {
  const ok = spawnSync(process.execPath, [cli, join(fx, "ledger/valid.json"), "--pubkey", join(fx, "keys/org.pub.pem"), "--checkpoint", join(fx, "ledger/checkpoints.jsonl"), "--json"], { encoding: "utf8" });
  assert.equal(ok.status, 0, ok.stderr);
  const v = JSON.parse(ok.stdout);
  assert.deepEqual({ ok: v.ok, events: v.events, checkpoints: v.checkpoints, anchoredSeq: v.anchoredSeq }, { ok: true, events: 6, checkpoints: 2, anchoredSeq: 6 });
  const bad = spawnSync(process.execPath, [cli, "trace", join(fx, "trace/pack-cut-short.json"), "--pubkey", join(fx, "keys/org.pub.pem"), "--json"], { encoding: "utf8" });
  assert.equal(bad.status, 1);
  assert.equal(JSON.parse(bad.stdout).ok, false);
  assert.equal(spawnSync(process.execPath, [cli, "--bogus"], { encoding: "utf8" }).status, 2);
});

test("a private key given as --pubkey is refused (exit 2)", () => {
  assert.throws(() => publicKeyFromPem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"), /PRIVATE key/);
});

test("canonical() sorts keys at every level and keeps array order", () => {
  assert.equal(canonical({ b: 1, a: { d: [2, { y: 1, x: 0 }], c: null } }), '{"a":{"c":null,"d":[2,{"x":0,"y":1}]},"b":1}');
});

test("library API: the first broken record is named", () => {
  const key = publicKeyFromPem(read("keys/org.pub.pem"));
  const v = verifyLedger(JSON.parse(read("ledger/edited.json")), key);
  assert.equal(v.ok, false);
  assert.match(v.error, /^seq 3:/);
  assert.equal(v.events, 2, "records before the break are counted");
  const p = verifyTracePack(JSON.parse(read("trace/pack.json")), key);
  assert.equal(p.ok, true);
  assert.match(p.packSha256, /^[0-9a-f]{64}$/);
});

test("fixtures hold no private key material", () => {
  const files = spawnSync("grep", ["-rl", "PRIVATE", fx], { encoding: "utf8" });
  assert.equal(files.stdout.trim(), "");
});
