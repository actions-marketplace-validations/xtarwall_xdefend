import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { cases } from "./cases.mjs";
import { main, canonical, verifyLedger, verifyTracePack, publicKeyFromPem, parseStrictJson, parseCheckpoints, VerifyFail } from "../xtarwall-verify.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fx = join(here, "fixtures");
const cli = join(here, "..", "xtarwall-verify.mjs");
const run = (args, limits = {}) => {
  let out = "";
  const code = main(args, (s) => { out += s + "\n"; }, (s) => { out += s + "\n"; }, limits);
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

test("R7 strict JSON: duplicate keys, non-canonical numbers and lone surrogates are refused; plain JSON reads as JSON.parse", () => {
  for (const bad of ['{"a":1,"a":2}', '{"a":{"b":1,"b":1}}', '[1.0]', '[1e0]', '[-0]', '[9007199254740993]', '[1e+21]', '["\\ud800"]', '{"\\u0061":1,"a":2}']) {
    assert.throws(() => parseStrictJson(bad), VerifyFail, bad);
  }
  for (const syntax of ['{"a":1,}', '[1] x', "{'a':1}", '[01]']) assert.throws(() => parseStrictJson(syntax), SyntaxError, syntax);
  const ok = '{"b":[1,-2,0.5,"x\\n\\u00e9",true,false,null,{}],"a":{"__proto__":{"p":1}}}';
  assert.deepEqual(parseStrictJson(ok), JSON.parse(ok));
  assert.equal(Object.getPrototypeOf(parseStrictJson(ok).a), Object.prototype, "__proto__ is an own key, not the prototype");
  assert.throws(() => parseCheckpoints('{"n":1}\n{"n":2,"n":3}'), VerifyFail, "JSON lines are strict too");
});

test("R8 caps: input over the size cap or the nesting cap is a FAIL (exit 1), not a usage error", () => {
  const big = run([join(fx, "ledger/valid.json"), "--pubkey", join(fx, "keys/org.pub.pem")], { maxBytes: 1000 });
  assert.equal(big.code, 1, big.out);
  assert.match(big.out, /FAIL: input refused: valid\.json is \d+ bytes, over the 1000-byte cap/);
  const deep = run([join(fx, "ledger/valid.json"), "--pubkey", join(fx, "keys/org.pub.pem")], { maxDepth: 3 });
  assert.equal(deep.code, 1, deep.out);
  assert.match(deep.out, /nested deeper than 3 levels/);
  assert.throws(() => parseStrictJson("[".repeat(100000) + "]".repeat(100000)), VerifyFail, "no stack overflow on deep input");
});

test("R7 the forged files would pass a plain JSON.parse reader (the fixture really tests the bug)", () => {
  const key = publicKeyFromPem(read("keys/org.pub.pem"));
  for (const f of ["ledger/duplicate-payload-key.json", "ledger/noncanonical-number.json"]) assert.equal(verifyLedger(JSON.parse(read(f)), key).ok, true, f);
});
