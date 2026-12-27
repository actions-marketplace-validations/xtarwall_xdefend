// Decoy routes cannot be dodged by spelling (client.js canonicalPath, XD042: the one canonical form all 8 ports share,
// conformance/README.md): many upstreams merge "//", decode unreserved escapes, drop Tomcat/Spring ";params", resolve
// ".." and (case-insensitive routers) fold case, so the decoy guard matches those spellings too. %2F, %5C, '\' and %3B
// never become structure (XD042 reversed the old JS-only decoding of them: on Express, Go 1.22+ and Rails it made a real
// path such as /admin%2Fbackup.zip a decoy hit). The exact-path behaviour the shared conformance vectors pin is unchanged:
// case is folded only with ignoreCase (the front door turns it on), and a route configured as "/a/" still does not
// match "/a" in the library (the front door stores "/a/" as "/a" instead).
import { test } from "node:test";
import assert from "node:assert/strict";
import { createDecoyGuard } from "../client.js";

const guard = (opts = {}) => createDecoyGuard({ routes: [{ decoyId: "d1", path: "/wp-admin-old" }, { decoyId: "d2", path: "/wp-backup/" }], ...opts });
const hit = async (g, url) => (await g.inspect({ url, headers: {} }))?.decoyId ?? null;

test("decoy path: spellings an upstream routes to the same handler all hit the decoy", async () => {
  const g = guard();
  for (const url of ["/wp-admin-old", "/wp-admin-old/", "//wp-admin-old", "///wp-admin-old//", "/%77p-admin-old", "/%77%70%2Dadmin%2dold",
    "/wp-admin-old;x=1", "/wp-admin-old;jsessionid=AB12/", "/x/../wp-admin-old", "/./wp-admin-old", "/../wp-admin-old",
    "/x/%2e%2e/wp-admin-old", "/x/..;/wp-admin-old", "/wp-admin-old?q=1", "http://h.test//wp-admin-old;a=b", "/wp-admin-old/x/..", "/wp-admin-old/."]) {
    assert.equal(await hit(g, url), "d1", url);
  }
});

test("decoy path: reserved escapes keep their meaning, and other paths never match", async () => {
  const g = guard();
  for (const url of ["/wp-admin-old%3Fx", "/wp-admin-old%23", "/wp-admin-old%2577", "/wp-admin-older", "/wp-admin-old/x", "/wp-admin", "/", "/x/wp-admin-old", "/wp-admin-old..", "/%2577p-admin-old",
    // XD042: %2F, %5C and '\' are never decoded into a '/' (the library used to; vectors r0447-r0456 pin it for every port)
    "/wp-admin-old%2f", "/wp-admin-old%2F", "\\wp-admin-old", "/wp-admin-old%5c", "/wp-admin-old\\", "/x%2F..%2Fwp-admin-old", "/x\\..\\wp-admin-old"]) {
    assert.equal(await hit(g, url), null, url);
  }
});

test("decoy path: a path parameter in a raw segment (';' or an encoded one, %3B / %3b / %253B) is cut before matching, as every port does", async () => {
  const g = guard();
  for (const url of ["/wp-admin-old%3bx", "/wp-admin-old%3Bjsessionid=AB12", "/wp-admin-old%253Bx", "/wp-backup/%3Bx"]) assert.ok(["d1", "d2"].includes(await hit(g, url)), url);
  for (const url of ["/wp-admin-old.bak%3Bx", "/wp-admin-oldx;x", "/wp-admin-old/x%3By", "/x%3By/wp-admin-old"]) assert.equal(await hit(g, url), null, url);
});

test("decoy path: the cut path is never re-spelled, so a %3B cut joined with a re-spelling is not a hit (all 8 ports agree; review PR #103)", async () => {
  // canonicalPath runs on the raw path only (it keeps %3B); the cut path is looked up as it is. These are pinned for
  // every port in conformance/cases.json too.
  for (const g of [guard(), guard({ ignoreCase: true })]) {
    for (const url of ["/x/..%3Bfoo/wp-admin-old", "//wp-admin-old%3Bx", "/x/../wp-admin-old%3Bx", "/%77p-admin-old%3Bx", "/wp-admin-old%2F%3Bx"]) assert.equal(await hit(g, url), null, url);
  }
  // the front door (ignoreCase) still folds case on the cut path: an encoded parameter reaches the decoy in any case
  const ci = guard({ ignoreCase: true });
  for (const url of ["/WP-ADMIN-OLD%3Bx", "/Wp-Admin-Old%253Bx", "/WP-BACKUP/%3bx"]) assert.ok(["d1", "d2"].includes(await hit(ci, url)), url);
  // XD042 (every port now): a raw ';' on a re-spelled path still hits, through canonicalPath on the raw path
  for (const url of ["//wp-admin-old;x", "/;x/wp-admin-old", "/x;y/../wp-admin-old", "/%77p-admin-old;x"]) assert.equal(await hit(guard(), url), "d1", url);
  assert.equal(await hit(guard(), "/wp-admin-old%2F;x"), null);   // XD042: %2F stays literal
  // review PR #107 MEDIUM: the same holds for a decoy that ends in '/' (d2 = /wp-backup/)
  for (const g of [guard(), guard({ ignoreCase: true })]) {
    for (const url of ["//wp-backup/;x", "/x/../wp-backup/;x", "/%77p-backup/;x", "/x/..;foo/wp-backup/;y"]) assert.equal(await hit(g, url), "d2", url);
  }
  assert.equal(await hit(guard({ ignoreCase: true }), "//WP-BACKUP/;x"), "d2");
  // and an encoded parameter is still never re-spelled (the five shared vectors stay misses)
  for (const url of ["//wp-backup/%3Bx", "/x/../wp-backup/%3Bx"]) assert.equal(await hit(guard(), url), null, url);
});

test("decoy path: case is folded only with ignoreCase (the library default stays case-sensitive, as conformance pins)", async () => {
  assert.equal(await hit(guard(), "/WP-ADMIN-OLD"), null);
  assert.equal(await hit(guard(), "/Wp-Admin-Old"), null);
  const ci = guard({ ignoreCase: true });
  for (const url of ["/WP-ADMIN-OLD", "/Wp-Admin-Old/", "//WP-admin-OLD;x=1", "/%57P-ADMIN-OLD"]) assert.equal(await hit(ci, url), "d1", url);
  // a route configured with capitals matches its lower-case spelling under ignoreCase
  const upper = createDecoyGuard({ routes: [{ decoyId: "u", path: "/Old-Admin" }], ignoreCase: true });
  assert.equal(await hit(upper, "/old-admin"), "u");
  assert.equal(await hit(createDecoyGuard({ routes: [{ decoyId: "u", path: "/Old-Admin" }] }), "/old-admin"), null);
});

test("decoy path: a route configured with a trailing '/' keeps the library's exact meaning, matched in any spelling", async () => {
  const g = guard();
  assert.equal(await hit(g, "/wp-backup/"), "d2");
  assert.equal(await hit(g, "//wp-backup//"), "d2");
  assert.equal(await hit(g, "/wp-backup%2f"), null);   // XD042: %2F stays literal
  assert.equal(await hit(g, "/wp-backup/;x"), "d2");    // review PR #107: the slash survives the ';x' cut
  assert.equal(await hit(g, "/wp-backup/."), "d2");
  assert.equal(await hit(g, "/wp-backup"), null);   // conformance r0395: unchanged
});

test("decoy path (XD042): ignoreCase folds ASCII A-Z only, never a Unicode case mapping", async () => {
  const ci = guard({ ignoreCase: true });
  assert.equal(await hit(ci, "/WP-ADMİN-OLD"), null);        // U+0130 is not folded to 'i'
  assert.equal(await hit(ci, "/wp-admin-ol\u212A"), null);  // KELVIN SIGN is not 'k'
  const k = createDecoyGuard({ routes: [{ decoyId: "k", path: "/kelvin" }], ignoreCase: true });
  assert.equal(await hit(k, "/\u212Aelvin"), null);
  assert.equal(await hit(k, "/KELVIN"), "k");
});

test("decoy path (XD042): conformance/decoy-path-cases.json is what the generator writes, and JS replays every case", async () => {
  const { render } = await import("../scripts/gen-decoy-path-cases.mjs");
  const { readFileSync } = await import("node:fs");
  const file = readFileSync(new URL("../conformance/decoy-path-cases.json", import.meta.url), "utf8");
  assert.equal(file, await render(), "run node scripts/gen-decoy-path-cases.mjs");
  const d = JSON.parse(file);
  const g = createDecoyGuard({ routes: d.routes });
  let bad = 0;
  for (const [url, want] of d.cases) if (((await g.inspect({ method: "GET", url, headers: {} }))?.decoyId ?? null) !== want) bad++;
  assert.equal(bad, 0);
  assert.ok(d.cases.length > 5000);
});

test("decoy path (XD045): JS replays conformance/decoy-path-cases.json ignoreCaseCases (the vectors .NET IgnoreCase replays)", async () => {
  const { readFileSync } = await import("node:fs");
  const d = JSON.parse(readFileSync(new URL("../conformance/decoy-path-cases.json", import.meta.url), "utf8"));
  const g = createDecoyGuard({ routes: d.routes, ignoreCase: true });
  let bad = 0;
  for (const [url, want] of d.ignoreCaseCases) if (((await g.inspect({ method: "GET", url, headers: {} }))?.decoyId ?? null) !== want) bad++;
  assert.equal(bad, 0);
  const m = new Map(d.ignoreCaseCases);
  for (const [u, want] of [["/ADMIN-OLD", "d-route"], ["/ADMIN-OLD%3Bx", "d-route"], ["/old-admin", "d-upper"], ["/ADMİN-OLD", null], ["/admin-olK", null]]) assert.equal(m.get(u), want, u);
});

test("decoy path (XD042B): a route that is not already canonical is refused at config time (it would trap another path)", async () => {
  const { readFileSync } = await import("node:fs");
  const d = JSON.parse(readFileSync(new URL("../conformance/decoy-path-cases.json", import.meta.url), "utf8"));
  assert.ok(d.routeChecks.length >= 40);
  for (const [path, refused] of d.routeChecks) {
    const build = () => createDecoyGuard({ routes: [{ decoyId: "d-check", path }] });
    if (refused) assert.throws(build, (e) => e.message.startsWith("decoy guard: route ") && e.message.includes(JSON.stringify(path)), path);
    else assert.doesNotThrow(build, path);
  }
  // the reviewer's repro: "/..;/" used to canonicalise to "/" and trap the homepage
  assert.throws(() => createDecoyGuard({ routes: [{ decoyId: "x", path: "/..;/" }] }), /resolves to "\/"/);
  for (const path of ["/..;/", "/%2e%2e", "/;", "/.;/admin", "//admin", "/a/../admin", "/"]) assert.ok(d.routeChecks.some(([p, r]) => p === path && r), path);
  // XD045: "/" is canonical but traps the homepage by explicit config: refused too, in the same error family
  assert.throws(() => createDecoyGuard({ routes: [{ decoyId: "home", path: "/" }] }), /^Error: decoy guard: route "\/" is the site root/);
  // ignoreCase never refuses a cased route (the check keeps case)
  assert.doesNotThrow(() => createDecoyGuard({ routes: [{ decoyId: "u", path: "/Old-Admin" }], ignoreCase: true }));
});
