package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Row 55 + AVAD L2/L3 in the JVM port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and avad.js)
 * replayed on IdentityList and Avad.toAvad, plus the two sequences PR #130 adds (identity-list-pending-cases.json, until
 * it merges), then thread safety.
 */
class IdentityListTest {
    static Js.JsObject read(String path) throws Exception {
        return (Js.JsObject) Js.jsonParse(new String(Files.readAllBytes(Paths.get(path)), StandardCharsets.UTF_8));
    }

    static Js.JsObject cases() throws Exception { return read("../conformance/avad-l2-l3-cases.json"); }

    static String canon(Object v) { return Js.jsonStringify(Js.fromJava(v, 0)); }

    static String str(Object o, String k) {
        Object v = o instanceof Js.JsObject ? ((Js.JsObject) o).get(k) : null;
        return v instanceof String ? (String) v : null;
    }

    /** one case (sequence or order) replayed on a fresh list with a controlled clock */
    static void replay(double start, Js.JsObject c) {
        String id = str(c, "id");
        Js.JsObject o = (Js.JsObject) c.get("options");
        final double[] clock = {start};
        IdentityList.Options opts = new IdentityList.Options().now(() -> clock[0]);
        for (String k : new String[] {"maxEntries", "maxTtlSeconds", "defaultTtlSeconds"}) {
            Object v = o.get(k);
            if (!(v instanceof Double)) continue;
            if (k.equals("maxEntries")) opts.maxEntries((Double) v);
            else if (k.equals("maxTtlSeconds")) opts.maxTtlSeconds((Double) v);
            else opts.defaultTtlSeconds((Double) v);
        }
        if (str(o, "orgId") != null) opts.orgId(str(o, "orgId"));
        if (str(o, "orderKey") != null) opts.orderKey(str(o, "orderKey"));
        if (str(o, "originId") != null) opts.originId(str(o, "originId"));
        IdentityList l = new IdentityList(opts);
        List<?> steps = (List<?>) c.get("steps");
        for (int i = 0; i < steps.size(); i++) {
            Js.JsObject s = (Js.JsObject) steps.get(i);
            clock[0] = start + (Double) s.get("at");
            String op = str(s, "op");
            List<?> args = s.get("args") instanceof List ? (List<?>) s.get("args") : new ArrayList<>();
            String a0 = args.isEmpty() || !(args.get(0) instanceof String) ? null : (String) args.get(0);
            Object got;
            switch (op) {
                case "add":
                    // a ttl that is not a number (a string, a bool, null) gets the default
                    got = args.size() > 1 && args.get(1) instanceof Double ? l.add(a0, (Double) args.get(1)) : l.add(a0);
                    break;
                case "has": got = l.has(a0); break;
                case "remove": got = l.remove(a0); break;
                case "size": got = l.size(); break;
                case "snapshot": got = l.snapshot(); break;
                case "expiresAt": got = l.expiresAt(a0); break;
                case "load":
                case "loadJson": {
                    String json = op.equals("load") ? Js.jsonStringify(args.get(0)) : str(s, "json");
                    try {
                        got = l.load(json);
                    } catch (IllegalArgumentException e) {
                        got = "throws";
                    }
                    break;
                }
                case "order": {
                    IdentityList.OrderResult r = l.applySignedOrder(str(s, "body"), str(s, "header"));
                    java.util.Map<String, Object> m = new java.util.LinkedHashMap<>();
                    m.put("ok", r.ok());
                    if (r.ok()) m.put("applied", r.applied());
                    else m.put("reason", r.reason());
                    got = m;
                    break;
                }
                default: fail(id + ": unknown op " + op); return;
            }
            Object want = s.get("expect");
            // byte-for-byte against the reference's JSON (key order included: ok first, as identity-list.js writes it)
            assertEquals(Js.jsonStringify(want), canon(got), id + " step " + i + " (" + op + ")");
        }
    }

    @Test void tokens() throws Exception {
        List<?> toks = (List<?>) cases().get("tokens");
        assertEquals(12, toks.size());
        for (Object t : toks) {
            Js.JsObject x = (Js.JsObject) t;
            assertEquals(x.get("accepted"), IdentityList.isIdentityToken(str(x, "token")), String.valueOf(str(x, "token")));
        }
    }

    @Test void sequences() throws Exception {
        Js.JsObject f = cases();
        List<?> seqs = (List<?>) f.get("sequences");
        assertTrue(seqs.size() >= 18, "only " + seqs.size() + " sequences");
        for (Object c : seqs) replay((Double) f.get("startMs"), (Js.JsObject) c);
    }

    @Test void orders() throws Exception {
        Js.JsObject f = cases();
        List<?> ords = (List<?>) f.get("orders");
        assertTrue(ords.size() >= 19, "only " + ords.size() + " orders");
        for (Object c : ords) replay((Double) f.get("startMs"), (Js.JsObject) c);
    }

    /** the 07:16 decision (a local add never evicts a live console-order entry): PR #130's two vectors, verbatim */
    @Test void localCatchNeverEvictsConsoleOrders() throws Exception {
        Js.JsObject f = read("src/test/resources/identity-list-pending-cases.json");
        List<?> seqs = (List<?>) f.get("sequences");
        assertEquals(2, seqs.size());
        for (Object c : seqs) replay((Double) f.get("startMs"), (Js.JsObject) c);
    }

    @Test void restartRoundTripAndForeignOriginRefused() {
        final double[] clock = {1_767_000_000_000.0};
        IdentityList a = new IdentityList(new IdentityList.Options().originId("w1").now(() -> clock[0]));
        String t = "ab".repeat(32);
        assertTrue(a.add(t, 120));
        String snap = a.snapshotJson();
        IdentityList b = new IdentityList(new IdentityList.Options().originId("w1").now(() -> clock[0]));
        assertEquals(1, b.load(snap));
        assertTrue(b.has(t));
        assertThrows(IllegalArgumentException.class, () -> b.load(snap), "the same generation twice");
        IdentityList c = new IdentityList(new IdentityList.Options().originId("w2").now(() -> clock[0]));
        assertThrows(IllegalArgumentException.class, () -> c.load(snap));
        assertFalse(c.has(t));
        assertThrows(IllegalArgumentException.class, () -> c.load("{not json"));
        assertNull(c.expiresAt(t));
        assertNotNull(b.expiresAt(t));
    }

    @Test void orderKeyNeverPrinted() {
        IdentityList l = new IdentityList(new IdentityList.Options().orgId("o").orderKey("super-secret-order-key-1").originId("x1"));
        assertFalse(l.toString().contains("super-secret"));
        assertFalse(new IdentityList.Options().orderKey("super-secret-order-key-1").toString().contains("super-secret"));
        assertThrows(IllegalArgumentException.class, () -> new IdentityList(new IdentityList.Options().orderKey("short")));
        assertThrows(IllegalArgumentException.class, () -> new IdentityList(new IdentityList.Options().originId("bad origin")));
        assertEquals("not_configured", new IdentityList().applySignedOrder("{}", "t=1,v1=" + "a".repeat(64)).reason());
    }

    @Test void oneLockManyThreads() throws Exception {
        IdentityList l = new IdentityList(new IdentityList.Options().maxEntries(500));
        int n = 8;
        CountDownLatch go = new CountDownLatch(1), done = new CountDownLatch(n);
        AtomicInteger errors = new AtomicInteger();
        for (int w = 0; w < n; w++) {
            final int base = w;
            new Thread(() -> {
                try {
                    go.await();
                    for (int i = 0; i < 400; i++) {
                        String tok = String.format("%064x", base * 1000 + i);
                        l.add(tok, 60);
                        l.has(tok);
                        if (i % 7 == 0) l.remove(tok);
                        if (i % 50 == 0) l.snapshot();
                    }
                } catch (Throwable e) {
                    errors.incrementAndGet();
                } finally {
                    done.countDown();
                }
            }).start();
        }
        go.countDown();
        done.await();
        assertEquals(0, errors.get());
        assertTrue(l.size() <= 500);
    }
}
