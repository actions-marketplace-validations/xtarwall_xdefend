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
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * Row 55 + AVAD L2/L3 in the JVM port: conformance/avad-l2-l3-cases.json (generated from identity-list.js and avad.js)
 * replayed on IdentityList and Avad.toAvad (every sequence and order, incl. seq-local-full-keeps-orders, seq-order-entry-cap
 * and order-duplicate-token), the response feed golden, then thread safety.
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
        avadMark(id);
    }

    /** records a shared vector this port replayed with the recorded answer, for scripts/avad-port.mjs (the AVAD L2/L3
     *  runner): one id per line in $XDEFEND_AVAD_REPORT; unset (every normal run): nothing is written */
    static synchronized void avadMark(String id) {
        String p = System.getenv("XDEFEND_AVAD_REPORT");
        if (p == null || p.isEmpty()) return;
        try {
            java.nio.file.Files.writeString(java.nio.file.Path.of(p), id + "\n", java.nio.charset.StandardCharsets.UTF_8,
                    java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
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
        assertTrue(seqs.size() >= 20, "only " + seqs.size() + " sequences");
        for (Object c : seqs) replay((Double) f.get("startMs"), (Js.JsObject) c);
    }

    @Test void orders() throws Exception {
        Js.JsObject f = cases();
        List<?> ords = (List<?>) f.get("orders");
        assertTrue(ords.size() >= 20, "only " + ords.size() + " orders");
        for (Object c : ords) replay((Double) f.get("startMs"), (Js.JsObject) c);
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

    // ---- AVAD response class + feeds response rows -------------------------------------------------------------------

    static Object plain(Object v) {
        if (v == null || v == Js.NULL) return null;
        if (v instanceof Js.JsObject) {
            Js.JsObject o = (Js.JsObject) v;
            Map<String, Object> m = new LinkedHashMap<>();
            for (int i = 0; i < o.size(); i++) m.put(o.keys.get(i), plain(o.vals.get(i)));
            return m;
        }
        if (v instanceof List) {
            List<Object> l = new ArrayList<>();
            for (Object x : (List<?>) v) l.add(plain(x));
            return l;
        }
        return v;
    }

    @SuppressWarnings("unchecked")
    @Test void avadResponseVectors() throws Exception {
        List<?> rs = (List<?>) cases().get("responses");
        assertEquals(5, rs.size());
        for (Object o : rs) {
            Js.JsObject r = (Js.JsObject) o;
            Map<String, Object> out = Avad.toAvad((Map<String, Object>) plain(r.get("event")), str(r.get("opts"), "id"), false, null);
            assertEquals(Js.jsonStringify(r.get("avad")), canon(out), str(r, "id"));
            avadMark(str(r, "id"));
        }
    }

    /** a golden event as the JVM Event (JS null = absent; a non-number expires = none; a non-string kind = none) */
    static Event goldenEvent(Js.JsObject e) {
        Object asn = e.get("asn"), ts = e.get("timestamp"), x = e.get("expires"), id = e.get("identity");
        Event ev = Event.of(str(e, "type"), str(e, "action"), str(e, "ruleId"), str(e, "ref"), str(e, "method"), str(e, "path"),
                str(e, "ip"), asn instanceof Double ? (Integer) ((Double) asn).intValue() : null, str(e, "country"), str(e, "userAgent"),
                ts instanceof Double ? (Double) ts : 0);
        AvadIdentity ai = id instanceof Js.JsObject ? new AvadIdentity(str(id, "kind"), str(id, "hash"), str(id, "hash_key_id")) : null;
        return ev.withResponse(x instanceof Double ? (Double) x : Double.NaN, ai);
    }

    /** python/tests/fixtures/response_feed_golden.json (from feeds.js) byte for byte, 10 of 11: the case with action null is
     *  skipped (Event.action is a String; feeds.js writes that null into the OCSF / ECS / Sentinel rows) */
    @Test void responseFeedGolden() throws Exception {
        List<?> rows = (List<?>) Js.jsonParse(new String(Files.readAllBytes(Paths.get("../python/tests/fixtures/response_feed_golden.json")), StandardCharsets.UTF_8));
        int n = 0;
        for (int i = 0; i < rows.size(); i++) {
            Js.JsObject r = (Js.JsObject) rows.get(i), e = (Js.JsObject) r.get("ev");
            if (!(e.get("action") instanceof String)) continue;
            Event ev = goldenEvent(e);
            assertEquals(str(r, "severity"), Feeds.feedSeverity(ev), i + " severity");
            assertEquals(str(r, "message"), Feeds.describeFeedEvent(ev), i + " message");
            assertEquals(Js.jsonStringify(r.get("ocsf")), canon(Feeds.toOcsf(ev)), i + " ocsf");
            assertEquals(Js.jsonStringify(r.get("ecs")), canon(Feeds.toEcs(ev)), i + " ecs");
            assertEquals(Js.jsonStringify(r.get("siem")), canon(Feeds.toSiemEvent(ev)), i + " siem");
            n++;
        }
        assertEquals(10, n);
    }

    // ---- the guard: shared list, quarantine, response events ---------------------------------------------------------

    static String tok(String v) {
        try {
            StringBuilder b = new StringBuilder();
            for (byte x : MessageDigest.getInstance("SHA-256").digest(v.getBytes(StandardCharsets.UTF_8))) b.append(String.format("%02x", x));
            return b.toString();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    final double[] clock = {1_767_000_000_000.0};
    final List<Throwable> errors = new CopyOnWriteArrayList<>();
    final List<Event> events = new CopyOnWriteArrayList<>();

    static DecoyGuard decoys() {
        return DecoyGuard.builder().route("r1", "/admin-old").record("h1", "row-77").build();
    }

    static Info sameOrigin(String target, String session) {
        Info i = Info.of("GET", target).ip("203.0.113.5").header("host", "app.example").header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "cors").header("sec-fetch-dest", "empty");
        return session == null ? i : i.header("x-session", session);
    }

    Options quarantining(IdentityList list, Mode mode) {
        return new Options().mode(mode).decoys(decoys()).identityList(list).quarantine(600)
                .quarantineIdentity(i -> { String s = i.headers().get("x-session"); return s == null ? null : new AvadIdentity("session", tok(s), "k1"); })
                .now(() -> clock[0]).onError(errors::add).onEvent(events::add);
    }

    static List<String> fromHeader(Info i) { String s = i.headers().get("x-session"); return s == null ? null : List.of(tok(s)); }

    List<Event> responses() {
        List<Event> out = new ArrayList<>();
        for (Event e : events) if (e.type().equals("response")) out.add(e);
        return out;
    }

    @Test void offByDefaultAndRefusedWithoutItsParts() {
        IdentityList list = new IdentityList();
        assertThrows(IllegalArgumentException.class, () -> XDefend.create(new Options().mode(Mode.BLOCK).quarantine(true)
                .quarantineIdentity(i -> null)), "no list");
        assertThrows(IllegalArgumentException.class, () -> XDefend.create(new Options().mode(Mode.BLOCK).identityList(list).quarantine(true)), "no quarantineIdentity");
        // a list without identityOf, and no quarantine: nothing is read, nothing is added
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).identityList(list).onEvent(events::add));
        g.decide(sameOrigin("/admin-old", "S1"));
        assertEquals(0, list.size());
        assertTrue(responses().isEmpty());
    }

    @Test void quarantineCrossGuardAndRelease() {
        IdentityList list = new IdentityList(new IdentityList.Options().maxTtlSeconds(300).now(() -> clock[0]));
        XDefend app = XDefend.create(quarantining(list, Mode.BLOCK));
        XDefend front = XDefend.create(new Options().mode(Mode.BLOCK).identityOf(IdentityListTest::fromHeader).identityList(list).now(() -> clock[0]));
        Info plain = Info.of("GET", "/").ip("198.51.100.7").header("x-session", "S1");
        assertFalse(front.decide(plain).blocked(), "not listed yet");
        app.decide(sameOrigin("/admin-old", "S1"));
        assertTrue(list.has(tok("S1")));
        assertTrue(front.decide(plain).blocked(), "the other guard refuses the quarantined identity");
        List<Event> rs = responses();
        assertEquals(1, rs.size());
        Event q = rs.get(0);
        assertEquals("identity_quarantine", q.action());
        assertEquals(tok("S1"), q.identity().hash());
        assertEquals(clock[0] + 300_000, q.expires(), "expiry capped by the list");
        Map<String, Object> avad = Avad.toAvad(q);
        assertEquals("response.identity_quarantine", avad.get("signal"));
        assertEquals("response", avad.get("class"));
        assertTrue(list.remove(tok("S1")));
        assertFalse(front.decide(plain).blocked(), "one-step release");
        assertTrue(errors.isEmpty(), errors.toString());
    }

    @Test void crossSiteAndAnonymousNeverQuarantine() {
        IdentityList list = new IdentityList();
        XDefend app = XDefend.create(quarantining(list, Mode.BLOCK));
        app.decide(Info.of("GET", "/admin-old").ip("203.0.113.6").header("sec-fetch-site", "cross-site").header("sec-fetch-mode", "navigate")
                .header("x-session", "VICTIM"));
        app.decide(Info.of("GET", "/admin-old").ip("203.0.113.8").header("x-session", "NOMARKS"));
        app.decide(sameOrigin("/admin-old", null).ip("203.0.113.9"));
        assertEquals(0, list.size());
        assertTrue(responses().isEmpty());
    }

    @Test void onlyInTheAppsOwnBlockMode() {
        IdentityList list = new IdentityList();
        XDefend app = XDefend.create(quarantining(list, Mode.OBSERVE));
        assertTrue(errors.stream().anyMatch(e -> String.valueOf(e.getMessage()).contains("quarantine is configured but off")), errors.toString());
        app.decide(sameOrigin("/admin-old", "S1"));
        app.honeyRead("row-77", sameOrigin("/rows", "S2"));
        assertEquals(0, list.size());
    }

    @Test void honeyReadQuarantinesInBlockMode() {
        IdentityList list = new IdentityList();
        XDefend app = XDefend.create(quarantining(list, Mode.BLOCK));
        assertEquals("h1", app.honeyRead("row-77", sameOrigin("/rows", "S2")));
        assertTrue(list.has(tok("S2")));
    }

    @Test void badHookShapeAndFullListFailOpen() throws Exception {
        IdentityList list = new IdentityList(new IdentityList.Options().maxEntries(1));
        XDefend bad = XDefend.create(quarantining(list, Mode.BLOCK).quarantineIdentity(i -> new AvadIdentity("session", "raw-user-id", "k1")));
        bad.decide(sameOrigin("/admin-old", "S1"));
        assertEquals(0, list.size());
        assertTrue(errors.stream().anyMatch(e -> String.valueOf(e.getMessage()).contains("nothing quarantined")));
        errors.clear();
        // a list full of console-ordered identities: the local catch is refused and onError is told
        IdentityList full = new IdentityList(new IdentityList.Options().maxEntries(1).orgId("org-test-1").orderKey("test-order-key-not-a-secret-0001")
                .now(() -> 1_767_000_000_000.0));
        String body = "{\"orgId\":\"org-test-1\",\"issuedAt\":1767000000,\"identities\":[{\"token\":\"" + "a".repeat(64) + "\",\"ttlSeconds\":600}]}";
        assertTrue(full.applySignedOrder(body, "t=1767000000,v1=" + hmac("test-order-key-not-a-secret-0001", "1767000000." + body)).ok());
        XDefend g = XDefend.create(quarantining(full, Mode.BLOCK));
        g.decide(sameOrigin("/admin-old", "S9"));
        assertTrue(full.has("a".repeat(64)), "the console order stays");
        assertFalse(full.has(tok("S9")));
        assertTrue(errors.stream().anyMatch(e -> String.valueOf(e.getMessage()).contains("full of console-ordered")), errors.toString());
    }

    static String hmac(String key, String msg) throws Exception {
        javax.crypto.Mac m = javax.crypto.Mac.getInstance("HmacSHA256");
        m.init(new javax.crypto.spec.SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        StringBuilder b = new StringBuilder();
        for (byte x : m.doFinal(msg.getBytes(StandardCharsets.UTF_8))) b.append(String.format("%02x", x));
        return b.toString();
    }

    void await(java.util.function.BooleanSupplier ok) throws InterruptedException {
        for (int i = 0; i < 200 && !ok.getAsBoolean(); i++) Thread.sleep(10);
    }

    @Test void responseEventOnlyAfterTheHookSucceeded() throws Exception {
        Trap good = new Trap().identify(i -> { String s = i.headers().get("x-session"); return s == null ? null : Trap.Id.session(s); })
                .onEvict((id, ctx) -> { });
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).contain(true).trap(good).now(() -> clock[0])
                .onError(errors::add).onEvent(events::add));
        g.decide(sameOrigin("/admin-old", "S1"));
        await(() -> !responses().isEmpty());
        assertEquals(1, responses().size());
        assertEquals("session_kill", responses().get(0).action());
        events.clear();
        Trap bad = new Trap().identify(i -> Trap.Id.session("S2")).onEvict((id, ctx) -> { throw new IllegalStateException("hook failed"); });
        XDefend g2 = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).contain(true).trap(bad).now(() -> clock[0])
                .onError(errors::add).onEvent(events::add));
        g2.decide(sameOrigin("/admin-old", "S2").ip("203.0.113.77"));
        await(() -> errors.stream().anyMatch(e -> String.valueOf(e.getMessage()).contains("hook failed")));
        Thread.sleep(50);
        assertTrue(responses().isEmpty(), "a failed hook took no action: no response event");
    }

    // AUTO-SEC-W13M 21: the response event's request fields are read on the request thread; the contain worker never
    // touches Info or the native request (a servlet container recycles it once the request ends)
    @Test void responseEventIsBuiltOnTheRequestThread() throws Exception {
        CountDownLatch hold = new CountDownLatch(1);
        Thread caller = Thread.currentThread();
        List<String> idThreads = new CopyOnWriteArrayList<>();
        Trap t = new Trap().identify(i -> { String s = i.headers().get("x-session"); return s == null ? null : Trap.Id.session(s); })
                .onEvict((id, ctx) -> hold.await());
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).contain(true).trap(t).now(() -> clock[0])
                .eventIdentity(i -> { idThreads.add(Thread.currentThread() == caller ? "request" : "worker");
                    if (i.request() == null) throw new IllegalStateException("request recycled"); return new AvadIdentity("session", tok("TELEMETRY"), "k1"); })
                .onError(errors::add).onEvent(events::add));
        Object nativeRequest = new Object();
        Info info = sameOrigin("/admin-old", "S1").header("user-agent", "agent/original").request(nativeRequest);
        g.decide(info);
        // the request ends and the container recycles it before the hook returns
        info.header("user-agent", "agent/recycled").request(null);
        hold.countDown();
        await(() -> !responses().isEmpty());
        assertEquals(1, responses().size());
        Event r = responses().get(0);
        assertEquals("session_kill", r.action());
        assertEquals("agent/original", r.userAgent());
        assertEquals("/admin-old", r.path());
        assertNull(r.identity(), "a session_kill carries no telemetry identity");
        assertFalse(idThreads.contains("worker"), "eventIdentity never runs on the contain worker: " + idThreads);
        assertTrue(errors.isEmpty(), errors.toString());
    }

    // AUTO-SEC-W13M 22: a response event names only the verified identity the action used (quarantineIdentity's), else none
    @Test void responseEventsNeverCarryTheTelemetryIdentity() throws Exception {
        AvadIdentity telemetry = new AvadIdentity("session", tok("TELEMETRY"), "k1");
        Trap t = new Trap().identify(i -> Trap.Id.session("S1")).onEvict((id, ctx) -> { });
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).contain(true).trap(t).now(() -> clock[0])
                .eventIdentity(i -> telemetry).onError(errors::add).onEvent(events::add));
        g.decide(sameOrigin("/admin-old", "S1"));
        await(() -> !responses().isEmpty());
        assertEquals("session_kill", responses().get(0).action());
        assertNull(responses().get(0).identity(), "never the unverified telemetry identity");
        assertTrue(events.stream().anyMatch(e -> !e.type().equals("response") && e.identity() != null), "the decoy hit keeps its telemetry identity");
        events.clear();
        IdentityList list = new IdentityList();
        XDefend q = XDefend.create(quarantining(list, Mode.BLOCK).eventIdentity(i -> telemetry));
        q.decide(sameOrigin("/admin-old", "S2"));
        List<Event> rs = responses();
        assertEquals(1, rs.size());
        assertEquals("identity_quarantine", rs.get(0).action());
        assertEquals(tok("S2"), rs.get(0).identity().hash(), "the token the quarantine put on the list");
    }

    // LOW (review PR #131 finding 4): the HMAC and JSON parse of an order run outside the list's lock, so a lookup is never
    // stuck behind an order being checked (a timed-out lookup fails open for a listed token)
    @Test void lookupIsNotBlockedByAnOrderBeingChecked() throws Exception {
        CountDownLatch inCheck = new CountDownLatch(1), release = new CountDownLatch(1);
        Thread[] orderThread = {null};
        IdentityList l = new IdentityList(new IdentityList.Options().orgId("org-test-1").orderKey("test-order-key-not-a-secret-0001")
                .now(() -> {
                    if (Thread.currentThread() == orderThread[0] && inCheck.getCount() > 0) {
                        inCheck.countDown();
                        try { release.await(); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
                    }
                    return 1_767_000_000_000.0;
                }));
        String listed = "b".repeat(64);
        assertTrue(l.add(listed, 600));
        orderThread[0] = new Thread(() -> l.applySignedOrder("{}", "t=1767000000,v1=" + "c".repeat(64)));
        orderThread[0].start();
        assertTrue(inCheck.await(5, java.util.concurrent.TimeUnit.SECONDS));
        java.util.concurrent.FutureTask<Boolean> look = new java.util.concurrent.FutureTask<>(() -> l.has(listed));
        new Thread(look).start();
        try {
            assertTrue(look.get(2, java.util.concurrent.TimeUnit.SECONDS), "a listed token is found while an order is being checked");
        } catch (java.util.concurrent.TimeoutException e) {
            fail("has() waited on the list's lock behind an order's signature check");
        } finally {
            release.countDown();
            orderThread[0].join(5000);
        }
    }
}
