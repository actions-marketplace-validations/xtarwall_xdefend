package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * The console side of the core (go/reporter_test.go, go/slamdeny_test.go): a fake reporter records what the guard hands
 * it and applies answers through the captured sink (the signature checks are the console artifact's job, tested there).
 * conformance/slam-cases.json is replayed whole.
 */
class ReporterTest {
    static final String SLAM_ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";

    static final class Fake implements Reporter, TrapReporter {
        Reporter.Sink sink;
        final List<String> events = new ArrayList<>();
        final List<ReportInfo> infos = new ArrayList<>();
        final List<String> kinds = new ArrayList<>();
        final List<TrapInfo> traps = new ArrayList<>();
        int ticks, pulls;

        @Override public synchronized void attach(Reporter.Sink s) {
            if (sink != null) throw new IllegalStateException("already attached");
            sink = s;
        }
        @Override public synchronized void event(String rule, String action, ReportInfo info) { events.add(rule + "|" + action); infos.add(info); }
        @Override public synchronized void tick() { ticks++; }
        @Override public synchronized void pull() { pulls++; }
        @Override public boolean drain(long ms) { return true; }
        @Override public synchronized void trap(String kind, TrapInfo i) { kinds.add(kind); traps.add(i); }
        void apply(String json) { sink.apply(toMap(parse(json))); }
    }

    static Object parse(String s) {
        try {
            return Js.jsonParse(s);
        } catch (Js.NotJson e) {
            throw new AssertionError(e);
        }
    }

    /** a parsed JSON value as the console artifact hands it: Map / List / String / Double / Boolean / null */
    static Object toJava(Object v) {
        if (v == Js.NULL) return null;
        if (v instanceof Js.JsObject) {
            Js.JsObject o = (Js.JsObject) v;
            Map<String, Object> m = new LinkedHashMap<>();
            for (int i = 0; i < o.keys.size(); i++) m.put(o.keys.get(i), toJava(o.vals.get(i)));
            return m;
        }
        if (v instanceof List) {
            List<Object> l = new ArrayList<>();
            for (Object x : (List<?>) v) l.add(toJava(x));
            return l;
        }
        return v;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> toMap(Object v) { return (Map<String, Object>) toJava(v); }

    static Info get(String url) { return Info.of("GET", url).header("user-agent", "t/1").ip("203.0.113.9"); }

    static String slams(String... entries) { return "{\"slam\":[" + String.join(",", entries) + "]}"; }

    static String slam(String path, String method) {
        return "{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"path\":\"" + path + "\",\"method\":\"" + method + "\"}";
    }

    static Object deepBody(int n) {
        Map<String, Object> leaf = new LinkedHashMap<>();
        leaf.put("amount", -5);
        Object cur = leaf;
        for (int i = 0; i < n; i++) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("a", cur);
            cur = m;
        }
        return cur;
    }

    @Test
    void slamConformance() throws IOException {
        Js.JsObject c = (Js.JsObject) parse(new String(Files.readAllBytes(Paths.get("..", "conformance/slam-cases.json")), StandardCharsets.UTF_8));
        assertEquals("xdefend-slam-conformance", c.get("format"));
        List<?> sp = (List<?>) c.get("slamPath"), ds = (List<?>) c.get("decisions");
        assertTrue(sp.size() >= 50 && ds.size() >= 30, "slam-cases.json too small");
        List<String> fails = new ArrayList<>();
        for (Object x : sp) {
            Js.JsObject o = (Js.JsObject) x;
            Object e = o.get("expect");
            String want = e == Js.NULL ? "" : (String) e;
            String got = Slam.slamPath((String) o.get("input"), Boolean.TRUE.equals(o.get("caseSensitive")));
            if (!got.equals(want)) fails.add("slamPath(" + o.get("input") + ", " + o.get("caseSensitive") + ") = " + got + ", want " + want);
        }
        for (Object x : ds) {
            Js.JsObject d = (Js.JsObject) x, op = (Js.JsObject) d.get("options"), rq = (Js.JsObject) d.get("request");
            Js.JsObject ex = (Js.JsObject) d.get("expect");
            Fake rep = new Fake();
            Options o = new Options().reporter(rep).hints(false).rateLimitOff()
                    .trap(new Trap().slam(!Boolean.FALSE.equals(op.get("slam"))).caseSensitivePaths(Boolean.TRUE.equals(op.get("caseSensitivePaths"))))
                    .strictUploads(Boolean.TRUE.equals(op.get("strictUploads")))
                    .failClosedUnknownLength(Boolean.TRUE.equals(op.get("failClosedUnknownLength")));
            if (Boolean.FALSE.equals(op.get("allowBlock"))) o.allowBlock(false);
            XDefend g = XDefend.create(o);
            Map<String, Object> ans = new LinkedHashMap<>();
            ans.put("slam", toJava(d.get("slams")));
            rep.sink.apply(ans);
            Info info = Info.of((String) rq.get("method"), (String) rq.get("url")).header("user-agent", "slam-conformance/1").ip("203.0.113.9");
            if (rq.get("headers") instanceof Js.JsObject) { // request.headers (ul-* vectors)
                Js.JsObject hs = (Js.JsObject) rq.get("headers");
                for (String k : hs.keys) info.header(k, (String) hs.get(k));
            }
            Object body = rq.get("body");
            if (body instanceof String) info.body((String) body);
            else if (body != null) info.jsonBody(Js.jsonStringify(body)); // a parsed body, its key order kept
            Object shape = rq.get("bodyShape");
            if ("cycle".equals(shape)) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("amount", 5);
                m.put("self", m);
                info.parsedBody(m);
            } else if ("deep".equals(shape)) info.parsedBody(deepBody(20000));
            boolean unscanned = Boolean.TRUE.equals(rq.get("unscanned"));
            // a body the adapter could not read: decide's own marker (too large / encoding / unscanned are answer()'s,
            // tested below)
            if (unscanned) info.body = new XDefend.BodyViews(null, true);
            Decision dec = g.decide(info);
            int status = dec.respond() == null ? 200 : dec.respond().status();
            Object wr = ex.get("rule");
            String want = wr == Js.NULL ? null : (String) wr;
            if (unscanned && "body.unscanned".equals(want) && "body.uninspectable".equals(dec.rule())) want = "body.uninspectable";
            int ws = (int) (double) (Double) ex.get("status");
            if (status != ws || !java.util.Objects.equals(dec.rule(), want)) {
                fails.add(d.get("id") + ": got " + status + " " + dec.rule() + ", want " + ws + " " + want);
            }
        }
        assertTrue(fails.isEmpty(), String.join("\n", fails));
        System.out.println("slam-cases: " + sp.size() + " slam paths, " + ds.size() + " decisions give the JS answers");
    }

    @Test
    void answerModeTogglesBlocks() {
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false));
        assertFalse(g.local());
        assertEquals(Mode.OBSERVE, g.mode());
        Decision d = g.decide(get("/.env"));
        assertNull(d.respond());
        assertEquals("probe.secret-file", d.rule());
        rep.apply("{\"mode\":\"block\",\"disable\":[\"money.negative-amount\",\"probe.secret-file\",3],\"block\":[\"198.51.100.7\",5,\"nope\"],\"blockSeconds\":60}");
        assertEquals(Mode.BLOCK, g.mode());
        assertEquals(List.of("money.negative-amount"), g.consoleDisabled(), "only console toggles switch off");
        assertEquals(403, g.decide(get("/.env")).respond().status());
        assertTrue(g.isBlocked("198.51.100.7"));
        assertFalse("money.negative-amount".equals(g.decide(get("/pay?amount=-5")).rule()));
        rep.apply("{\"mode\":\"weird\"}");
        assertEquals(Mode.BLOCK, g.mode(), "an unknown mode changes nothing");
        assertEquals("probe.secret-file|observed", rep.events.get(0));
        assertEquals("probe.secret-file|blocked", rep.events.get(1));
        ReportInfo i = rep.infos.get(0);
        assertEquals("/.env", i.path());
        assertEquals("GET", i.method());
        assertEquals("t/1", i.userAgent());
        assertEquals("203.0.113.9", i.ip());
        assertTrue(rep.ticks >= 3);
        // allowBlock false: the console can never switch block mode on
        Fake rep2 = new Fake();
        XDefend g2 = XDefend.create(new Options().reporter(rep2).allowBlock(false));
        rep2.apply("{\"mode\":\"block\"}");
        assertEquals(Mode.OBSERVE, g2.mode());
        // one reporter per guard
        assertThrows(IllegalStateException.class, () -> XDefend.create(new Options().reporter(rep)));
        // local-only: pull / drain are no-ops
        XDefend l = XDefend.create();
        assertTrue(l.local());
        l.pull();
        assertTrue(l.drain(10));
        g.pull();
        assertEquals(1, rep.pulls);
    }

    @Test
    void tripwireHitReachesTheReporter() {
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).responseTripwire(List.of("HONEY-MARKER-0001")));
        g.tripwire().event(get("/page?q=1"), "observed", 1);
        assertEquals(List.of("response.tripwire|observed"), rep.events);
        assertEquals("/page", rep.infos.get(0).path());
    }

    @Test
    void blockSecondsBounds() {
        double[] now = {1e12};
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).mode(Mode.BLOCK).now(() -> now[0]));
        rep.apply("{\"block\":[\"198.51.100.1\"],\"blockSeconds\":999999}");
        now[0] += 86400 * 1000 - 1;
        assertTrue(g.isBlocked("198.51.100.1"));
        now[0] += 2;
        assertFalse(g.isBlocked("198.51.100.1"));
        rep.apply("{\"block\":[\"198.51.100.2\"],\"blockSeconds\":\"x\"}");
        now[0] += 600 * 1000 - 1;
        assertTrue(g.isBlocked("198.51.100.2"), "a bad blockSeconds takes the default 600");
        now[0] += 2;
        assertFalse(g.isBlocked("198.51.100.2"));
    }

    @Test
    void slamLifecycleAndTrapEvents() {
        double[] now = {1e12};
        Fake rep = new Fake();
        List<Throwable> errs = new ArrayList<>();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).now(() -> now[0]).onError(errs::add)
                .trap(new Trap().slam(true)));
        rep.apply(slams(slam("/Admin/", "HEAD"), "{\"id\":\"bad\",\"seconds\":60,\"path\":\"/x\",\"method\":\"GET\"}",
                "{\"id\":\"" + SLAM_ID.replace('6', '7') + "\",\"seconds\":60,\"path\":\"/\",\"method\":\"GET\"}"));
        Slam.State st = g.slam();
        assertTrue(st.on());
        assertEquals(1, st.slams().size(), "bad entries are dropped whole");
        assertEquals("/admin", st.slams().get(0).path());
        assertEquals("GET", st.slams().get(0).method());
        assertEquals(List.of("rule_slammed"), rep.kinds);
        assertEquals(SLAM_ID, rep.traps.get(0).ref());
        assertEquals(403, g.decide(get("/ADMIN;x=1")).respond().status());
        assertEquals(403, g.decide(Info.of("HEAD", "/admin").ip("203.0.113.9")).respond().status());
        assertNull(g.decide(Info.of("POST", "/admin").ip("203.0.113.9")).respond(), "another method");
        assertNull(g.decide(get("/admin/below")).respond(), "never the paths below it");
        assertEquals(403, g.decide(get("/a#b")).respond().status(), "a raw '#' is refused while a slam is active");
        // trap events coalesced: one per (kind, source, slam) a minute, repeats ride along as a count
        assertEquals(List.of("rule_slammed", "slam_blocked", "slam_blocked"), rep.kinds);
        now[0] += 60001;
        g.decide(get("/admin"));
        assertEquals(2, rep.traps.get(3).count(), "the repeats ride along: " + rep.traps);
        assertEquals("/admin", rep.traps.get(3).path());
        // the same slam again is not re-announced; [] clears
        rep.apply(slams(slam("/admin", "GET")));
        assertEquals(4, rep.kinds.size());
        rep.apply("{\"slam\":[]}");
        assertNull(g.decide(get("/admin")).respond());
        // expiry
        rep.apply(slams(slam("/admin", "GET").replace("3600", "1")));
        now[0] += 1001;
        assertNull(g.decide(get("/admin")).respond());
        assertTrue(g.slam().slams().isEmpty());
        // slam off (no Trap.slam): the list is ignored
        Fake rep2 = new Fake();
        XDefend g2 = XDefend.create(new Options().reporter(rep2).hints(false));
        rep2.apply(slams(slam("/admin", "GET")));
        assertFalse(g2.slam().on());
        assertNull(g2.decide(get("/admin")).respond());
        assertTrue(errs.isEmpty(), errs.toString());
    }

    @Test
    void foldsAreJsIdentical() {
        // JS toLowerCase: İ -> i + U+0307, final sigma
        assertEquals("/i̇", Slam.canonPath("/İ", false));
        assertEquals("/ος", Slam.canonPath("/ΟΣ", false));
        assertEquals("/σο", Slam.canonPath("/ΣΟ", false));
        // F2 (each code point on its own): a slam on /i hits /İ through the wider deny comparison
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).trap(new Trap().slam(true)));
        rep.apply(slams(slam("/i", "GET")));
        assertEquals(403, g.decide(get("/%C4%B0")).respond().status());
        assertEquals(List.of("/b", "/a/../b"), Slam.readings("/a/..;/b"));
        assertEquals(List.of("/a"), Slam.readings("/a;b"));
    }

    @Test
    void observeModeBodyRefusalsUnderASlammedBodyRule() {
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).trap(new Trap().slam(true)).maxRead(16));
        rep.apply(slams("{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}"));
        // past maxRead: observe mode answers 413 under the slammed body rule
        XDefend.Inspection ins = g.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of("application/json"))
                .body(new java.io.ByteArrayInputStream(new byte[64]), 64).peer("203.0.113.9"));
        Response r = g.answer(ins);
        assertNotNull(r);
        assertEquals(413, r.status());
        // the same without the slam: let through
        XDefend g2 = XDefend.create(new Options().hints(false).maxRead(16));
        XDefend.Inspection ins2 = g2.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of("application/json"))
                .body(new java.io.ByteArrayInputStream(new byte[64]), 64).peer("203.0.113.9"));
        assertNull(g2.answer(ins2));
        // body.too-large disabled: the unread mark is dropped, the slammed body rule still refuses it (body.unscanned)
        Fake rep3 = new Fake();
        XDefend g3 = XDefend.create(new Options().reporter(rep3).hints(false).trap(new Trap().slam(true)).maxRead(16).disable("body.too-large"));
        rep3.apply(slams("{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}"));
        XDefend.Inspection ins3 = g3.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of("application/json"))
                .body(new java.io.ByteArrayInputStream(new byte[64]), 64).peer("203.0.113.9"));
        Response r3 = g3.answer(ins3);
        assertNotNull(r3);
        assertEquals(403, r3.status());
        assertTrue(rep3.events.contains("body.unscanned|blocked"), rep3.events.toString());
    }

    /** REVIEW-AUTO-XD034 1: a slam compares every path view and the raw path with ';params' cut before decoding */
    @Test
    void slamReadsEveryPathViewAndTheRawParamsPath() {
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).trap(new Trap().slam(true)));
        rep.apply(slams(slam("/admin", "GET")));
        // a container routes /admin;%2Fx to /admin (params cut before decoding); decoding first reads /admin/x
        assertEquals(403, g.decide(get("/admin;%2Fx")).respond().status());
        assertEquals(403, g.decide(get("http://h/admin;%2Fx?y=1")).respond().status(), "absolute form too");
        assertEquals(403, g.decide(get("/admin%3Bx")).respond().status(), "a decoded ';' still strips (R1)");
        assertNull(g.decide(get("/admin;%2Fx/below")).respond(), "never the paths below it");
        // a decoded view the framework routes on (decide() callers set it through Info.pathView)
        assertEquals(403, g.decide(get("/elsewhere").pathView("/Admin/")).respond().status());
        assertNull(g.decide(get("/elsewhere").pathView("/admin/x")).respond());
        // the inspect() path carries its views too
        XDefend.Inspection ins = g.inspect(new XDefend.Request("GET", "/zz").pathView("/admin").peer("203.0.113.9"));
        assertEquals(403, g.answer(ins).status());
        assertEquals(List.of("/admin"), Slam.readings(Slam.rawParamsReading("/admin;%2Fx")));
        assertNull(Slam.rawParamsReading("/admin%3Bx"));
        // REVIEW-AUTO-XD035 1 (parity with guard.js): two raw readings, one cut only at a literal ';' per raw segment and
        // one cut at a raw or encoded ';' (%3B any case, nested %253B), each decoded once and read through the readings
        rep.apply(slams(slam("/admin", "GET"), slam("/api/admin", "GET")));
        assertEquals(403, g.decide(get("/api/x/..%3B/../../admin;%2Fx")).respond().status(), "the literal-';' raw reading");
        assertEquals(403, g.decide(get("/admin%3B%2Fx")).respond().status(), "the encoded-';' raw reading");
        assertEquals(403, g.decide(get("/admin%253B%2Fx")).respond().status(), "a nested encoded ';'");
        assertEquals(403, g.decide(get("/admin%3b%2Fx")).respond().status(), "lower case %3b");
        assertNull(g.decide(get("/admin%3B%2Fx/below")).respond(), "never the paths below it");
        assertEquals(List.of("/admin"), Slam.readings(Slam.rawEncodedParamsReading("/admin%3B%2Fx")));
        assertNull(Slam.rawEncodedParamsReading("/admin/x"));
    }

    /** REVIEW-AUTO-XD034 2: what reaches the reporter (events and trap events) never carries ;params */
    @Test
    void reportedPathsDropParams() {
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).trap(new Trap().slam(true)));
        g.decide(get("/a;jsessionid=S3CR3T/.env;x=1"));
        assertEquals(1, rep.infos.size(), rep.events.toString());
        assertEquals("/a/.env", rep.infos.get(0).path());
        rep.apply(slams(slam("/admin", "GET")));
        assertEquals(403, g.decide(get("/admin;jsessionid=S3CR3T")).respond().status());
        assertEquals("slam_blocked", rep.kinds.get(rep.kinds.size() - 1));
        assertEquals("/admin", rep.traps.get(rep.traps.size() - 1).path());
        assertEquals("/a/b", XDefend.reportPath("/a;p=1/b;q"));
        assertEquals("/", XDefend.reportPath(";x"));
        // REVIEW-AUTO-XD034 4: built from the RAW target, so an encoded '/' inside a param never leaks
        int n = rep.infos.size();
        g.decide(get("/a;token=x%2FS3CR3T/.env"));
        assertEquals(n + 1, rep.infos.size(), rep.events.toString());
        assertEquals("/a/.env", rep.infos.get(n).path());
        assertEquals(403, g.decide(get("/admin;t=x%2FS3CR3T")).respond().status());
        assertEquals("/admin", rep.traps.get(rep.traps.size() - 1).path());
        assertEquals("/a/.env", XDefend.reportPath("/a;token=x%2FS3CR3T/.env"));
        assertEquals("/a/.env", XDefend.reportPath("/a%3Btoken=x/.env"), "a decoded ';' is cut too");
        // REVIEW-AUTO-XD034 8: an encoded ';' (any case, nested) cuts the raw segment before decoding as well
        assertEquals("/a/.env", XDefend.reportPath("/a%3Btoken=x%2FS3CR3T/.env"));
        assertEquals("/a/.env", XDefend.reportPath("/a%3btoken=x%2FS3CR3T/.env"));
        assertEquals("/a/.env", XDefend.reportPath("/a%253Btoken=S3CR3T/.env"));
        assertEquals("/a/.env", XDefend.reportPath("/a%25253btoken=x%252FS3CR3T/.env"));
        assertEquals("/a%25/b", XDefend.reportPath("/a%2525/b"), "a %25 that is not a ';' stays");
        assertEquals("/a/b", XDefend.reportPath("http://h.example/a;x%2Fy/b?q=%2F;z#f;g"));
        assertEquals("/p", XDefend.reportPath("/p;x?y=1/2"));
        assertEquals("/", XDefend.reportPath(null));
        assertTrue(XDefend.reportPath("/" + "a".repeat(20000) + ";x%2FS3CR3T").length() <= 512);
    }

    /** REVIEW-AUTO-XD034 3: opaque binary bytes (never inspected) are unread for a slammed body-reading rule */
    @Test
    void opaqueBinaryBodyIsUnreadUnderASlammedBodyRule() {
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).trap(new Trap().slam(true)));
        rep.apply(slams("{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}"));
        byte[] bin = {'a', 'm', 'o', 'u', 'n', 't', '=', '-', '5', 0x01, 0x02}; // a control byte: the sniff finds no text
        XDefend.Inspection ins = g.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of("application/octet-stream"))
                .body(new java.io.ByteArrayInputStream(bin), bin.length).peer("203.0.113.9"));
        Response r = g.answer(ins);
        assertNotNull(r, "observe mode refuses the opaque body under the slammed body rule");
        assertEquals(403, r.status());
        assertTrue(rep.events.contains("body.unscanned|blocked"), rep.events.toString());
        // without the slam the same body passes (never inspected, never refused)
        XDefend g2 = XDefend.create(new Options().hints(false));
        XDefend.Inspection ins2 = g2.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of("application/octet-stream"))
                .body(new java.io.ByteArrayInputStream(bin), bin.length).peer("203.0.113.9"));
        assertNull(g2.answer(ins2));
        // a text body declared octet-stream is read as text: no unread mark, no refusal
        byte[] txt = "{\"amount\":5}".getBytes(StandardCharsets.UTF_8);
        XDefend.Inspection ins3 = g.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of("application/octet-stream"))
                .body(new java.io.ByteArrayInputStream(txt), txt.length).peer("203.0.113.9"));
        assertNull(g.answer(ins3));
    }

    /** W11D-4 (AUTO-SEC-W11D2 5) + W11D-5: a body an earlier reader drained is unread for a slammed body rule: a declared
     *  length that gave fewer bytes BY DEFAULT (parity with every other port), no length at all under
     *  failClosedUnknownLength only (any Content-Type value is evidence); a bodyless HTTP/2 request (no Content-Type) is
     *  never refused */
    @Test
    void drainedBodyIsUnreadDeclaredByDefaultUnknownUnderTheOption() {
        for (boolean on : new boolean[] {true, false}) {
            Fake rep = new Fake();
            XDefend g = XDefend.create(new Options().reporter(rep).hints(false).failClosedUnknownLength(on).trap(new Trap().slam(true)));
            rep.apply(slams("{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}"));
            for (String ct : List.of("application/json", "application/x-www-form-urlencoded", "multipart/form-data; boundary=xb")) {
                for (long cl : new long[] {-1, 40}) {
                    XDefend.Request q = new XDefend.Request("POST", "/pay").header("content-type", List.of(ct));
                    if (cl >= 0) q.header("content-length", List.of(String.valueOf(cl))); // as the servlet container reports it
                    XDefend.Inspection ins = g.inspect(q.body(new java.io.ByteArrayInputStream(new byte[0]), cl).peer("203.0.113.9"));
                    Response r = g.answer(ins);
                    assertEquals(on || cl > 0 ? Integer.valueOf(403) : null, r == null ? null : r.status(), ct + " cl " + cl + " option " + on);
                }
            }
            // a bodyless HTTP/2 request: no Content-Type, no length, no bytes
            XDefend.Inspection bare = g.inspect(new XDefend.Request("POST", "/pay")
                    .body(new java.io.ByteArrayInputStream(new byte[0]), -1).peer("203.0.113.9"));
            assertNull(g.answer(bare), "no evidence, option " + on);
            // W11D-6: EVERY Content-Type value is evidence, not only the first (a blank first value hid a real second one)
            XDefend.Inspection two = g.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of(" ", "application/json"))
                    .body(new java.io.ByteArrayInputStream(new byte[0]), -1).peer("203.0.113.9"));
            Response r2 = g.answer(two);
            assertEquals(on ? Integer.valueOf(403) : null, r2 == null ? null : r2.status(), "blank first Content-Type, option " + on);
            // a whole benign body with its length still passes
            byte[] ok = "{\"amount\":5}".getBytes(StandardCharsets.UTF_8);
            XDefend.Inspection whole = g.inspect(new XDefend.Request("POST", "/pay").header("content-type", List.of("application/json"))
                    .header("content-length", List.of(String.valueOf(ok.length)))
                    .body(new java.io.ByteArrayInputStream(ok), ok.length).peer("203.0.113.9"));
            assertNull(g.answer(whole), "whole body, option " + on);
        }
    }

    /** W11D-5 (REVIEW-XD-PR118 LOW, XDefend.java:1577): a Request with no body stream that declares a length (consumed
     *  upstream) is unread for a slammed body rule: a length over 0 by default; no length only when the adapter marks it
     *  consumed and failClosedUnknownLength is on; a plain request with no body() call (a GET) is never refused */
    @Test
    void noBodyStreamWithADeclaredLengthIsUnread() {
        for (boolean on : new boolean[] {true, false}) {
            Fake rep = new Fake();
            XDefend g = XDefend.create(new Options().reporter(rep).hints(false).failClosedUnknownLength(on).trap(new Trap().slam(true)));
            rep.apply(slams("{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}"));
            XDefend.Request declared = new XDefend.Request("POST", "/pay").header("content-type", List.of("application/json"))
                    .header("content-length", List.of("40")).body(null, 40).peer("203.0.113.9");
            Response r = g.answer(g.inspect(declared));
            assertEquals(Integer.valueOf(403), r == null ? null : r.status(), "declared 40, no stream, option " + on);
            XDefend.Request consumed = new XDefend.Request("POST", "/pay").header("content-type", List.of("application/json"))
                    .header("transfer-encoding", List.of("chunked")).body(null, -1).bodyConsumed().peer("203.0.113.9");
            r = g.answer(g.inspect(consumed));
            assertEquals(on ? Integer.valueOf(403) : null, r == null ? null : r.status(), "consumed, no length, option " + on);
            assertNull(g.answer(g.inspect(new XDefend.Request("POST", "/pay").peer("203.0.113.9"))), "no body() call, option " + on);
            // W11D-6 (AUTO-SEC-W11D2 8): consumed with no Content-Type, no Transfer-Encoding (HTTP/2 needs neither): under the
            // option the consumed mark alone makes it unread (b1e2ad0 let it through); option off, unchanged
            r = g.answer(g.inspect(new XDefend.Request("POST", "/pay").body(null, -1).bodyConsumed().peer("203.0.113.9")));
            assertEquals(on ? Integer.valueOf(403) : null, r == null ? null : r.status(), "consumed, no evidence, option " + on);
            assertNull(g.answer(g.inspect(new XDefend.Request("POST", "/pay").body(null, 0).peer("203.0.113.9"))), "no body, option " + on);
        }
    }

    @Test
    void slamIneffectiveWarnsOnce() {
        Fake rep = new Fake();
        List<Throwable> errs = new ArrayList<>();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).inspectBody(false).onError(errs::add).trap(new Trap().slam(true)));
        rep.apply(slams("{\"id\":\"" + SLAM_ID + "\",\"seconds\":3600,\"ruleId\":\"money.negative-amount\",\"method\":\"POST\"}"));
        g.decide(Info.of("POST", "/pay").header("content-length", "5").body("{}"));
        g.decide(Info.of("POST", "/pay").header("content-length", "5").body("{}"));
        assertEquals(1, errs.size(), errs.toString());
        assertTrue(errs.get(0).getMessage().startsWith("slam_ineffective"));
    }

    @Test
    void aThrowingReporterNeverTouchesTheRequest() {
        List<Throwable> errs = new ArrayList<>();
        Reporter bad = new Reporter() {
            @Override public void attach(Reporter.Sink s) {}
            @Override public void event(String r, String a, ReportInfo i) { throw new IllegalStateException("boom"); }
            @Override public void tick() { throw new IllegalStateException("tick"); }
            @Override public void pull() {}
            @Override public boolean drain(long ms) { return true; }
        };
        XDefend g = XDefend.create(new Options().reporter(bad).hints(false).mode(Mode.BLOCK).onError(errs::add));
        assertEquals(403, g.decide(get("/.env")).respond().status());
        assertEquals(2, errs.size());
    }

    @Test
    void trapSourceCapDropsAreToldOnceASecond() {
        double[] now = {1e12};
        Fake rep = new Fake();
        List<Throwable> errs = new ArrayList<>();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).now(() -> now[0]).onError(errs::add).trap(new Trap().slam(true)));
        rep.apply(slams(slam("/admin", "GET")));
        for (int i = 0; i < Console.TRAP_SOURCES + 10; i++) g.decide(get("/admin").ip("10." + (i >> 16 & 255) + "." + (i >> 8 & 255) + "." + (i & 255)));
        assertEquals(1, errs.size(), "drops told once a second with a count");
        assertTrue(errs.get(0).getMessage().contains("1 trap events dropped"), errs.get(0).getMessage());
        assertEquals(Console.TRAP_SOURCES, rep.kinds.size(), "rule_slammed + one slam_blocked per source until the cap");
    }

    /** W11C item 18: a trap table full of attacker sources never crowds out rule_slammed for a newly applied slam */
    @Test
    void trapSourceCapNeverDropsRuleSlammed() {
        Fake rep = new Fake();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).now(() -> 1e12).onError(e -> { }).trap(new Trap().slam(true)));
        rep.apply(slams(slam("/admin", "GET")));
        for (int i = 0; i < Console.TRAP_SOURCES + 10; i++) g.decide(get("/admin").ip("10." + (i >> 16 & 255) + "." + (i >> 8 & 255) + "." + (i & 255)));
        assertEquals(Console.TRAP_SOURCES - 1, rep.kinds.stream().filter("slam_blocked"::equals).count(), "the table is full: the first rule_slammed holds one slot");
        String id2 = "7a2b3c4d-5e6f-4a1b-8c2d-3e4f5a6b7c8d";
        rep.apply(slams(slam("/admin", "GET"), "{\"id\":\"" + id2 + "\",\"seconds\":3600,\"path\":\"/export\",\"method\":\"GET\"}"));
        List<String> refs = new ArrayList<>();
        for (int i = 0; i < rep.kinds.size(); i++) if ("rule_slammed".equals(rep.kinds.get(i))) refs.add(rep.traps.get(i).ref());
        assertEquals(List.of(SLAM_ID, id2), refs, "the new slam's notice is sent");
        assertEquals(403, g.decide(get("/admin").ip("10.200.0.1")).respond().status(), "blocking is unaffected");
        assertEquals(Console.TRAP_SOURCES - 1, rep.kinds.stream().filter("slam_blocked"::equals).count(), "a new attacker source is still capped");
    }

    /** the core has no network code: it never imports the console artifact, java.net.http, sockets or URL connections */
    @Test
    void coreHasNoNetworkCode() throws IOException {
        List<String> banned = List.of("import com.xtarwall.xdefend.console", "xdefend.console.Console(", "java.net.http", "java.net.Socket", "java.net.ServerSocket",
                "java.net.URLConnection", "HttpURLConnection", "openConnection(", "openStream(", "SocketChannel", "DatagramSocket",
                "java.net.URL;", "new URL(", "InetAddress");
        List<String> hits = new ArrayList<>();
        try (Stream<Path> files = Files.walk(Paths.get("src/main/java"))) {
            for (Path p : (Iterable<Path>) files.filter(f -> f.toString().endsWith(".java"))::iterator) {
                // code only: block comments, javadoc and line comments dropped (a comment may name the console artifact)
                String src = new String(Files.readAllBytes(p), StandardCharsets.UTF_8).replaceAll("(?s)/\\*.*?\\*/", "")
                        .replaceAll("(?m)^\\s*//.*$", "").replaceAll("(?m)\\s//\\s.*$", "");
                for (String b : banned) if (src.contains(b)) hits.add(p + ": " + b);
            }
        }
        assertTrue(hits.isEmpty(), String.join("\n", hits));
    }
}
