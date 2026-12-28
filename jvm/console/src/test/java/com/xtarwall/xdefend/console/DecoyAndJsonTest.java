package com.xtarwall.xdefend.console;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.DecoyGuard;
import com.xtarwall.xdefend.Info;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.ReportInfo;
import com.xtarwall.xdefend.XDefend;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The decoy reporter (raw trip key, same trip id on every retry, caps) and the artifact's own JSON. */
class DecoyAndJsonTest {
    final List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());

    DecoyReporter.Settings settings(Fake f) {
        return new DecoyReporter.Settings().reportUrl("https://console.example/api/trip").orgId(Fake.ORG).tripKey(Fake.TRIP_KEY)
                .transport(f).onError(errs::add);
    }

    @Test
    void decoyTouchWireAndRetries() {
        Fake f = new Fake();
        int[] n = {0};
        f.responder = c -> new Transport.Reply(++n[0] == 1 ? 429 : n[0] == 2 ? 503 : 202, Map.of("Retry-After", List.of("0")), null);
        DecoyReporter d = new DecoyReporter(settings(f));
        d.delayScale = 0.001;
        d.trip("decoy-1", new ReportInfo("203.0.113.9", 0, "", "t/1", "GET", "/wp-admin;jsessionid=S/x?y=1"));
        assertTrue(d.drain(5000));
        assertEquals(3, f.calls.size());
        Fake.Call c = f.calls.get(0);
        assertEquals("https://console.example/api/trip", c.url);
        String sig = c.headers.get(DecoyReporter.SIGNATURE_HEADER);
        long t = Long.parseLong(sig.substring(2, sig.indexOf(',')));
        assertEquals("t=" + t + ",v1=" + Wire.sign(Fake.TRIP, t, c.raw), sig, "signed with the raw trip key");
        assertEquals("decoy-1", c.json.get("decoyId"));
        assertEquals(Map.of("ip", "203.0.113.9", "userAgent", "t/1", "method", "GET", "path", "/wp-admin"), c.json.get("source"));
        for (Fake.Call x : f.calls) assertEquals(c.body, x.body, "the same trip id and body on every attempt");
        assertTrue(errs.isEmpty(), errs.toString());
        // the settings are checked
        assertThrows(IllegalArgumentException.class, () -> new DecoyReporter(settings(f).reportUrl("http://console.example")));
        assertThrows(IllegalArgumentException.class, () -> new DecoyReporter(settings(f).tripKey("c2hvcnQ")));
    }

    @Test
    void decoyHitEventsFromTheGuardAreReported() {
        Fake f = new Fake();
        DecoyReporter d = new DecoyReporter(settings(f));
        XDefend g = XDefend.create(new Options().hints(false).mode(Mode.BLOCK)
                .decoys(DecoyGuard.builder().route("decoy-admin", "/old-admin").build())
                .onEvent(e -> d.trip(e)));
        g.decide(Info.of("GET", "/old-admin?q=1").ip("203.0.113.9").header("user-agent", "t/1"));
        g.decide(Info.of("GET", "/.env").ip("203.0.113.8"));
        assertTrue(d.drain(5000));
        assertEquals(1, f.calls.size(), "only decoy_hit events");
        assertEquals("decoy-admin", f.calls.get(0).json.get("decoyId"));
        // REVIEW-AUTO-XD034 4 on the decoy channel: the event's path is decoded, so nothing after a ';' is sent
        assertEquals("/old-admin", DecoyReporter.pathOnly("/old-admin;token=x/S3CR3T/y"));
        assertEquals("/", DecoyReporter.pathOnly(";x"));
        f.calls.clear();
        // (a route decoy does not match a ';params' path; a canary-key hit can come on any path, decoded as here)
        d.trip("canary-1", new ReportInfo("203.0.113.7", 0, "", "", "GET", "/api;token=x/S3CR3T/y"));
        assertTrue(d.drain(5000));
        assertEquals(1, f.calls.size());
        assertTrue(!f.calls.get(0).body.contains("S3CR3T"), f.calls.get(0).body);
        assertEquals("/api", ((Map<?, ?>) f.calls.get(0).json.get("source")).get("path"));
    }

    /** conformance/decoy-presented-cases.json meta[] (DP-101..108): trip("d", req with the case's headers +
     *  presentedHeader / presentedScheme) sends the body's request object exactly as console.js requestMeta builds it
     *  (known values only, trimmed and lower-cased, key order fetchSite, fetchMode, presentedHeader, presentedScheme,
     *  after source), or no request key at all when nothing is left (the console refuses an unknown key or value). */
    @Test
    @SuppressWarnings("unchecked")
    void decoyPresentedMetaVectors() throws Exception {
        Map<String, Object> c = (Map<String, Object>) Json.parse(new String(java.nio.file.Files.readAllBytes(
                java.nio.file.Paths.get("..", "..", "conformance", "decoy-presented-cases.json")), StandardCharsets.UTF_8));
        List<Object> meta = (List<Object>) c.get("meta");
        assertEquals(8, meta.size());
        Fake f = new Fake();
        DecoyReporter d = new DecoyReporter(settings(f));
        int i = 0;
        for (Object o : meta) {
            Map<String, Object> m = (Map<String, Object>) o;
            String id = (String) m.get("id");
            Map<String, Object> h = (Map<String, Object>) m.get("headers");
            // one source per case (no coalescing across cases)
            ReportInfo r = new ReportInfo("198.51.100." + (++i), 0, "", "t/1", "GET", "/app")
                    .withRequest((String) h.get("sec-fetch-site"), (String) h.get("sec-fetch-mode"), (String) m.get("presentedHeader"), (String) m.get("presentedScheme"));
            f.calls.clear();
            d.trip("d", r);
            assertTrue(d.drain(5000), id);
            assertEquals(1, f.calls.size(), id);
            Fake.Call call = f.calls.get(0);
            Object want = m.get("request");
            if (want == null) {
                assertTrue(!call.json.containsKey("request"), id + ": no request key: " + call.body);
                continue;
            }
            assertEquals(want, call.json.get("request"), id + ": " + call.body);
            assertTrue(call.body.indexOf("\"source\"") < call.body.indexOf("\"request\""), id + ": request after source");
            // the key order inside request: as the vector lists them
            int at = -1;
            for (String k : ((Map<String, Object>) want).keySet()) {
                int p = call.body.indexOf("\"" + k + "\"");
                assertTrue(p > at, id + ": key order " + call.body);
                at = p;
            }
        }
        assertTrue(errs.isEmpty(), errs.toString());
    }

    /** a live guard with a canary + this reporter on its decoy_hit events: the canary hit's header + scheme (and the known
     *  Sec-Fetch-Site) reach the trip body's request; a route hit with no Fetch-Metadata sends no request key */
    @Test
    void canaryHitForwardsPresentedHeaderAndScheme() {
        Fake f = new Fake();
        DecoyReporter d = new DecoyReporter(settings(f));
        XDefend g = XDefend.create(new Options().hints(false).mode(Mode.BLOCK)
                .decoys(DecoyGuard.builder().route("decoy-admin", "/old-admin")
                        .canary("dp-b", DecoyGuard.canarySha256("ck_dp_bravo_conformance_7Qx")).build())
                .onEvent(e -> d.trip(e)));
        // DP-005's shape: the cookie listed first never masks x-api-key (here the cookie carries no canary at all)
        g.decide(Info.of("GET", "/app").ip("203.0.113.20").header("x-api-key", "ck_dp_bravo_conformance_7Qx")
                .header("Sec-Fetch-Site", "Same-Origin"));
        g.decide(Info.of("GET", "/old-admin").ip("203.0.113.21"));
        assertTrue(d.drain(5000));
        assertEquals(2, f.calls.size());
        Fake.Call canary = f.calls.get(0).json.get("decoyId").equals("dp-b") ? f.calls.get(0) : f.calls.get(1);
        Fake.Call route = canary == f.calls.get(0) ? f.calls.get(1) : f.calls.get(0);
        assertEquals(Map.of("fetchSite", "same-origin", "presentedHeader", "x-api-key", "presentedScheme", "plain"), canary.json.get("request"), canary.body);
        assertEquals("decoy-admin", route.json.get("decoyId"));
        assertTrue(!route.json.containsKey("request"), route.body);
        assertTrue(errs.isEmpty(), errs.toString());
    }

    @Test
    void decoyOutstandingCap() throws Exception {
        Fake f = new Fake();
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        f.responder = c -> {
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        DecoyReporter d = new DecoyReporter(settings(f));
        for (int i = 0; i < DecoyReporter.MAX_OUTSTANDING + 2; i++) d.trip("x", src(spread(10, i)));
        assertTrue(errs.isEmpty(), "never told on the request thread: " + errs);
        go.countDown();
        assertTrue(d.drain(10000));
        assertEquals(DecoyReporter.MAX_OUTSTANDING, f.calls.size());
        assertEquals(1, errs.size(), errs.toString());
        assertTrue(errs.get(0).getMessage().contains("too many reports outstanding; 2 dropped"), errs.toString());
    }

    static void trip(DecoyReporter d, String decoy, String ip, int i) {
        d.trip(decoy, src(ip));
        if (i % 10 == 9) assertTrue(d.drain(5000)); // under the per-network outstanding share (16 per /24)
    }

    /** the i-th address of a spread with one source per /24 and 16 per /16 (each under its outstanding share) */
    static String spread(int first, int i) { return first + "." + i / 16 + "." + i % 16 + ".1"; }

    static java.util.concurrent.CountDownLatch stall(Fake f) {
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        f.responder = c -> {
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        return go;
    }

    static boolean sentFrom(Fake f, String ip) {
        synchronized (f) {
            for (Fake.Call c : f.calls) if (ip.equals(((Map<?, ?>) c.json.get("source")).get("ip"))) return true;
        }
        return false;
    }

    static int sentFromPrefix(Fake f, String prefix) {
        int n = 0;
        synchronized (f) {
            for (Fake.Call c : f.calls) if (String.valueOf(((Map<?, ?>) c.json.get("source")).get("ip")).startsWith(prefix)) n++;
        }
        return n;
    }

    /**
     * PR #92 review M2 (REVIEW-AUTO-XD034 9): on a slow console one /48 holds at most 1/16 of the outstanding reports
     * (and one /32 1/10), counted when a report opens and when it ends, at coalesceMs 0 too; a touch from another network
     * is still sent while that network's reports hang.
     */
    @Test
    void oneNetworkCannotHoldEveryOutstandingReport() throws Exception {
        for (double coalesce : new double[] {5000, 0}) {
            errs.clear();
            Fake f = new Fake();
            java.util.concurrent.CountDownLatch go = stall(f);
            DecoyReporter d = new DecoyReporter(settings(f).coalesceMs(coalesce));
            for (int i = 0; i < DecoyReporter.MAX_OUTSTANDING; i++) d.trip("x", src("2001:db8:1:" + Integer.toHexString(i) + "::1"));
            d.trip("x", src("203.0.113.9"));
            long end = System.currentTimeMillis() + 5000;
            while (!sentFrom(f, "203.0.113.9") && System.currentTimeMillis() < end) Thread.sleep(5);
            assertTrue(sentFrom(f, "203.0.113.9"), "another network is still sent (coalesceMs " + coalesce + ")");
            // one /32 (many /48s) holds at most 25
            for (int i = 0; i < 40; i++) d.trip("x", src("2001:db8:" + Integer.toHexString(0x100 + i) + "::1"));
            go.countDown();
            assertTrue(d.drain(10000));
            assertEquals(DecoyReporter.MAX_OPEN_PER_NETWORK, sentFromPrefix(f, "2001:db8:1:"), "one /48: 1/16 of 256");
            assertEquals(DecoyReporter.MAX_OPEN_PER_WIDE - DecoyReporter.MAX_OPEN_PER_NETWORK, sentFromPrefix(f, "2001:db8:1") - sentFromPrefix(f, "2001:db8:1:"),
                    "the rest of the /32 fills it to 1/10 of 256");
            long deadline = System.currentTimeMillis() + 3000;
            while (errs.size() < 2 && System.currentTimeMillis() < deadline) Thread.sleep(5);
            assertTrue(errs.toString().contains("too many reports outstanding from one network; 240 dropped"), errs.toString());
            assertTrue(errs.toString().contains("too many reports outstanding from one wide network; 31 dropped"), errs.toString());
            // the counts were released: the same network is sent again
            f.calls.clear();
            d.trip("y", src("2001:db8:1:ffff::1"));
            assertTrue(d.drain(5000));
            assertEquals(1, f.calls.size());
        }
    }

    /** PR #92 review M2: one network's failing reports hold at most 1/16 of the retry slots (one wide network 1/10) */
    @Test
    void oneNetworkCannotHoldEveryRetrySlot() throws Exception {
        Fake f = new Fake();
        f.responder = c -> new Transport.Reply(503, Map.of(), null);
        DecoyReporter d = new DecoyReporter(settings(f).coalesceMs(0).maxRetries(1));
        for (int i = 0; i < DecoyReporter.MAX_OPEN_PER_NETWORK; i++) d.trip("x", src("192.0.2." + (i + 1)));
        assertTrue(d.drain(10000));
        long deadline = System.currentTimeMillis() + 3000;
        while (!errs.toString().contains("waiting to retry from one network") && System.currentTimeMillis() < deadline) Thread.sleep(5);
        assertTrue(errs.toString().contains("too many reports waiting to retry from one network; "
                + (DecoyReporter.MAX_OPEN_PER_NETWORK - DecoyReporter.MAX_WAITING_PER_NETWORK) + " dropped"), errs.toString());
        assertEquals(DecoyReporter.MAX_OPEN_PER_NETWORK + DecoyReporter.MAX_WAITING_PER_NETWORK, f.calls.size(), "only 6 retried");
    }

    /** REVIEW-AUTO-XD034 10: different non-IP sources are not coalesced together; one source's repeats still are */
    @Test
    void nonIpSourcesAreNotCoalescedTogether() {
        Fake f = new Fake();
        DecoyReporter d = new DecoyReporter(settings(f));
        d.trip("x", new ReportInfo("", 0, "", "a/1", "GET", "/old-admin"));
        d.trip("x", new ReportInfo("", 0, "", "a/1", "GET", "/old-admin"));
        d.trip("x", new ReportInfo("", 0, "", "b/2", "GET", "/old-admin"));
        d.trip("x", new ReportInfo("unknown", 0, "", "a/1", "GET", "/old-admin"));
        d.trip("x", new ReportInfo("", 64500, "NL", "a/1", "GET", "/old-admin"));
        assertTrue(d.drain(5000));
        assertEquals(4, f.calls.size(), "one per distinct non-IP source");
    }

    static ReportInfo src(String ip) { return new ReportInfo(ip, 0, "", "t/1", "GET", "/old-admin"); }

    /** REVIEW-AUTO-XD034 6: onError is never called on the request thread, nor under the reporter's lock */
    @Test
    void dropsAreCountedAndReportedOnceASecondFromTheReporterThread() throws Exception {
        Fake f = new Fake();
        java.util.concurrent.CountDownLatch go = new java.util.concurrent.CountDownLatch(1);
        f.responder = c -> {
            try {
                go.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        Thread caller = Thread.currentThread();
        List<Thread> on = Collections.synchronizedList(new ArrayList<>());
        DecoyReporter d = new DecoyReporter(settings(f).onError(e -> {
            on.add(Thread.currentThread());
            errs.add(e);
        }));
        for (int i = 0; i < DecoyReporter.MAX_OUTSTANDING + 50; i++) d.trip("x", src(spread(11, i)));
        assertTrue(errs.isEmpty(), "nothing on the request thread: " + errs);
        // the report runs on the reporter's executor (here every thread is held by the stalled fake until released;
        // the default transport's deadline bounds that wait)
        go.countDown();
        assertTrue(d.drain(10000));
        assertEquals(1, errs.size(), "one report for the spell, with a count: " + errs);
        assertTrue(errs.get(0).getMessage().contains("too many reports outstanding; 50 dropped"), errs.toString());
        assertTrue(!on.contains(caller));
    }

    /** REVIEW-AUTO-XD034 7: repeats of one (decoy, source) coalesce in the window; one network is capped like Console.event */
    @Test
    void touchesCoalescePerDecoyAndSourceAndNetworksAreCapped() {
        Fake f = new Fake();
        double[] now = {1_000_000};
        DecoyReporter d = new DecoyReporter(settings(f).now(() -> now[0]));
        for (int i = 0; i < 50; i++) d.trip("decoy-a", src("203.0.113.9"));
        d.trip("decoy-b", src("203.0.113.9"));
        d.trip("decoy-a", src("203.0.113.10"));
        d.trip("decoy-a", src("2001:db8::1"));
        d.trip("decoy-a", src("2001:db8::1:2")); // same /64
        assertTrue(d.drain(5000));
        assertEquals(4, f.calls.size(), "one per (decoy, source key) in the window");
        now[0] += 5001;
        d.trip("decoy-a", src("203.0.113.9"));
        assertTrue(d.drain(5000));
        assertEquals(5, f.calls.size(), "the window ended: the next touch is sent");
        // one /24 holds at most 312 sources in the window, one /16 at most 500 (drained every 100: the outstanding cap
        // of 256 is not what is tested here)
        f.calls.clear();
        now[0] += 60000;
        for (int i = 0; i < 320; i++) trip(d, "decoy-d", "192.0.2." + i % 256, i);
        for (int i = 0; i < 100; i++) trip(d, "decoy-e", "192.0.2." + i, i);
        assertTrue(d.drain(10000));
        assertEquals(312, f.calls.size(), "at most 312 from one /24 (repeats coalesced)");
        f.calls.clear();
        for (int i = 0; i < 600; i++) trip(d, "decoy-f", "198.51." + (100 + i / 200) + "." + i % 200, i);
        assertTrue(d.drain(10000));
        assertEquals(500, f.calls.size(), "at most 500 from one /16");
        assertTrue(d.drain(3000));
        long deadline = System.currentTimeMillis() + 3000;
        while (dropped("too many decoy sources from one wide network") < 100 && System.currentTimeMillis() < deadline) Thread.onSpinWait();
        assertEquals(44, dropped("too many decoy sources from one network"), errs.toString());
        assertEquals(100, dropped("too many decoy sources from one wide network"), errs.toString());
        assertEquals(0, dropped("too many reports outstanding from one network"), "drained under the outstanding share");
    }

    /** the drops told for one reason, summed over every once-a-second report */
    int dropped(String why) {
        int n = 0;
        synchronized (errs) {
            for (Throwable e : errs) {
                String m = e.getMessage(), k = "decoy reporter: " + why + "; ";
                if (m != null && m.startsWith(k)) n += Integer.parseInt(m.substring(k.length(), m.indexOf(' ', k.length())));
            }
        }
        return n;
    }

    @Test
    void jsonIsJsonStringifyAndBoundedJsonParse() throws Exception {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("a", "x/\u00e9\"\\\n\u0001\ud800");
        m.put("n", 3);
        m.put("z", null);
        m.put("l", List.of(true, false));
        assertEquals("{\"a\":\"x/\u00e9\\\"\\\\\\n\\u0001\\ud800\",\"n\":3,\"z\":null,\"l\":[true,false]}", new String(Json.write(m), StandardCharsets.UTF_8));
        @SuppressWarnings("unchecked")
        Map<String, Object> p = (Map<String, Object>) Json.parse(" {\"a\":1,\"b\":[1.5e2,-0,\"\\u00e9\\/\"],\"a\":{\"c\":null}} ");
        assertEquals(Map.of("c", Collections.emptyMap()).keySet(), ((Map<?, ?>) p.get("a")).keySet(), "the last duplicate wins");
        assertEquals(List.of(150.0, -0.0, "\u00e9/"), p.get("b"));
        for (String bad : new String[] {"", "{", "{'a':1}", "[1,]", "01", "1.", "+1", "\"\t\"", "\"\\x\"", "[1]x", "NaN", "\"\\u00g0\"",
                "[".repeat(65) + "]".repeat(65)}) {
            assertThrows(Json.NotJson.class, () -> Json.parse(bad), bad);
        }
        Json.parse("[".repeat(64) + "]".repeat(64));
    }
}
