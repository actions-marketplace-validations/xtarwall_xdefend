package com.xtarwall.xdefend.console;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.Info;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.ReportInfo;
import com.xtarwall.xdefend.Trap;
import com.xtarwall.xdefend.TrapInfo;
import com.xtarwall.xdefend.XDefend;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/** The console plug-in against a fake transport (no socket), driven through a real guard (go/console/console_test.go). */
class ConsoleTest {
    static final String SLAM_ID = "6f1c2a7e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    static final double T0 = 1.7e12;

    final double[] now = {T0};
    final List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());

    Console.Settings settings(Fake f) {
        return new Console.Settings().consoleUrl("https://console.example/").orgId(Fake.ORG).tripKey(Fake.TRIP_KEY)
                .transport(f).now(() -> now[0]).onError(errs::add);
    }

    /** the same with the wall clock (retry backoffs and coalescing windows measured on it) */
    Console.Settings real(Fake f) { return settings(f).now(() -> (double) System.currentTimeMillis()); }

    long t() { return (long) Math.floor(now[0] / 1000); }

    static ReportInfo ri(String ip) { return new ReportInfo(ip, 0, "", "t/1", "GET", "/.env"); }

    static void await(CountDownLatch l) throws InterruptedException { assertTrue(l.await(5, TimeUnit.SECONDS), "timed out"); }

    @Test
    void settingsAreChecked() {
        Fake f = new Fake();
        assertThrows(IllegalArgumentException.class, () -> new Console(settings(f).consoleUrl("http://console.example")));
        assertThrows(IllegalArgumentException.class, () -> new Console(settings(f).consoleUrl("https://u:p@console.example")));
        assertThrows(IllegalArgumentException.class, () -> new Console(settings(f).consoleUrl("https://console.example/?x=1")));
        assertThrows(IllegalArgumentException.class, () -> new Console(settings(f).consoleUrl("https://console.example/#f")));
        assertThrows(IllegalArgumentException.class, () -> new Console(settings(f).consoleUrl("https://console .example")));
        assertThrows(IllegalArgumentException.class, () -> new Console(settings(f).orgId("not-a-uuid")));
        assertThrows(IllegalArgumentException.class, () -> new Console(settings(f).tripKey("c2hvcnQ")));
        new Console(settings(f).consoleUrl("http://127.0.0.1:8080"));
        new Console(settings(f).consoleUrl("http://localhost"));
        new Console(settings(f).consoleUrl("http://[::1]:9"));
        // one Console per guard
        Console c = new Console(settings(f));
        XDefend.create(new Options().reporter(c).hints(false));
        assertThrows(IllegalStateException.class, () -> XDefend.create(new Options().reporter(c).hints(false)));
    }

    /** W13U-x5: the reporter forwards rising; a verified pull answer without it = [] (no rules); an event answer without
     *  it keeps the rules in force */
    @Test
    void aPullAnswerCarriesRisingAndAPullWithoutItClearsTheRules() throws Exception {
        Fake f = new Fake();
        Console c = new Console(settings(f).coalesceMs(0));
        XDefend g = XDefend.create(new Options().reporter(c).hints(false).rateLimitOff());
        String org = "\"orgId\":\"" + Fake.ORG + "\"";
        String rule = "{\"id\":\"g2.v1.cwe-89-sql-injection\",\"match\":[\"sqli.tautology\"],\"action\":\"block\"}";
        f.responder = call -> Fake.answer(t(), "{" + org + ",\"mode\":\"observe\"" + (call.kind().equals("pull") ? ",\"rising\":[" + rule + "]}" : "}"));
        c.pull();
        assertTrue(c.drain(5000));
        assertEquals(1, g.rising().size());
        Info req = Info.of("GET", "/search?q=%27%20OR%201%3D1--").header("user-agent", "t").ip("203.0.113.9");
        assertEquals(403, g.decide(req).respond().status()); // a rising block rule blocks in observe mode
        assertTrue(c.drain(5000));
        assertEquals(1, g.rising().size()); // an event answer without rising keeps the rules
        List<Object> ids = new ArrayList<>();
        for (Fake.Call e : f.calls("event")) ids.add(e.json.get("ruleId"));
        assertTrue(ids.contains("g2.v1.cwe-89-sql-injection"), ids.toString());
        f.responder = call -> Fake.answer(t(), "{" + org + ",\"mode\":\"observe\"}");
        c.pull();
        assertTrue(c.drain(5000));
        assertEquals(0, g.rising().size()); // a pull without rising = no rules
        assertNull(g.decide(Info.of("GET", "/search?q=%27%20OR%201%3D1--").header("user-agent", "t").ip("203.0.113.10")).respond());
    }

    @Test
    void eventPullAndTrapWire() throws Exception {
        Fake f = new Fake();
        Console c = new Console(settings(f).pullSeconds(0).coalesceMs(0));
        XDefend.create(new Options().reporter(c).hints(false));
        String ua = "u".repeat(600);
        c.event("secrets.dotenv", "observed", new ReportInfo("203.0.113.9", 64500, "DE", ua, "GET", "/.env"));
        assertTrue(c.drain(5000));
        Fake.Call e = f.calls("event").get(0);
        assertEquals("https://console.example/api/defend/event", e.url);
        assertEquals("application/json", e.headers.get("content-type"));
        assertEquals("t=" + t() + ",v1=" + Wire.sign(Fake.KEY, t(), e.raw), e.headers.get(Console.SIGNATURE_HEADER));
        String id = (String) e.json.get("eventId");
        assertTrue(Wire.UUID.matcher(id).matches() && id.charAt(14) == '4', id);
        assertEquals("{\"v\":1,\"orgId\":\"" + Fake.ORG + "\",\"eventId\":\"" + id + "\",\"ruleId\":\"secrets.dotenv\",\"action\":\"observed\","
                + "\"count\":1,\"observedAt\":\"2023-11-14T22:13:20.000Z\",\"source\":{\"ip\":\"203.0.113.9\",\"asn\":64500,\"country\":\"DE\","
                + "\"userAgent\":\"" + "u".repeat(512) + "\",\"method\":\"GET\",\"path\":\"/.env\"}}", e.body);
        // an empty field (and ASN 0) is left out; path stays
        c.event("x.y", "blocked", new ReportInfo("", 0, "", "", "", "/a/é"));
        assertTrue(c.drain(5000));
        assertEquals(Map.of("path", "/a/é"), f.calls("event").get(1).json.get("source"));
        assertTrue(f.calls("event").get(1).body.contains("/a/é"), "non-ASCII written raw, as JSON.stringify");
        // pull (pullSeconds 0 = never, pull() too); then a console with pulls
        c.pull();
        c.tick();
        assertTrue(c.drain(5000));
        assertTrue(f.calls("pull").isEmpty());
        Console c2 = new Console(settings(f).coalesceMs(0));
        XDefend.create(new Options().reporter(c2).hints(false));
        c2.tick();
        c2.tick();
        assertTrue(c2.drain(5000));
        assertEquals(1, f.calls("pull").size(), "one pull per pullSeconds");
        assertEquals("{\"v\":1,\"orgId\":\"" + Fake.ORG + "\",\"kind\":\"pull\"}", f.calls("pull").get(0).body);
        // trap: ref an explicit null when not a uuid, an empty path left out, count bounded
        c.trap("rule_slammed", new TrapInfo("10.0.0.1", 0, "", "", "", "", "", 0));
        c.trap("slam_blocked", new TrapInfo("10.0.0.1", 0, "", "t/1", "GET", "/admin", SLAM_ID, 1000000));
        c.trap("other_kind", new TrapInfo("10.0.0.1", 0, "", "", "", "", "", 1));
        assertTrue(c.drain(5000));
        List<Fake.Call> tr = f.calls("trap");
        assertEquals(2, tr.size());
        tr.sort((a, b) -> ((String) a.json.get("kind")).compareTo((String) b.json.get("kind")));
        assertTrue(tr.get(0).body.contains("\"kind\":\"rule_slammed\",\"ref\":null,\"count\":1,"), tr.get(0).body);
        assertEquals(Map.of("ip", "10.0.0.1"), tr.get(0).json.get("source"));
        assertTrue(tr.get(1).body.contains("\"ref\":\"" + SLAM_ID + "\",\"count\":100000,"), tr.get(1).body);
        assertTrue(errs.isEmpty(), errs.toString());
    }

    @Test
    void answersAreVerified() throws Exception {
        Fake f = new Fake();
        Console c = new Console(settings(f).pullSeconds(0).coalesceMs(0));
        XDefend g = XDefend.create(new Options().reporter(c).hints(false).trap(new Trap().slam(true)));
        String block = "{\"orgId\":\"" + Fake.ORG + "\",\"mode\":\"block\"}";
        byte[] bb = block.getBytes(StandardCharsets.UTF_8);
        String good = "t=" + t() + ",v1=" + Wire.sign(Fake.KEY, t(), bb);
        List<Transport.Reply> refused = List.of(
                new Transport.Reply(200, Map.of(), bb), // no signature
                new Transport.Reply(200, Map.of(Console.SIGNATURE_HEADER, List.of(good, good)), bb), // two headers
                new Transport.Reply(200, Map.of(Console.SIGNATURE_HEADER, List.of(good.replace("v1=", "v1=0").substring(0, good.length()))), bb),
                new Transport.Reply(200, Map.of(Console.SIGNATURE_HEADER, List.of(good.toUpperCase())), bb),
                Fake.answer(t() - 301, block), // outside the window
                Fake.answer(t() + 301, block),
                Fake.answer(t(), block.replace(Fake.ORG, "11111111-2222-4333-8444-555555555555")), // another org
                Fake.answer(t(), "[" + block + "]"),
                Fake.answer(t(), block + "x"),
                Fake.answer(t(), "[".repeat(65) + "]".repeat(65)),
                new Transport.Reply(200, Map.of(Console.SIGNATURE_HEADER, List.of(good), "Content-Length", List.of("1000001")), bb),
                Fake.answer(t(), "{\"orgId\":\"" + Fake.ORG + "\",\"mode\":\"block\",\"pad\":\"" + "x".repeat(1000000) + "\"}"));
        for (Transport.Reply r : refused) {
            assertEquals(0, c.applyAnswer(r));
            assertEquals(Mode.OBSERVE, g.mode());
        }
        assertEquals(Console.APPLIED, c.applyAnswer(new Transport.Reply(200, Map.of(Console.SIGNATURE_HEADER, List.of(good)), bb)));
        assertEquals(Mode.BLOCK, g.mode());
        // through the wire: an event's 200 answer applies too (any 200 may carry one)
        f.responder = call -> Fake.answer(t(), "{\"orgId\":\"" + Fake.ORG + "\",\"disable\":[\"money.negative-amount\"],\"slam\":[{\"id\":\"" + SLAM_ID
                + "\",\"seconds\":60,\"path\":\"/admin\",\"method\":\"GET\"}]}");
        c.event("x.y", "observed", ri("10.0.0.1"));
        assertTrue(c.drain(5000));
        assertEquals(List.of("money.negative-amount"), g.consoleDisabled());
        assertEquals(1, g.slam().slams().size());
        assertEquals(403, g.decide(Info.of("GET", "/admin").ip("10.0.0.2")).respond().status());
        // a 3xx or 500 is never applied, whatever it carries
        f.responder = call -> new Transport.Reply(302, Fake.answer(t(), "{\"orgId\":\"" + Fake.ORG + "\",\"slam\":[]}").headers(),
                "{\"orgId\":\"x\"}".getBytes(StandardCharsets.UTF_8));
        c.event("x.y", "observed", ri("10.0.0.9"));
        assertTrue(c.drain(5000));
        assertEquals(1, g.slam().slams().size());
    }

    @Test
    void perFieldWatermarksAndOneEarlyRePull() throws Exception {
        Fake f = new Fake();
        Console c = new Console(settings(f));
        XDefend g = XDefend.create(new Options().reporter(c).hints(false).trap(new Trap().slam(true)));
        String org = "\"orgId\":\"" + Fake.ORG + "\"";
        String slam = "\"slam\":[{\"id\":\"" + SLAM_ID + "\",\"seconds\":600,\"path\":\"/admin\",\"method\":\"GET\"}]";
        assertEquals(Console.APPLIED, c.applyAnswer(Fake.answer(t(), "{" + org + ",\"block\":[\"10.9.9.9\"]}")));
        // an older answer: its block is dropped (older than the newest block), its mode and slam apply (never carried yet)
        assertEquals(Console.APPLIED | Console.STALE, c.applyAnswer(Fake.answer(t() - 5, "{" + org + ",\"block\":[],\"mode\":\"block\"," + slam + "}")));
        assertTrue(g.isBlocked("10.9.9.9"));
        assertEquals(Mode.BLOCK, g.mode());
        assertEquals(1, g.slam().slams().size());
        // every field it carries older: not applied at all, stale
        assertEquals(Console.STALE, c.applyAnswer(Fake.answer(t() - 6, "{" + org + ",\"mode\":\"observe\",\"slam\":[]}")));
        assertEquals(Mode.BLOCK, g.mode());
        assertEquals(1, g.slam().slams().size());
        // the same signed second re-applies (idempotent); an answer carrying none of the fields counts as applied
        assertEquals(Console.APPLIED, c.applyAnswer(Fake.answer(t() - 5, "{" + org + ",\"mode\":\"observe\"}")));
        assertEquals(Mode.OBSERVE, g.mode());
        assertEquals(Console.APPLIED, c.applyAnswer(Fake.answer(t(), "{" + org + ",\"mode\":\"observe\"}")));
        assertEquals(Console.APPLIED, c.applyAnswer(Fake.answer(t() - 200, "{" + org + "}")));
        // a pull answer with a dropped field: the next pull is due in 1 s, once per cycle (never chained)
        f.responder = call -> call.kind().equals("pull") ? Fake.answer(t() - 2, "{" + org + ",\"mode\":\"block\"}") : new Transport.Reply(200, Map.of(), null);
        c.tick();
        assertTrue(c.drain(5000));
        assertEquals(1, f.calls("pull").size());
        now[0] += 500;
        c.tick();
        assertTrue(c.drain(5000));
        assertEquals(1, f.calls("pull").size(), "not before 1 s");
        now[0] += 600;
        c.tick();
        assertTrue(c.drain(5000));
        assertEquals(2, f.calls("pull").size(), "the early re-pull");
        now[0] += 1100;
        c.tick();
        assertTrue(c.drain(5000));
        assertEquals(2, f.calls("pull").size(), "the early re-pull's own stale answer asks for none");
        now[0] += 30000;
        c.tick();
        assertTrue(c.drain(5000));
        assertEquals(3, f.calls("pull").size(), "the next regular pull");
        assertEquals(Mode.BLOCK, g.mode(), "its answer (signed 31 s after the newest mode) applies");
    }

    @Test
    void coalescingOnTheSourceKeyAndTwoTierShares() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).pullSeconds(0).coalesceMs(60000));
        XDefend.create(new Options().reporter(c).hints(false));
        // IPv6 by its /64, IPv4-mapped as IPv4
        c.event("r", "observed", ri("2001:db8:1:2::1"));
        c.event("r", "observed", ri("2001:db8:1:2::ffff"));
        c.event("r", "observed", ri("::ffff:192.0.2.7"));
        c.event("r", "observed", ri("192.0.2.7"));
        Thread.sleep(200);
        assertEquals(2, f.calls("event").size(), "the first of each source key at once, repeats wait: " + f.calls("event").size());
        // one /16: 500 sources at most (the /24 share: networkShareCap)
        for (int i = 0; i < 400; i++) c.event("r", "observed", ri("10.2." + (i / 250) + "." + (i % 250)));
        for (int i = 0; i < 300; i++) c.event("r", "observed", ri("10.2." + (2 + i / 250) + "." + (i % 250)));
        Thread.sleep(1500);
        List<String> msgs = new ArrayList<>();
        for (Throwable e : errs) msgs.add(e.getMessage());
        assertTrue(msgs.contains("console reporter: too many sources waiting from one wide network; 200 events dropped"), msgs.toString());
        assertEquals(1, msgs.size(), msgs.toString());
    }

    @Test
    void networkShareCap() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).pullSeconds(0).coalesceMs(60000));
        XDefend.create(new Options().reporter(c).hints(false));
        for (int i = 0; i < 320; i++) c.event("r" + (i / 250), "observed", ri("10.1.0." + (i % 250)));
        Thread.sleep(1500);
        assertEquals(1, errs.size(), errs.toString());
        assertEquals("console reporter: too many sources waiting from one network; 8 events dropped", errs.get(0).getMessage());
    }

    @Test
    void retriesKeepTheEventIdAndRepeatsRideAlong() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).pullSeconds(0).coalesceMs(0));
        c.delayScale = 0.001;
        XDefend.create(new Options().reporter(c).hints(false));
        int[] n = {0};
        f.responder = call -> new Transport.Reply(++n[0] <= 2 ? 503 : 200, Map.of(), null);
        c.event("r", "observed", ri("10.0.0.1"));
        assertTrue(c.drain(5000));
        List<Fake.Call> ev = f.calls("event");
        assertEquals(3, ev.size());
        assertEquals(ev.get(0).body, ev.get(1).body, "a retry is the same batch: same id, count and time");
        assertEquals(ev.get(0).body, ev.get(2).body);
        // after 3 retries the batch is dropped (onError), and the next batch has its own retries
        f.responder = call -> null;
        c.event("r", "observed", ri("10.0.0.1"));
        assertTrue(c.drain(5000));
        assertEquals(7, f.calls("event").size());
        assertTrue(errs.get(errs.size() - 1).getMessage().contains("event not accepted (status 0); 1 dropped"), errs.toString());
    }

    @Test
    void oneBatchOfAnEntryInFlight() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).pullSeconds(0).coalesceMs(0));
        c.delayScale = 0.001;
        XDefend.create(new Options().reporter(c).hints(false));
        CountDownLatch inPost = new CountDownLatch(1), go = new CountDownLatch(1);
        int[] k = {0};
        f.responder = call -> {
            if (k[0]++ == 0) {
                inPost.countDown();
                try {
                    go.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return null; // the first batch fails: retried as it was, the matches meanwhile go in the batch after it
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        c.event("r", "observed", ri("10.0.0.1"));
        await(inPost);
        for (int i = 0; i < 5; i++) c.event("r", "observed", ri("10.0.0.1"));
        Thread.sleep(100);
        assertEquals(1, f.calls("event").size(), "never a second batch of the entry while one is in flight");
        go.countDown();
        assertTrue(c.drain(5000));
        List<Fake.Call> ev = f.calls("event");
        assertEquals(3, ev.size());
        assertEquals(1, f.maxActive);
        assertEquals(ev.get(0).body, ev.get(1).body, "the retry first, as it was");
        assertEquals(5.0, ev.get(2).json.get("count"));
        assertFalse(ev.get(2).json.get("eventId").equals(ev.get(0).json.get("eventId")));
    }

    @Test
    void slotsReservedPullAndFifoHandOff() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).maxInFlight(2).coalesceMs(100));
        XDefend.create(new Options().reporter(c).hints(false));
        CountDownLatch inPost = new CountDownLatch(1), go = new CountDownLatch(1);
        List<String> order = Collections.synchronizedList(new ArrayList<>());
        f.responder = call -> {
            if (call.kind().equals("event")) {
                @SuppressWarnings("unchecked")
                String ip = (String) ((Map<String, Object>) call.json.get("source")).get("ip");
                order.add(ip);
                if (ip.equals("10.0.0.1")) {
                    inPost.countDown();
                    try {
                        go.await(5, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }
            } else order.add(call.kind());
            return new Transport.Reply(200, Map.of(), null);
        };
        c.event("r", "observed", ri("10.0.0.1")); // takes the one event slot (maxInFlight 2: one is the pull's)
        await(inPost);
        c.event("r", "observed", ri("10.0.0.2"));
        Thread.sleep(50); // each queues from its own task: one at a time, so the FIFO order is the call order
        c.trap("slam_blocked", new TrapInfo("10.0.0.3", 0, "", "", "GET", "/a", SLAM_ID, 1));
        Thread.sleep(50);
        c.event("r", "observed", ri("10.0.0.4"));
        Thread.sleep(100);
        c.tick(); // the pull never waits behind them
        long end = System.currentTimeMillis() + 3000;
        while (!order.contains("pull") && System.currentTimeMillis() < end) Thread.sleep(5);
        assertEquals(List.of("10.0.0.1", "pull"), order);
        go.countDown();
        assertTrue(c.drain(5000));
        assertEquals(List.of("10.0.0.1", "pull", "10.0.0.2", "trap", "10.0.0.4"), order, "FIFO hand-off");
    }

    @Test
    void maxInFlightOneQueuesThePullAtTheHead() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).maxInFlight(1).coalesceMs(100));
        XDefend.create(new Options().reporter(c).hints(false));
        CountDownLatch inPost = new CountDownLatch(1), go = new CountDownLatch(1);
        List<String> order = Collections.synchronizedList(new ArrayList<>());
        f.responder = call -> {
            @SuppressWarnings("unchecked")
            Map<String, Object> src = (Map<String, Object>) call.json.get("source");
            String what = src == null ? call.kind() : (String) src.get("ip");
            order.add(what);
            if (what.equals("10.0.0.1")) {
                inPost.countDown();
                try {
                    go.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        c.event("r", "observed", ri("10.0.0.1"));
        await(inPost);
        c.event("r", "observed", ri("10.0.0.2"));
        Thread.sleep(50);
        c.tick();
        Thread.sleep(50);
        go.countDown();
        assertTrue(c.drain(5000));
        assertEquals(List.of("10.0.0.1", "pull", "10.0.0.2"), order);
        assertEquals(1, f.maxActive);
    }

    @Test
    void trapCapDropsAreToldOnceASecond() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).pullSeconds(0));
        XDefend.create(new Options().reporter(c).hints(false));
        CountDownLatch go = new CountDownLatch(1);
        Set<String> ids = Collections.synchronizedSet(new HashSet<>());
        int[] fails = {0};
        f.responder = call -> {
            try {
                go.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            ids.add((String) call.json.get("eventId"));
            synchronized (fails) {
                if (fails[0]++ == 0) return new Transport.Reply(500, Map.of(), null); // one retry: same event id
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        c.delayScale = 0.001;
        for (int i = 0; i < Console.MAX_TRAPS + 3; i++) c.trap("slam_blocked", new TrapInfo("10.0.0." + (i % 250), 0, "", "", "GET", "/a", SLAM_ID, 1));
        Thread.sleep(1300);
        assertEquals(1, errs.size(), errs.toString());
        assertEquals("console reporter: too many trap events waiting; 3 events dropped", errs.get(0).getMessage());
        go.countDown();
        assertTrue(c.drain(10000));
        assertEquals(Console.MAX_TRAPS, ids.size(), "a retried trap keeps its event id");
        assertEquals(Console.MAX_TRAPS + 1, f.calls("trap").size());
    }

    @Test
    void neverInTheRequestPath() throws Exception {
        Fake f = new Fake();
        Console c = new Console(real(f).coalesceMs(50));
        XDefend g = XDefend.create(new Options().reporter(c).hints(false).mode(Mode.BLOCK));
        CountDownLatch go = new CountDownLatch(1);
        f.responder = call -> {
            try {
                go.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return new Transport.Reply(200, Map.of(), null);
        };
        long st = System.nanoTime();
        for (int i = 0; i < 50; i++) assertEquals(403, g.decide(Info.of("GET", "/.env").ip("10.0.0." + i)).respond().status());
        assertTrue(System.nanoTime() - st < 2_000_000_000L, "a stuck console never delays a decision");
        assertFalse(c.drain(50));
        go.countDown();
        assertTrue(c.drain(5000));
    }
}
