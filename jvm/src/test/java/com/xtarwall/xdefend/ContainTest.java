package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.*;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** CONTAIN hooks + tarpit (issue #24 part 3), mirroring python/tests/test_contain.py. */
class ContainTest {
    static final String CANARY = "sk_live_canary_value_1";
    final List<String> calls = new CopyOnWriteArrayList<>();
    final List<Throwable> errors = new CopyOnWriteArrayList<>();
    final double[] clock = {1_000_000};

    @AfterEach
    void reset() {
        Contain.liveMax = 256;
        Contain.threads = r -> {
            Thread t = new Thread(r, "xdefend-contain");
            t.setDaemon(true);
            return t;
        };
    }

    DecoyGuard decoys() {
        return DecoyGuard.builder().route("r1", "/admin-old").canary("c1", DecoyGuard.canarySha256(CANARY)).record("h1", "row-77").build();
    }

    Trap fullTrap() {
        return new Trap()
                .identify(i -> {
                    String c = i.headers().get("cookie");
                    return c != null && c.startsWith("sid=") ? Trap.Id.session(c.substring(4)) : new Trap.Id("u-api", null);
                })
                .onEvict((id, ctx) -> calls.add("evict:" + (id.sessionId() != null ? id.sessionId() : id.userId()) + ":" + ctx.reason + ":" + ctx.path))
                .onRotate((ref, ctx) -> calls.add("rotate:" + ref))
                .onIsolate((comp, ctx) -> calls.add("isolate:" + comp))
                .keys(Collections.singletonMap("c1", "stripe-live"))
                .components(Map.of("c1", "billing", "r1", "admin"))
                .isolateOnRoute(List.of("r1"));
    }

    XDefend guard(Trap t) {
        return XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).contain(true).trap(t).now(() -> clock[0]).onError(errors::add));
    }

    static Info sameOrigin(String target) {
        return Info.of("GET", target).ip("203.0.113.5").header("host", "app.example").header("sec-fetch-site", "same-origin")
                .header("sec-fetch-mode", "cors").header("sec-fetch-dest", "empty").header("cookie", "sid=S1");
    }

    static Info canaryReq() { return Info.of("GET", "/v1/charges").ip("198.51.100.9").header("authorization", "Bearer " + CANARY); }

    void drain(XDefend g) throws InterruptedException { assertTrue(g.drainContain(5000)); }

    @Test
    void offByDefaultAndNeedsAllThreeSwitches() throws Exception {
        XDefend obs = XDefend.create(new Options().decoys(decoys()).contain(true).trap(fullTrap()).onError(errors::add));
        assertFalse((Boolean) obs.contain().get("on"));
        assertTrue(errors.get(0).getMessage().contains("configured but off"));
        obs.decide(sameOrigin("/admin-old"));
        XDefend noContain = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).trap(fullTrap()).onError(errors::add));
        noContain.decide(canaryReq());
        Thread.sleep(50);
        assertTrue(calls.isEmpty());
        assertFalse(noContain.decide(sameOrigin("/admin-old")).tarpit());
    }

    @Test
    void decoyRouteSameOriginScriptIsolatesAndEvictsWithAPathWithoutQuery() throws Exception {
        XDefend g = guard(fullTrap());
        Decision d = g.decide(sameOrigin("/admin-old?token=secret"));
        assertEquals(404, d.respond().status());
        drain(g);
        assertTrue(calls.contains("isolate:admin"), calls.toString());
        assertTrue(calls.contains("evict:S1:decoy_route:/admin-old"), calls.toString());
    }

    @Test
    void crossSiteRouteAndAnonymousCurlNeverEvictOrIsolate() throws Exception {
        XDefend g = guard(fullTrap());
        g.decide(Info.of("GET", "/admin-old").ip("203.0.113.6").header("host", "app.example").header("sec-fetch-site", "cross-site")
                .header("sec-fetch-mode", "navigate").header("sec-fetch-dest", "document").header("cookie", "sid=VICTIM"));
        g.decide(Info.of("GET", "/admin-old").ip("203.0.113.7"));
        drain(g);
        assertTrue(calls.isEmpty(), calls.toString());
    }

    @Test
    void canaryRotatesOnceThenAServerClientIsEvictedAndIsolated() throws Exception {
        XDefend g = guard(fullTrap());
        assertEquals(401, g.decide(canaryReq()).respond().status());
        drain(g);
        assertTrue(calls.contains("rotate:stripe-live"));
        assertTrue(calls.contains("isolate:billing"));
        assertTrue(calls.contains("evict:u-api:canary_key:/v1/charges"));
        clock[0] += 400_000; // past dedupe
        calls.clear();
        g.decide(canaryReq().ip("198.51.100.10"));
        drain(g);
        assertFalse(calls.contains("rotate:stripe-live"), "a key is rotated once per process");
    }

    @Test
    void crossSiteCanaryOrAmbientCredentialsRotateButNeverEvict() throws Exception {
        XDefend g = guard(fullTrap());
        g.decide(canaryReq().header("sec-fetch-site", "cross-site").header("sec-fetch-mode", "no-cors").header("cookie", "sid=VICTIM"));
        drain(g);
        assertEquals(List.of("rotate:stripe-live"), calls);
        calls.clear();
        String basic = java.util.Base64.getEncoder().encodeToString((CANARY + ":x").getBytes(java.nio.charset.StandardCharsets.UTF_8));
        XDefend g2 = guard(fullTrap());
        g2.decide(Info.of("GET", "/v1").ip("198.51.100.20").header("authorization", "Basic " + basic));
        g2.decide(canaryReq().ip("198.51.100.21").header("cookie", "sid=VICTIM2"));
        g2.decide(canaryReq().ip("198.51.100.22").header("host", "app.example").header("referer", "https://evil.example/x"));
        drain(g2);
        assertEquals(List.of("rotate:stripe-live"), calls, "Basic, Cookie, cross-origin Referer: rotate only");
    }

    @Test
    void identifyThrowingStillStartsTheReservedRotateAndIsReported() throws Exception {
        Trap t = fullTrap().identify(i -> { throw new IllegalStateException("boom"); });
        XDefend g = guard(t);
        g.decide(canaryReq());
        drain(g);
        assertTrue(calls.contains("rotate:stripe-live"), calls.toString());
        assertFalse(calls.stream().anyMatch(c -> c.startsWith("evict:")), "no identity: no evict (a canary still isolates)");
        assertTrue(errors.stream().anyMatch(e -> "boom".equals(e.getMessage())));
        Map<?, ?> h = (Map<?, ?>) g.contain().get("hooks");
        assertEquals(0, h.get("failed"));
    }

    @Test
    void aFailedRotateIsRetriedAndTwoConcurrentHitsRunOneRotate() throws Exception {
        AtomicInteger n = new AtomicInteger();
        CountDownLatch gate = new CountDownLatch(1);
        Trap t = fullTrap().onRotate((ref, ctx) -> {
            if (n.incrementAndGet() == 1) throw new RuntimeException("rotate down");
            gate.await(2, TimeUnit.SECONDS);
        });
        XDefend g = guard(t);
        g.decide(canaryReq());
        drain(g);
        clock[0] += 400_000;
        g.decide(canaryReq().ip("198.51.100.30"));
        clock[0] += 400_000;
        g.decide(canaryReq().ip("198.51.100.31")); // the second rotate is still in flight: no third
        gate.countDown();
        drain(g);
        assertEquals(2, n.get());
    }

    @Test
    void dedupePerIdentityAndPerMinuteCap() throws Exception {
        XDefend g = guard(fullTrap().maxPerMinute(1));
        g.decide(sameOrigin("/admin-old").ip("203.0.113.40"));
        g.decide(sameOrigin("/admin-old").ip("203.0.113.41")); // same identity: deduped
        g.decide(sameOrigin("/admin-old").ip("203.0.113.42").header("cookie", "sid=S2")); // over the cap: dropped
        drain(g);
        assertEquals(1, calls.stream().filter(c -> c.startsWith("evict:")).count());
        Map<?, ?> h = (Map<?, ?>) g.contain().get("hooks");
        assertTrue((Integer) h.get("dropped") >= 1);
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("cap (1 a minute)")));
    }

    @Test
    void identitiesReachEvictWholeOverlongIsRefusedAndTheKeyMatchesPython() throws Exception {
        assertEquals("7e3c41a3242b3af983b0c50c2e7ee07babc4cd5dc38622e2a158895907391417", Contain.identityKey(null, "u1"));
        assertEquals("47081fb2cc33ee39d2e078a239ad730c78a0c4af2135ac3d2a27a0a35b05a406", Contain.identityKey("s1", "u1"));
        assertEquals("ed72660a7af0a348eec46822faf690352de08a81b80de271b0588f68749de220", Contain.identityKey("sé", "ü"));
        String longSid = "a".repeat(4000);
        AtomicReference<String> got = new AtomicReference<>();
        XDefend g = guard(fullTrap().onEvict((id, ctx) -> got.set(id.sessionId())));
        g.decide(sameOrigin("/admin-old").header("cookie", "sid=" + longSid));
        drain(g);
        assertEquals(longSid, got.get(), "never cut short");
        got.set(null);
        // 2049 x U+00E9 = 4098 UTF-8 bytes (2049 chars): refused by BYTES
        g.decide(sameOrigin("/admin-old").ip("203.0.113.50").header("cookie", "sid=" + "é".repeat(2049)));
        drain(g);
        assertNull(got.get());
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("over 4096 bytes")));
    }

    @Test
    void aStalledHookNeverHoldsBackAnotherKindAndTheCapIsPerKind() throws Exception {
        Contain.liveMax = 1;
        CountDownLatch stall = new CountDownLatch(1);
        Trap t = fullTrap().onEvict((id, ctx) -> stall.await(3, TimeUnit.SECONDS));
        XDefend g = guard(t);
        g.decide(sameOrigin("/admin-old"));
        g.decide(sameOrigin("/admin-old").ip("203.0.113.60").header("cookie", "sid=S9")); // evict slot full: not started
        g.decide(canaryReq());
        long end = System.currentTimeMillis() + 2000;
        while (!calls.contains("rotate:stripe-live") && System.currentTimeMillis() < end) Thread.sleep(10);
        assertTrue(calls.contains("rotate:stripe-live"), "stalled evicts never block a rotate");
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("contain evict hooks still running")));
        stall.countDown();
        drain(g);
    }

    /** W11A-2 (AUTO-SEC-W11A item 1): hooks that never return must not stop containment for good; a late return never
     *  frees a slot twice */
    @Test
    void stalledHooksFreeTheirRunningSlotsAfter600s() throws Exception {
        Contain.liveMax = 1;
        final CountDownLatch[] gate = {new CountDownLatch(1)};
        List<String> ran = java.util.Collections.synchronizedList(new ArrayList<>());
        Trap t = fullTrap().onEvict((id, ctx) -> { ran.add(id.sessionId()); gate[0].await(5, TimeUnit.SECONDS); });
        XDefend g = guard(t);
        g.decide(sameOrigin("/admin-old").ip("203.0.113.70").header("cookie", "sid=A1"));
        g.decide(sameOrigin("/admin-old").ip("203.0.113.71").header("cookie", "sid=A2")); // the one slot is held: refused
        long end = System.currentTimeMillis() + 2000;
        while (ran.size() < 1 && System.currentTimeMillis() < end) Thread.sleep(10);
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("contain evict hooks still running")));
        clock[0] += 600_001;
        g.decide(sameOrigin("/admin-old").ip("203.0.113.72").header("cookie", "sid=A3"));
        end = System.currentTimeMillis() + 2000;
        while (ran.size() < 2 && System.currentTimeMillis() < end) Thread.sleep(10);
        assertEquals(2, ran.size(), "600 s later the stalled call's slot is freed: a new containment runs " + ran + errors);
        // W11A-3 (c): told once per start, with the count
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("1 contain evict hook call(s) have not returned after 600 s; their running slots are freed")));
        gate[0].countDown();
        drain(g);
        gate[0] = new CountDownLatch(1);
        g.decide(sameOrigin("/admin-old").ip("203.0.113.73").header("cookie", "sid=A4"));
        g.decide(sameOrigin("/admin-old").ip("203.0.113.74").header("cookie", "sid=A5"));
        end = System.currentTimeMillis() + 2000;
        while (ran.size() < 3 && System.currentTimeMillis() < end) Thread.sleep(10);
        Thread.sleep(100);
        assertEquals(3, ran.size(), "the late return freed nothing twice: one slot, one call " + ran);
        gate[0].countDown();
        drain(g);
    }

    /** W11A-3 (b) (AUTO-SEC-W11A item 9): a reclaimed slot's thread is still alive; at ALIVE_FACTOR x liveMax a hook is
     *  not started (reported) while the block for a NEW source still applies; late returns never decrement twice */
    @Test
    void aliveCeilingRefusesTheHookNotTheBlock() throws Exception {
        Contain.liveMax = 1;
        final CountDownLatch gate = new CountDownLatch(1);
        List<String> ran = java.util.Collections.synchronizedList(new ArrayList<>());
        Trap t = fullTrap().onIsolate((comp, ctx) -> { })
            .onEvict((id, ctx) -> { ran.add(id.sessionId()); try { gate.await(10, TimeUnit.SECONDS); } catch (InterruptedException e) { gate.await(10, TimeUnit.SECONDS); } })
            .hookTimeoutMs(300_000);
        XDefend g = guard(t);
        for (int r = 0; r < 4; r++) {
            g.decide(sameOrigin("/admin-old").ip("203.0.113." + (100 + r)).header("cookie", "sid=C" + r));
            clock[0] += 600_001;
        }
        long end = System.currentTimeMillis() + 3000;
        while (ran.size() < 4 && System.currentTimeMillis() < end) Thread.sleep(10);
        assertEquals(4, ran.size(), "4 stalled hooks, each slot reclaimed after 600 s " + ran + errors);
        // W11A-5 (c) (decision 11+12 (a)): the saturated state is visible in stats, per kind
        Map<?, ?> hs = (Map<?, ?>) g.contain().get("hooks");
        assertEquals(Map.of("evict", 4, "rotate", 0, "isolate", 0), hs.get("alive"));
        assertEquals(true, hs.get("saturated"));
        g.decide(sameOrigin("/admin-old").ip("203.0.113.120").header("cookie", "sid=OVER"));
        Thread.sleep(100);
        assertFalse(ran.contains("OVER"), "4 threads still alive: the hook is not started");
        assertEquals(1, errors.stream().filter(e -> e.getMessage().contains("4 contain evict hook calls still alive (stalled ones included); evict hook not started")).count(), "" + errors);
        assertEquals(403, g.decide(Info.of("GET", "/").ip("203.0.113.120")).respond().status(), "the block for that NEW source still applies");
        gate.countDown();
        drain(g);
        synchronized (g.contain) {
            assertEquals(0, (int) g.contain.alive.getOrDefault("evict", 0), "late returns decremented once each");
        }
        Map<?, ?> after = (Map<?, ?>) g.contain().get("hooks");
        assertEquals(Map.of("evict", 0, "rotate", 0, "isolate", 0), after.get("alive"), "the returns cleared alive");
        assertEquals(false, after.get("saturated"));
    }

    /** W11A-3 (d): without an injected now, slot age reads System.nanoTime (monotonic), never the wall clock */
    @Test
    void slotAgeIsMonotonicWithoutAnInjectedClock() {
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).contain(true).trap(fullTrap()).onError(errors::add));
        double mono = System.nanoTime() / 1e6, got = g.contain.slotNow.getAsDouble();
        assertTrue(Math.abs(got - mono) < 5_000, "slot clock " + got + " vs nanoTime ms " + mono);
    }

    @Test
    void aThreadStartFailureMarksFailedFreesDedupeAndRetries() throws Exception {
        Contain.threads = r -> { throw new OutOfMemoryError("unable to create native thread"); };
        XDefend g = guard(fullTrap());
        g.decide(canaryReq());
        Map<?, ?> h = (Map<?, ?>) g.contain().get("hooks");
        assertEquals(3, h.get("failed"));
        reset();
        g.decide(canaryReq().ip("198.51.100.70")); // same key, no clock move: dedupe was freed, rotating mark cleared
        drain(g);
        assertTrue(calls.contains("rotate:stripe-live"), calls.toString());
    }

    @Test
    void aHungRotateFreesItsKeyAfterTheTtlAndItsLateEndKeepsTheNewMark() throws Exception {
        AtomicInteger n = new AtomicInteger();
        CountDownLatch first = new CountDownLatch(1), second = new CountDownLatch(1);
        Trap t = fullTrap().hookTimeoutMs(100).onRotate((ref, ctx) -> {
            boolean one = n.incrementAndGet() == 1;
            long end = System.currentTimeMillis() + 5000;
            while ((one ? first : second).getCount() > 0 && System.currentTimeMillis() < end) {
                try {
                    Thread.sleep(10);
                } catch (InterruptedException e) {
                    // a hung hook that ignores interrupts
                }
            }
            throw new RuntimeException("rotate down");
        });
        XDefend g = guard(t);
        // a hook thread reads the clock when it starts (started(): the 300 s dedupe counts from the start). Under load
        // the first one started after the jump below, so the canary past the TTL fell inside the dedupe and never
        // rotated (CI flake, W13B-2). Every hook thread here starts 20 ms late, and the clock moves only once the
        // first rotate is running
        java.util.concurrent.ThreadFactory direct = Contain.threads;
        Contain.threads = r -> direct.newThread(() -> {
            try {
                Thread.sleep(20);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            r.run();
        });
        g.decide(canaryReq());
        long running = System.currentTimeMillis() + 5000;
        while (n.get() < 1 && System.currentTimeMillis() < running) Thread.sleep(5);
        assertEquals(1, n.get(), "the first rotate is running before the clock moves");
        clock[0] += 400_000;
        g.decide(canaryReq().ip("198.51.100.40")); // in flight, under the 600 s TTL: no second rotate
        Thread.sleep(50);
        assertEquals(1, n.get());
        clock[0] += 201_000;
        g.decide(canaryReq().ip("198.51.100.41")); // past the TTL: a new canary rotates again
        long until = System.currentTimeMillis() + 2000;
        while (n.get() < 2 && System.currentTimeMillis() < until) Thread.sleep(10);
        assertEquals(2, n.get());
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("still in flight after 600s")), errors.toString());
        first.countDown(); // the hung one ends late: it must not clear the second's mark
        Thread.sleep(100);
        clock[0] += 1_000;
        g.decide(canaryReq().ip("198.51.100.42"));
        Thread.sleep(50);
        assertEquals(2, n.get());
        second.countDown();
        drain(g);
    }

    @Test
    void aSlowRotateThatTimesOutKeepsItsOnceOnlyMark() throws Exception {
        AtomicInteger n = new AtomicInteger();
        Trap t = fullTrap().hookTimeoutMs(100).onRotate((ref, ctx) -> {
            n.incrementAndGet();
            long end = System.currentTimeMillis() + 400;
            while (System.currentTimeMillis() < end) {
                try {
                    Thread.sleep(20);
                } catch (InterruptedException e) {
                    // a hook that ignores interrupts
                }
            }
        });
        XDefend g = guard(t);
        g.decide(canaryReq());
        Thread.sleep(200);
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("still running after 100ms")));
        clock[0] += 400_000;
        g.decide(canaryReq().ip("198.51.100.80")); // still running: no second rotate
        drain(g);
        clock[0] += 400_000;
        g.decide(canaryReq().ip("198.51.100.81")); // it later succeeded: rotated for good
        drain(g);
        assertEquals(1, n.get());
    }

    @Test
    void honeyReadIsolatesAndEvictsAndANonRecordIsNull() throws Exception {
        XDefend g = guard(fullTrap().components(Map.of("h1", "rows")));
        assertNull(g.honeyRead("row-1", sameOrigin("/")));
        assertEquals("h1", g.honeyRead("row-77", sameOrigin("/rows/77?x=1")));
        drain(g);
        assertTrue(calls.contains("isolate:rows"));
        assertTrue(calls.contains("evict:S1:honey_record:/rows/77"));
        assertTrue(g.isBlocked("203.0.113.5"));
    }

    @Test
    void identifyGetsTheFrameworkRequest() throws Exception {
        Object native_ = new Object();
        AtomicReference<Object> seen = new AtomicReference<>();
        XDefend g = guard(fullTrap().identify(i -> { seen.set(i.request()); return Trap.Id.user("u"); }));
        g.decide(sameOrigin("/admin-old").request(native_));
        drain(g);
        assertSame(native_, seen.get());
    }

    // ---- tarpit ----

    @Test
    void tarpitFlagsOnlyTheRouteAndTheBlockedSource() {
        XDefend g = guard(fullTrap().tarpit(10, 4));
        assertTrue(g.decide(Info.of("GET", "/admin-old").ip("203.0.113.90")).tarpit());
        assertTrue(g.decide(Info.of("GET", "/").ip("203.0.113.90")).tarpit(), "an already-blocked source's 403");
        assertFalse(g.decide(canaryReq().ip("203.0.113.91")).tarpit(), "never a canary's 401");
        assertFalse(g.decide(Info.of("GET", "/").ip("203.0.113.92")).tarpit());
    }

    @Test
    void syncTarpitIsOneAtOnceUnlessTarpitSyncMaxIsSetAndMaxConcurrentNeverRaisesIt() throws Exception {
        XDefend g = guard(fullTrap().tarpitDelay(300));
        CountDownLatch in = new CountDownLatch(1);
        Thread a = new Thread(() -> { in.countDown(); g.tarpit("192.0.2.1"); });
        a.start();
        in.await();
        Thread.sleep(50);
        assertFalse(g.tarpit("192.0.2.2"), "a sync wait holds a container thread: cap 1 by default");
        a.join();
        XDefend big = guard(fullTrap().tarpit(300, 256));
        Thread c = new Thread(() -> big.tarpit("192.0.2.1"));
        c.start();
        Thread.sleep(50);
        assertFalse(big.tarpit("192.0.2.2"), "maxConcurrent sizes async waits only: the sync cap stays 1");
        CompletableFuture<Boolean> f = big.tarpitAsync("192.0.2.3");
        assertFalse(f.isDone(), "async waits are sized by maxConcurrent");
        f.cancel(true);
        c.join();
        XDefend g2 = guard(fullTrap().tarpit(300, 4).tarpitSyncMax(2));
        Thread b = new Thread(() -> g2.tarpit("192.0.2.1"));
        b.start();
        Thread.sleep(50);
        long t0 = System.nanoTime();
        assertTrue(g2.tarpit("192.0.2.2"), "tarpitSyncMax(2): two at once");
        assertTrue(System.nanoTime() - t0 >= 250_000_000L);
        b.join();
        assertEquals(8, ((Map<?, ?>) guard(fullTrap().tarpit(300, 256).tarpitSyncMax(100)).contain().get("tarpit")).get("maxSync"), "hard max 8");
        assertEquals(2, ((Map<?, ?>) guard(fullTrap().tarpit(300, 2).tarpitSyncMax(8)).contain().get("tarpit")).get("maxSync"), "never above maxConcurrent");
        assertEquals(1, ((Map<?, ?>) guard(fullTrap().tarpitSyncMax(Double.NaN)).contain().get("tarpit")).get("maxSync"));
    }

    @Test
    void oneWaitPerSourceKeyNotPerRawAddressAndCancelFreesTheSlot() throws Exception {
        XDefend g = guard(fullTrap().tarpit(2000, 8));
        CompletableFuture<Boolean> f1 = g.tarpitAsync("2001:db8:1:2::1");
        assertFalse(g.tarpitAsync("2001:db8:1:2::99").get(1, TimeUnit.SECONDS), "same /64: one wait");
        assertFalse(g.tarpitAsync("::ffff:192.0.2.7").isCompletedExceptionally());
        f1.cancel(true); // the client hung up
        Map<?, ?> tp = (Map<?, ?>) g.contain().get("tarpit");
        assertEquals(1, tp.get("active"), "only the IPv4 wait is left");
        CompletableFuture<Boolean> f3 = g.tarpitAsync("2001:db8:1:2::5");
        assertFalse(f3.isDone(), "the /64 is free again");
        f3.cancel(true);
    }

    @Test
    void noFreeSlotMeansNoWait() throws Exception {
        XDefend g = guard(fullTrap().tarpit(2000, 1));
        CompletableFuture<Boolean> f1 = g.tarpitAsync("192.0.2.10");
        assertFalse(g.tarpitAsync("192.0.2.11").get(1, TimeUnit.SECONDS));
        f1.cancel(true);
        XDefend zero = guard(fullTrap().tarpit(0, 1));
        assertFalse(zero.tarpit("192.0.2.12"));
        List<Boolean> r = new ArrayList<>();
        r.add(XDefend.create().tarpit("192.0.2.13"));
        assertEquals(List.of(false), r);
    }

    @Test
    void w11aAnEvictStillRunningIsNotStartedAgainAndAStaleHoldRearms() throws Exception {
        AtomicInteger n = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1);
        Trap t = fullTrap().isolateOnRoute(List.of()).onEvict((id, ctx) -> {
            n.incrementAndGet();
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                // a hook that ignores interrupts
            }
        });
        XDefend g = guard(t);
        g.decide(sameOrigin("/admin-old"));
        long until = System.currentTimeMillis() + 2000;
        while (n.get() < 1 && System.currentTimeMillis() < until) Thread.sleep(5);
        clock[0] += 400_000; // past dedupeSeconds (300), under the 600 s hold
        g.decide(sameOrigin("/admin-old").ip("203.0.113.6"));
        Thread.sleep(50);
        assertEquals(1, n.get(), "no second evict of the same identity while the first is still running");
        assertEquals(0, ((Map<?, ?>) g.contain().get("hooks")).get("rearmed"));
        clock[0] += 201_000;
        g.decide(sameOrigin("/admin-old").ip("203.0.113.7"));
        until = System.currentTimeMillis() + 2000;
        while (n.get() < 2 && System.currentTimeMillis() < until) Thread.sleep(5);
        assertEquals(2, n.get());
        assertEquals(1, ((Map<?, ?>) g.contain().get("hooks")).get("rearmed"));
        assertTrue(errors.stream().anyMatch(e -> e.getMessage().contains("contain evict") && e.getMessage().contains("still in flight after 600s")), errors.toString());
        release.countDown();
        drain(g);
    }

    @Test
    void w11aAHookThatEndsCancelsItsTimeoutAndATimeoutNeverRunsOnErrorOnTheTimerThread() throws Exception {
        java.util.concurrent.BlockingQueue<Runnable> q = Contain.timer().getQueue();
        int before = q.size();
        XDefend g = guard(fullTrap().hookTimeoutMs(600_000));
        g.decide(canaryReq());
        drain(g);
        Thread.sleep(20);
        assertEquals(before, q.size(), "the ended hook's timeout task left the shared timer queue");
        List<String> where = new CopyOnWriteArrayList<>();
        CountDownLatch release = new CountDownLatch(1);
        Trap t = fullTrap().hookTimeoutMs(100).onRotate((ref, ctx) -> {
            try {
                release.await(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                // interrupted at the timeout
            }
        });
        XDefend g2 = XDefend.create(new Options().mode(Mode.BLOCK).decoys(decoys()).contain(true).trap(t).now(() -> clock[0])
                .onError(e -> { if (e.getMessage() != null && e.getMessage().contains("still running after")) where.add(Thread.currentThread().getName()); }));
        g2.decide(canaryReq().ip("198.51.100.90"));
        long until = System.currentTimeMillis() + 3000;
        while (where.isEmpty() && System.currentTimeMillis() < until) Thread.sleep(10);
        release.countDown();
        drain(g2);
        assertEquals(1, where.size());
        assertNotEquals("xdefend-contain-timer", where.get(0), "a slow onError must not stall every hook timeout and tarpit wait");
        assertEquals(1, ((Map<?, ?>) g2.contain().get("hooks")).get("failed"), "a timed-out call is counted failed once");
    }
}
