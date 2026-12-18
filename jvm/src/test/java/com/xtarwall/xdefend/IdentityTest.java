package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

/**
 * The opt-in identity deny-list (default OFF) and {@link Identity#hashIdentity}, ported from
 * test/defend-identity.test.js (and the Go / Python ports). The guard does no crypto and never sees a raw identity:
 * identityOf returns opaque token(s), the deny-list holds opaque tokens, a match answers 403 in block mode / records
 * via the LOCAL onEvent sink in observe mode, it is never rate-limit-counted, and a throwing / hung identityOf fails
 * OPEN. The three Wave-1 review bugs are covered: the examined-count cap (buried token still caught), the fail-loud bad
 * list, and the capacity release (a timeout never leaks a worker slot forever).
 *
 * <p>Not 1:1 with the JS tests (enforced by Java's type system instead): "non-function onEvent/identityOf" and
 * "denyList is a string" are compile-time impossible here (onEvent is a {@code Consumer<Event>}, identityOf a
 * {@code Function<Info, List<String>>}, denyList an {@code Iterable<String>}).
 */
class IdentityTest {
    static final String SECRET = "s3cr3t-key";

    static String tok(String v) { return Identity.hashIdentity(SECRET, v); }

    static Info req(String ip) { return Info.of("GET", "/").header("user-agent", "ua/1").ip(ip); }

    static Info req(String ip, String url) { return Info.of("GET", url).header("user-agent", "ua/1").ip(ip); }

    @Test void defaultOffIdentityOfNeverCalled() {
        AtomicInteger calls = new AtomicInteger();
        java.util.function.Function<Info, List<String>> spy = i -> { calls.incrementAndGet(); return Arrays.asList("x"); };
        XDefend g1 = XDefend.create(new Options().mode(Mode.BLOCK).identityOf(spy));                                 // no denyList
        XDefend g2 = XDefend.create(new Options().mode(Mode.BLOCK).identityOf(spy).denyList(Collections.emptyList())); // empty denyList
        XDefend g3 = XDefend.create(new Options().mode(Mode.BLOCK).denyList(Arrays.asList("x")));                     // no identityOf
        assertNull(g1.decide(req("203.0.113.1")).respond());
        assertNull(g2.decide(req("203.0.113.2")).respond());
        assertNull(g3.decide(req("203.0.113.3")).respond());
        assertEquals(0, calls.get(), "identityOf is never called while the feature is off");
    }

    @Test void blockMode403ForDeniedTokenOthersPass() {
        String bad = tok("sess-leaked");
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).denyList(Arrays.asList(bad))
                .identityOf(info -> { String s = info.headers().get("x-sess"); return s == null ? null : Arrays.asList(tok(s)); }));
        Decision d1 = g.decide(Info.of("GET", "/").header("x-sess", "sess-leaked").ip("203.0.113.4"));
        assertEquals(403, d1.respond().status());
        assertEquals("identity.denied", d1.rule());
        assertNull(g.decide(Info.of("GET", "/").header("x-sess", "sess-ok").ip("203.0.113.5")).respond());
        assertNull(g.decide(Info.of("GET", "/").ip("203.0.113.6")).respond(), "an absent token passes");
    }

    @Test void observeModeLocalOnlyMinimalFieldsNoQuery() {
        String bad = tok("user-42");
        List<Event> events = Collections.synchronizedList(new ArrayList<>());
        XDefend g = XDefend.create(new Options().now(() -> 9000).onEvent(events::add)
                .denyList(Arrays.asList(bad)).identityOf(info -> Arrays.asList(bad)));
        Decision d = g.decide(Info.of("POST", "/account?token=QSSECRET").header("user-agent", "ua/9").ip("203.0.113.7"));
        assertNull(d.respond(), "observe mode never blocks");
        assertEquals(1, events.size());
        Event ev = events.get(0);
        assertEquals("identity_denied", ev.type());
        assertEquals("observed", ev.action());
        assertEquals("", ev.ruleId());
        assertEquals("", ev.ref());
        assertEquals("POST", ev.method());
        assertEquals("/account", ev.path(), "path carries no query string");
        assertEquals("203.0.113.7", ev.ip());
        assertEquals("ua/9", ev.userAgent());
        assertEquals(9000.0, ev.timestamp());
    }

    @Test void rawIdentityAndTokenNeverLeakIntoEvent() {
        String raw = "super-secret-session-id";
        String bad = tok(raw);
        List<Event> events = Collections.synchronizedList(new ArrayList<>());
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).onEvent(events::add)
                .denyList(Arrays.asList(bad)).identityOf(info -> Arrays.asList(bad)));
        g.decide(req("203.0.113.8", "/x"));
        StringBuilder blob = new StringBuilder();
        for (Event ev : events) blob.append(Js.jsonStringify(Js.fromJava(Feeds.toSiemEvent(ev), 0)));
        assertFalse(blob.toString().contains(raw), "the raw identity never leaks");
        assertFalse(blob.toString().contains(bad), "the opaque token never leaves the process");
    }

    @Test void throwingIdentityOfFailsOpen() {
        List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).onError(errs::add).denyList(Arrays.asList("anything"))
                .identityOf(info -> { throw new RuntimeException("boom"); }));
        Decision d1 = g.decide(req("203.0.113.10", "/.env"));
        assertEquals(403, d1.respond().status(), "the rule still fires (identity did not swallow it)");
        assertNotNull(d1.rule());
        assertNotEquals("identity.denied", d1.rule());
        assertNull(g.decide(req("203.0.113.11", "/")).respond(), "a benign request still passes");
        assertTrue(errs.size() >= 1, "onError was told about the throw");
    }

    @Test @Timeout(10) void hungIdentityOfBoundedFailsOpen() throws Exception {
        List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());
        java.util.concurrent.CountDownLatch forever = new java.util.concurrent.CountDownLatch(1);
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).identityTimeoutMs(20).onError(errs::add)
                .denyList(Arrays.asList("anything")).identityOf(info -> {
                    try { forever.await(); } catch (InterruptedException ignored) {}
                    return Arrays.asList("anything");
                }));
        Decision d = g.decide(req("203.0.113.60", "/"));
        assertNull(d.respond(), "a never-settling identityOf does not stall or block the request");
        assertTrue(errs.stream().anyMatch(e -> e.toString().toLowerCase().contains("timed out")), "onError told identityOf timed out");
        Decision d2 = g.decide(req("203.0.113.61", "/.env"));
        assertEquals(403, d2.respond().status(), "the ordinary rules still run while identity is bounded out");
        assertNotEquals("identity.denied", d2.rule());
        forever.countDown(); // let the leaked worker end so it releases its slot
    }

    @Test @Timeout(10) void slowDenyAfterTimeoutFailsOpen() {
        String bad = tok("buried-key");
        List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).identityTimeoutMs(10).onError(errs::add)
                .denyList(Arrays.asList(bad)).identityOf(info -> {
                    try { Thread.sleep(200); } catch (InterruptedException ignored) {}
                    return Arrays.asList(bad);
                }));
        Decision d = g.decide(req("203.0.113.62", "/"));
        assertNull(d.respond(), "the deny arrives too late; identity never flips the response shut");
        assertTrue(errs.stream().anyMatch(e -> e.toString().toLowerCase().contains("timed out")));
    }

    @Test void buriedTokenPastIndex32StillCaught() {
        String bad = tok("buried-key");
        List<String> bulk = new ArrayList<>();
        for (int i = 0; i < 40; i++) bulk.add(tok("noise-" + i)); // 40 junk tokens before the real one
        bulk.add(bad);                                            // the deny-listed token at index 40 (> 32)
        for (int i = 0; i < 60; i++) bulk.add(tok("more-" + i));  // and more after it (~101 total)
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).denyList(Arrays.asList(bad)).identityOf(info -> bulk));
        assertEquals(403, g.decide(req("203.0.113.70")).respond().status(), "caught regardless of position up to the scan cap");
    }

    @Test void badDenyListThrowsAbsentOrEmptyDoesNot() {
        assertThrows(IllegalArgumentException.class, () -> XDefend.create(new Options().denyList(Arrays.asList(""))));
        assertThrows(IllegalArgumentException.class, () -> XDefend.create(new Options().denyList(Arrays.asList(null, null))));
        // the legitimate default-OFF states do NOT throw
        XDefend.create(new Options());
        XDefend.create(new Options().denyList(Collections.emptyList()));
        XDefend.create(new Options().denyList(new java.util.HashSet<>()));
        XDefend.create(new Options().denyList(Arrays.asList("ok")).identityOf(info -> null));
    }

    @Test void identityDenyNeverRateLimitCountedNeverBlocksIp() {
        String bad = tok("spammer");
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).rateLimit(2.0, 60.0, 60.0)
                .denyList(Arrays.asList(bad)).identityOf(info -> "bad".equals(info.headers().get("x-id")) ? Arrays.asList(bad) : null));
        for (int i = 0; i < 5; i++) {
            Decision d = g.decide(Info.of("GET", "/").header("x-id", "bad").ip("203.0.113.20"));
            assertEquals(403, d.respond().status(), "always 403 from identity, never 429");
        }
        Map<String, Number> s = g.sources();
        assertEquals(0, s.get("counting").intValue(), "no rate-limit counting entries");
        assertEquals(0, s.get("held").intValue(), "no holds");
        assertEquals(0, s.get("blocked").intValue(), "no blockIp lockouts");
        assertFalse(g.isBlocked("203.0.113.20"));
        assertNull(g.decide(Info.of("GET", "/").ip("203.0.113.20")).respond(), "a benign request from the same IP still passes");
    }

    @Test void identityOfReceivesInfoNotRawReq() {
        final Info[] seen = new Info[1];
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).denyList(Arrays.asList("z")).identityOf(info -> { seen[0] = info; return null; }));
        g.decide(Info.of("DELETE", "/a/b?q=1").header("user-agent", "ua/x").ip("203.0.113.30"));
        assertEquals("DELETE", seen[0].method());
        assertEquals("/a/b?q=1", seen[0].url());
        assertEquals("ua/x", seen[0].headers().get("user-agent"));
    }

    @Test void severalTokensAnyOneBlocks() {
        String badKey = tok("revoked-key");
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).denyList(Arrays.asList(badKey))
                .identityOf(info -> Arrays.asList(tok("ok"), tok("ok2"), badKey)));
        assertEquals(403, g.decide(req("203.0.113.40")).respond().status());
    }

    @Test @Timeout(30) void timeoutsReleaseWorkerSlotsNoFailOpenForever() {
        // Wave-1 bug: a bounded worker/executor whose timeout did not release its slot would, after enough timeouts,
        // leak every slot and fail open forever. Here each slow identityOf times out but its worker completes and
        // releases; after more timeouts than there are slots, a FAST deny-listed token must still be caught (403).
        String bad = tok("fast-bad");
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).identityTimeoutMs(5).denyList(Arrays.asList(bad))
                .identityOf(info -> {
                    if ("slow".equals(info.headers().get("x-kind"))) {
                        try { Thread.sleep(20); } catch (InterruptedException ignored) {}
                        return Arrays.asList(tok("not-" + System.nanoTime()));
                    }
                    return Arrays.asList(bad);
                }));
        for (int i = 0; i < XDefend.IDENTITY_THREAD_SLOTS + 5; i++) {
            g.decide(Info.of("GET", "/").header("x-kind", "slow").ip("203.0.113.90"));
            try { Thread.sleep(30); } catch (InterruptedException ignored) {} // let the timed-out worker finish + release
        }
        Decision fast = g.decide(Info.of("GET", "/").header("x-kind", "fast").ip("203.0.113.91"));
        assertEquals(403, fast.respond().status(), "a fast deny still blocks: timeouts released their worker slots");
    }

    @Test void asyncResolvedDenyBlocks() {
        // the JS "async identityOf" case maps to a synchronous identityOf in the JVM (like Go): a token the operator
        // computes and returns blocks when it is on the list.
        String bad = tok("async-user");
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).denyList(Arrays.asList(bad))
                .identityOf(info -> Arrays.asList(Identity.hashIdentity(SECRET, "async-user"))));
        assertEquals(403, g.decide(req("203.0.113.9")).respond().status());
    }

    @Test void hashIdentityVectorStableDiffersBySecretRejectsEmpties() {
        String a = Identity.hashIdentity(SECRET, "alice@example.com");
        assertEquals(a, Identity.hashIdentity(SECRET, "alice@example.com"), "stable for the same inputs");
        assertEquals("9886476f7e4e106c09fa5d339a94efdd3af6542fcb076e9162aea69549cf771e", a, "matches node:crypto byte for byte");
        assertNotEquals(a, Identity.hashIdentity("different-secret", "alice@example.com"), "differs by secret");
        assertEquals(64, a.length(), "sha-256 hex is 64 chars");
        assertThrows(IllegalArgumentException.class, () -> Identity.hashIdentity("", "x"));
        assertThrows(IllegalArgumentException.class, () -> Identity.hashIdentity(SECRET, ""));
        assertThrows(IllegalArgumentException.class, () -> Identity.hashIdentity(null, "x"));
    }
}
