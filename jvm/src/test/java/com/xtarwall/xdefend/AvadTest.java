package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import org.junit.jupiter.api.Test;

/**
 * AVAD 0.2 (open agent-defence spec) level 1 in the JVM port: conformance/avad-cases.json (generated from avad.js)
 * replayed whole, and the spec's section 8 L1 buyer test through the real guard. Plus the PR #100 review findings as
 * requirements: path parameters never reach the wire, and a throwing eventIdentity never breaks the guard.
 */
class AvadTest {
    static final List<String> ORDER = Arrays.asList("spec", "id", "time", "signal", "class", "identity", "decoy", "http", "source");
    static final String HEX = "a".repeat(64);

    /** a parsed JSON value as plain Java: Map (insertion order), List, String, Long (integral) / Double, Boolean, null */
    static Object plain(Object v) {
        if (v == null || v == Js.NULL) return null;
        if (v instanceof Js.JsObject) {
            Js.JsObject o = (Js.JsObject) v;
            Map<String, Object> m = new LinkedHashMap<>();
            for (int i = 0; i < o.keys.size(); i++) m.put(o.keys.get(i), plain(o.vals.get(i)));
            return m;
        }
        if (v instanceof List) {
            List<Object> l = new ArrayList<>();
            for (Object x : (List<?>) v) l.add(plain(x));
            return l;
        }
        return v;
    }

    /** integral numbers as Long (the mapper writes asn as a Long) */
    static Object longs(Object v) {
        if (v instanceof Map) {
            Map<String, Object> m = new LinkedHashMap<>();
            ((Map<?, ?>) v).forEach((k, x) -> m.put((String) k, longs(x)));
            return m;
        }
        if (v instanceof Double && (Double) v == Math.rint((Double) v)) return ((Double) v).longValue();
        return v;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> cases() throws Exception {
        return (Map<String, Object>) plain(Js.jsonParse(new String(Files.readAllBytes(Paths.get("..", "conformance", "avad-cases.json")), StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> m(Object v) { return (Map<String, Object>) v; }

    static Map<String, Object> map(Map<String, Object> ev, Map<String, Object> opts) {
        Object id = opts == null ? null : opts.get("id");
        boolean has = opts != null && opts.containsKey("identity");
        return Avad.toAvad(ev, id instanceof String ? (String) id : null, has, has ? m(opts.get("identity")) : null);
    }

    @Test void everyVectorMapsToTheSameEventKeyOrderIncluded() throws Exception {
        Map<String, Object> events = m(cases().get("events"));
        assertTrue(events.size() >= 30);
        events.forEach((name, c) -> {
            Map<String, Object> got = map(m(m(c).get("ev")), m(m(c).get("opts")));
            assertEquals(longs(m(c).get("avad")), got, name);
            List<String> keys = new ArrayList<>(got.keySet());
            List<String> want = new ArrayList<>(ORDER);
            want.retainAll(keys);
            assertEquals(want, keys, name);
        });
    }

    @Test @SuppressWarnings("unchecked")
    void inertIdentityHelperRandomIdAndSpec() throws Exception {
        Map<String, Object> c = cases();
        for (Object o : (List<Object>) c.get("inert")) {
            Map<String, Object> v = m(o);
            assertEquals(v.get("out"), Avad.inert((String) v.get("input"), ((Double) v.get("cap")).intValue()), String.valueOf(v.get("input")));
        }
        Map<String, Object> i = m(c.get("identity"));
        AvadIdentity a = Identity.avadIdentity((String) i.get("kind"), (String) i.get("value"), (String) i.get("secret"), (String) i.get("keyId"));
        Map<String, Object> out = m(i.get("out"));
        assertEquals(out.get("kind"), a.kind());
        assertEquals(out.get("hash"), a.hash());
        assertEquals(out.get("hash_key_id"), a.hashKeyId());
        Map<String, Object> r = m(c.get("randomId"));
        Map<String, Object> x = map(m(r.get("ev")), m(r.get("opts"))), y = map(m(r.get("ev")), m(r.get("opts")));
        assertTrue(((String) x.get("id")).matches((String) r.get("idPattern")));
        assertNotEquals(x.get("id"), y.get("id"));
        assertEquals(c.get("spec"), Avad.SPEC);
        assertEquals(longs(c.get("caps")).toString(), Avad.CAPS.toString());
        assertEquals("ab", Avad.inert("a\ud800b", 8), "a lone surrogate is dropped");
    }

    static XDefend guard(List<Event> events, List<Throwable> errors, Function<Info, AvadIdentity> hook) {
        DecoyGuard decoys = DecoyGuard.builder().route("d-route", "/admin/backup.zip")
                .canary("d-canary", DecoyGuard.canarySha256("sk_live_CANARYSECRET123456")).build();
        Options o = new Options().decoys(decoys).hints(false).now(() -> 1766800000000.0).onEvent(events::add).onError(errors::add);
        if (hook != null) o.eventIdentity(hook);
        return XDefend.create(o);
    }

    @Test void l1BuyerTestTwoEventsKeyedHashNoSecret() {
        String canary = "sk_live_CANARYSECRET123456", secret = "org-hmac-secret", session = "sess_ALICE_RAW_TOKEN";
        List<Event> events = new ArrayList<>();
        XDefend g = guard(events, new ArrayList<>(), info -> Identity.avadIdentity("session", info.headers().get("x-session"), secret, "k2026-12"));
        Decision d1 = g.decide(Info.of("GET", "/admin/backup.zip?token=QSSECRET").header("user-agent", "agent/1").header("x-session", session)
                .header("cookie", "sid=COOKIESECRET").ip("203.0.113.50"));
        Decision d2 = g.decide(Info.of("POST", "/api/charge").header("user-agent", "agent/1").header("x-session", session)
                .header("authorization", "Bearer " + canary).ip("203.0.113.51").body("{\"card\":\"BODYSECRET\"}"));
        assertEquals(404, d1.respond().status());
        assertEquals(401, d2.respond().status());
        assertEquals(2, events.size());
        assertEquals("route", events.get(0).decoyKind());
        assertEquals("canary", events.get(1).decoyKind());
        String[] signals = {"decoy.route_touched", "decoy.canary_used"};
        String[] ids = {"d-route", "d-canary"};
        for (int i = 0; i < 2; i++) {
            Map<String, Object> a = Avad.toAvad(events.get(i));
            assertEquals(signals[i], a.get("signal"));
            assertEquals(ids[i], m(a.get("decoy")).get("id"));
            assertEquals("avad/0.2", a.get("spec"));
            assertEquals("near_certain", a.get("class"));
            assertEquals("2025-12-27T01:46:40.000Z", a.get("time"));
            Map<String, Object> want = new LinkedHashMap<>();
            want.put("kind", "session"); want.put("hash", Identity.hashIdentity(secret, session)); want.put("hash_key_id", "k2026-12");
            assertEquals(want, a.get("identity"));
            String wire = a.toString();
            for (String s : new String[] {canary, secret, session, "QSSECRET", "COOKIESECRET", "BODYSECRET", "token=", "sid="}) {
                assertFalse(wire.contains(s), s + " in " + wire);
            }
        }
    }

    @Test void pathParametersNeverReachTheWireThroughTheRealGuard() {
        List<Event> events = new ArrayList<>();
        XDefend g = guard(events, new ArrayList<>(), null);
        String[] urls = {"/x/../etc/passwd;jsessionid=SECRET4", "/x/../etc/passwd%3Btoken=SECRET2", "/a;token=x%2FSECRET3/../../etc/passwd",
            "/a%3btoken=SECRET5/../../etc/passwd"};
        for (int i = 0; i < urls.length; i++) g.decide(Info.of("GET", urls[i]).header("user-agent", "a").ip("198.51.100." + (i + 1)));
        assertEquals(urls.length, events.size());
        assertEquals("/x/../etc/passwd", events.get(0).reportPath());
        assertEquals("/a/../../etc/passwd", events.get(2).reportPath(), "an encoded slash inside a parameter is cut before decoding");
        for (Event e : events) {
            String wire = Avad.toAvad(e).toString();
            assertFalse(wire.matches("(?is).*(SECRET|;|%3b|jsessionid|token).*"), wire);
        }
        events.clear();
        g.decide(Info.of("GET", "/.env").ip("198.51.100.99"));
        assertEquals("", events.get(0).reportPath(), "no reportPath without a path parameter");
    }

    static Object[] run(Function<Info, AvadIdentity> hook) {
        List<Event> events = new ArrayList<>();
        List<Throwable> errors = new ArrayList<>();
        XDefend g = guard(events, errors, hook);
        Decision d = g.decide(Info.of("GET", "/admin/backup.zip").ip("192.0.2." + (1 + (int) (Math.random() * 250))));
        assertEquals(404, d.respond().status(), "the decoy answer never changes");
        assertEquals(1, events.size(), "the event is still delivered");
        return new Object[] {events.get(0), errors};
    }

    @Test void eventIdentityOffByDefaultAndBadAnswersDroppedWithOneOnError() {
        Object[] r = run(null);
        assertNull(((Event) r[0]).identity());
        assertTrue(((List<?>) r[1]).isEmpty());
        Map<String, Function<Info, AvadIdentity>> hooks = new LinkedHashMap<>();
        hooks.put("throws", info -> { throw new IllegalStateException("boom"); });
        hooks.put("error", info -> { throw new AssertionError("boom"); });
        hooks.put("raw id", info -> new AvadIdentity("user", "alice@example.com", "k"));
        hooks.put("upper hex", info -> new AvadIdentity("u", "A".repeat(64), "k"));
        hooks.put("no key id", info -> new AvadIdentity("u", HEX, ""));
        hooks.put("null kind", info -> new AvadIdentity(null, HEX, "k"));
        hooks.forEach((name, hook) -> {
            Object[] x = run(hook);
            assertNull(((Event) x[0]).identity(), name);
            assertEquals(1, ((List<?>) x[1]).size(), name + ": onError told once");
        });
        r = run(info -> null);
        assertNull(((Event) r[0]).identity());
        assertTrue(((List<?>) r[1]).isEmpty(), "null is 'no identity', not an error");
        r = run(info -> new AvadIdentity("u", HEX, "k"));
        assertEquals(new AvadIdentity("u", HEX, "k"), ((Event) r[0]).identity());
    }
}
