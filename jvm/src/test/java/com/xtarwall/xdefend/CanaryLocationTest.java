package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Canary locations (docs/CANARY-LOCATIONS.md): conformance/canary-location-cases.json (generated from client.js,
 *  guard.js and avad.js) replayed whole through the real decoy guard and guard, plus the mint helper's rules. */
class CanaryLocationTest {
    /** the capabilities this port advertises for this file; a file requiring one it does not is not replayed */
    static final List<String> CAPS = Collections.singletonList("canaryLocation");

    @SuppressWarnings("unchecked")
    static Map<String, Object> cases() throws Exception {
        return (Map<String, Object>) AvadTest.plain(Js.jsonParse(new String(Files.readAllBytes(Paths.get("..", "conformance", "canary-location-cases.json")), StandardCharsets.UTF_8)));
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> m(Object v) { return (Map<String, Object>) v; }

    @SuppressWarnings("unchecked")
    static List<Object> l(Object v) { return (List<Object>) v; }

    /** every number as a Double, so Long / Double from the parser and the mapper compare equal (maps: order-insensitive) */
    static Object num(Object v) {
        if (v instanceof Map) {
            Map<String, Object> o = new LinkedHashMap<>();
            ((Map<?, ?>) v).forEach((k, x) -> o.put((String) k, num(x)));
            return o;
        }
        if (v instanceof List) {
            List<Object> o = new ArrayList<>();
            for (Object x : (List<?>) v) o.add(num(x));
            return o;
        }
        return v instanceof Number ? (Object) ((Number) v).doubleValue() : v;
    }

    /** the decoy guard from a vector's canaries (+ routes). A location that is not a String or null (the number-location
     *  case) cannot even reach the typed {@code canary(String, String, String)}: that counts as refused, never skipped. */
    static DecoyGuard decoys(Map<String, Object> c) {
        DecoyGuard.Builder b = DecoyGuard.builder();
        for (Object o : l(c.get("canaries"))) {
            Map<String, Object> k = m(o);
            Object loc = k.get("location");
            if (loc != null && !(loc instanceof String)) throw new IllegalArgumentException("location " + loc + " does not decode into a String");
            b.canary((String) k.get("decoyId"), (String) k.get("sha256"), (String) loc);
        }
        if (c.get("routes") != null) for (Object o : l(c.get("routes"))) b.route((String) m(o).get("decoyId"), (String) m(o).get("path"));
        return b.build();
    }

    /** an Event in the JavaScript event's JSON naming (absent = key left out; ruleId stays null, as guard.js has it) */
    static Map<String, Object> eventJson(Event e) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("type", e.type());
        o.put("action", e.action());
        o.put("ruleId", e.hasRuleId() ? e.ruleId() : null);
        if (e.hasRef()) o.put("ref", e.ref());
        if (!e.decoyKind().isEmpty()) o.put("decoyKind", e.decoyKind());
        o.put("method", e.method());
        o.put("path", e.path());
        if (e.hasIp()) o.put("ip", e.ip());
        if (!e.country().isEmpty()) o.put("country", e.country());
        o.put("userAgent", e.userAgent());
        o.put("timestamp", e.timestamp());
        if (!e.decoyLocation().isEmpty()) o.put("decoyLocation", e.decoyLocation());
        return o;
    }

    static Map<String, Object> hitJson(DecoyGuard.Hit h) {
        Map<String, Object> o = new LinkedHashMap<>();
        o.put("decoyId", h.decoyId);
        o.put("kind", h.kind);
        if (h.basic) o.put("basic", true);
        if (h.location != null) o.put("location", h.location);
        return o;
    }

    static Info info(Map<String, Object> r) {
        Info i = Info.of((String) r.get("method"), (String) r.get("url")).ip((String) r.get("ip"));
        m(r.get("headers")).forEach((k, v) -> i.header(k, (String) v));
        return i;
    }

    @Test void vectorsReplayWhole() throws Exception {
        Map<String, Object> c = cases();
        for (Object r : l(c.get("requires"))) assertTrue(CAPS.contains(r), "this port must advertise " + r);
        // the three copies of the list (decoy guard, AVAD mapper, vectors) agree
        assertEquals(c.get("locations"), DecoyGuard.CANARY_LOCATIONS);
        assertEquals(c.get("locations"), Avad.PLACEMENTS);

        List<Object> config = l(c.get("config"));
        assertTrue(config.size() >= 10);
        for (Object o : config) {
            Map<String, Object> k = m(o);
            String id = (String) k.get("id");
            if (Boolean.TRUE.equals(k.get("refused"))) {
                IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> decoys(k), id);
                assertTrue(e.getMessage().contains("does not decode") || e.getMessage().contains("env_file, client_bundle")
                        || e.getMessage().contains("two different locations"), id + ": " + e.getMessage());
            } else {
                decoys(k);
            }
        }

        List<Object> hits = l(c.get("hits"));
        assertTrue(hits.size() >= 14);
        for (Object o : hits) {
            Map<String, Object> h = m(o);
            String id = (String) h.get("id");
            DecoyGuard.Hit got = decoys(h).inspect(info(m(h.get("request"))));
            if (h.get("inspect") == null) assertNull(got, id);
            else assertEquals(num(h.get("inspect")), num(hitJson(got)), id + ": inspect");
            List<Event> events = new ArrayList<>();
            XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).hints(false).decoys(decoys(h)).now(() -> 1766800000000.0).onEvent(events::add));
            Decision d = g.decide(info(m(h.get("request"))));
            if (h.get("respond") == null) assertNull(d.respond(), id + ": respond");
            else {
                assertEquals(((Number) m(h.get("respond")).get("status")).intValue(), d.respond().status(), id);
                assertEquals(m(h.get("respond")).get("text"), d.respond().text(), id);
            }
            List<Event> decoyEvents = new ArrayList<>();
            for (Event e : events) if (e.type().equals("decoy_hit")) decoyEvents.add(e);
            if (h.get("event") == null) {
                assertTrue(decoyEvents.isEmpty(), id);
                assertNull(h.get("avad"), id);
                continue;
            }
            assertEquals(1, decoyEvents.size(), id);
            Event e = decoyEvents.get(0);
            assertEquals(num(h.get("event")), num(eventJson(e)), id + ": event");
            Map<String, Object> want = m(h.get("avad"));
            assertEquals(num(want), num(Avad.toAvad(e, (String) want.get("id"))), id + ": avad");
        }

        Map<String, Object> mapper = m(c.get("mapper"));
        assertTrue(mapper.size() >= 6);
        // the JS-shaped mapper takes the event as it is: a non-string decoyLocation (7) reaches it and is dropped
        mapper.forEach((name, v) -> assertEquals(num(m(v).get("avad")), num(AvadTest.map(m(m(v).get("ev")), m(m(v).get("opts")))), name));
    }

    static String mintErr(List<String> locs, String prefix) {
        return assertThrows(IllegalArgumentException.class, () -> DecoyGuard.mintCanaries(locs, prefix)).getMessage();
    }

    @Test void mintCanariesRules() {
        DecoyGuard.Minted mm = DecoyGuard.mintCanaries(Arrays.asList("env_file", "client_bundle", "log_line"), "acme_svc_", "acme-", 32);
        assertEquals(3, mm.plant.size());
        for (int i = 0; i < 3; i++) {
            DecoyGuard.PlantedCanary p = mm.plant.get(i);
            DecoyGuard.MintedCanary k = mm.canaries.get(i);
            assertEquals("acme-" + p.location, p.decoyId);
            assertEquals(p.decoyId, k.decoyId);
            assertEquals(p.location, k.location);
            assertEquals(DecoyGuard.canarySha256(p.value), k.sha256);
            assertTrue(p.value.matches("acme_svc_[0-9A-Za-z]{32}"), p.value);
        }
        assertNotEquals(mm.plant.get(0).value, mm.plant.get(1).value);
        assertEquals("canary-db_row", DecoyGuard.mintCanaries(Collections.singletonList("db_row"), "intk_").canaries.get(0).decoyId);
        for (int len : new int[] {15, 129, 0, -1}) {
            String msg = assertThrows(IllegalArgumentException.class, () -> DecoyGuard.mintCanaries(Collections.singletonList("db_row"), "intk_", null, len)).getMessage();
            assertTrue(msg.contains("length"), msg);
        }
        assertEquals("intk_".length() + 16, DecoyGuard.mintCanaries(Collections.singletonList("db_row"), "intk_", null, 16).plant.get(0).value.length());
        assertEquals("intk_".length() + 128, DecoyGuard.mintCanaries(Collections.singletonList("db_row"), "intk_", null, 128).plant.get(0).value.length());
        // the minted canaries build a guard whose hit names the location
        DecoyGuard d = DecoyGuard.builder().canaries(mm.canaries).build();
        assertEquals("log_line", d.inspect(Info.of("GET", "/").header("authorization", "Bearer " + mm.plant.get(2).value).ip("198.51.100.9")).location);

        assertTrue(mintErr(Collections.emptyList(), "acme_").contains("non-empty"));
        assertTrue(mintErr(Collections.singletonList("desktop"), "acme_").contains("not one of"));
        assertTrue(mintErr(Collections.singletonList("ENV_FILE"), "acme_").contains("not one of"));
        assertTrue(mintErr(Arrays.asList("env_file", "env_file"), "acme_").contains("listed twice"));
        for (String bad : new String[] {null, "", "a", "1abc", "_abc", "abc\nsk_live_", "abc\n", "abc def", "abcdefghijklmnopq", "ab.c", "abéc"}) {
            assertTrue(mintErr(Collections.singletonList("env_file"), bad).contains("prefix is required"), String.valueOf(bad));
        }
        for (String vendor : new String[] {"sk_live_x", "SK_LIVE_x", "AKIAxyz", "ghp_abc", "xoxb-1", "sk-ant-x", "sk-x", "hf_abc", "AIzaSy"}) {
            assertTrue(mintErr(Collections.singletonList("env_file"), vendor).contains("real vendor key"), vendor);
        }
        DecoyGuard.mintCanaries(Collections.singletonList("env_file"), "ab");
        DecoyGuard.mintCanaries(Collections.singletonList("env_file"), "abcdefghijklmnop");
    }

    @Test void noLocationAndNoInjection() {
        String v = "ck_live_unit_canary_value_1", sha = DecoyGuard.canarySha256(v);
        // the same sha256 with the same location twice is fine; none vs env_file, or two locations, is refused
        DecoyGuard.builder().canary("a", sha, "env_file").canary("b", sha.toUpperCase(), "env_file").build();
        assertThrows(IllegalArgumentException.class, () -> DecoyGuard.builder().canary("a", sha).canary("b", sha, "env_file").build());
        assertThrows(IllegalArgumentException.class, () -> DecoyGuard.builder().canary("a", sha, "db_row").canary("b", sha, "env_file").build());
        for (String bad : new String[] {"", "ENV_FILE", "desktop", "env_file‮", " env_file"}) {
            String msg = assertThrows(IllegalArgumentException.class, () -> DecoyGuard.builder().canary("c", sha, bad).build()).getMessage();
            assertTrue(msg.contains("env_file, client_bundle, html_comment"), msg);
        }
        java.util.function.BiFunction<String, String, Event> run = (loc, url) -> {
            List<Event> evs = new ArrayList<>();
            XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).hints(false).now(() -> 1.0).onEvent(evs::add)
                    .decoys(DecoyGuard.builder().route("r", "/old").canary("c", sha, loc).build()));
            g.decide(Info.of("GET", url).header("authorization", "Bearer " + v).ip("198.51.100.8"));
            return evs.get(0);
        };
        // no location: no location key anywhere (event, AVAD)
        Event e = run.apply(null, "/");
        assertEquals("", e.decoyLocation());
        String a = Js.jsonStringify(Avad.toAvad(e, null));
        assertFalse(a.contains("placement") || a.contains("ocation"), a);
        // a decoy route is never located, even with a located canary in the same request
        e = run.apply("env_file", "/old");
        assertEquals("route", e.decoyKind());
        assertEquals("", e.decoyLocation());
        assertFalse(Js.jsonStringify(Avad.toAvad(e, null)).contains("placement"));
        e = run.apply("env_file", "/");
        assertEquals("env_file", e.decoyLocation());
        // Options.decoys takes only the final DecoyGuard (no custom decoys object), whose Hit constructor is package-private,
        // and the guard checks the location against the list again. A hand-built event with free text: dropped.
        for (Object bad : new Object[] {"env_file‮", "ENV_FILE", "", "desktop\"}", 7, true}) {
            Map<String, Object> ev = new LinkedHashMap<>();
            ev.put("type", "decoy_hit"); ev.put("action", "blocked"); ev.put("ref", "c"); ev.put("decoyKind", "canary");
            ev.put("decoyLocation", bad); ev.put("method", "GET"); ev.put("path", "/"); ev.put("timestamp", 1.0);
            assertFalse(Js.jsonStringify(Avad.toAvad(ev, null, false, null)).contains("placement"), String.valueOf(bad));
        }
    }

    /** conformance/decoy-presented-cases.json guard[] (DP-001..010): a decoy guard with defaults.canaries and the case's
     *  credentialHeaders inspects a GET /app with the case's headers; the hit's decoyId / header / scheme (client.js
     *  inspect(): the strongest match, a tie keeps credentialHeaders order) or no hit. */
    @Test void decoyPresentedGuardVectors() throws Exception {
        Map<String, Object> c = m(AvadTest.plain(Js.jsonParse(new String(Files.readAllBytes(Paths.get("..", "conformance", "decoy-presented-cases.json")), StandardCharsets.UTF_8))));
        List<Object> guard = l(c.get("guard"));
        assertEquals(10, guard.size());
        for (Object o : guard) {
            Map<String, Object> g = m(o);
            String id = (String) g.get("id");
            DecoyGuard.Builder b = DecoyGuard.builder();
            for (Object k : l(m(c.get("defaults")).get("canaries"))) b.canary((String) m(k).get("decoyId"), (String) m(k).get("sha256"));
            if (g.get("credentialHeaders") != null) {
                List<String> names = new ArrayList<>();
                for (Object n : l(g.get("credentialHeaders"))) names.add((String) n);
                b.credentialHeaders(names);
            }
            Info info = Info.of("GET", "/app");
            m(g.get("headers")).forEach((k, v) -> info.header(k, (String) v));
            DecoyGuard.Hit hit = b.build().inspect(info);
            if (g.get("hit") == null) {
                assertNull(hit, id);
                continue;
            }
            Map<String, Object> want = m(g.get("hit"));
            assertTrue(hit != null, id + ": no hit");
            assertEquals("canary", hit.kind, id);
            assertEquals(want.get("decoyId"), hit.decoyId, id + ": decoyId");
            assertEquals(want.get("header"), hit.header, id + ": header");
            assertEquals(want.get("scheme"), hit.scheme, id + ": scheme");
            assertEquals("basic".equals(want.get("scheme")), hit.basic, id + ": basic");
        }
        // a route hit carries no header or scheme
        DecoyGuard.Hit r = DecoyGuard.builder().route("r", "/admin-old").build().inspect(Info.of("GET", "/admin-old"));
        assertEquals("route", r.kind);
        assertNull(r.header);
        assertNull(r.scheme);
    }

    /** the live guard puts the request verdict on its decoy_hit event (DecoyReporter.trip(Event) sends it): a canary hit
     *  carries the header + scheme that presented it, every decoy hit the known Sec-Fetch-Site / Sec-Fetch-Mode values;
     *  a route hit and a honey read carry no presented header; an unknown Fetch-Metadata value never reaches the event. */
    @Test void decoyHitEventCarriesRequestVerdict() {
        List<Event> events = new ArrayList<>();
        XDefend g = XDefend.create(new Options().hints(false).mode(Mode.BLOCK)
                .decoys(DecoyGuard.builder().route("r", "/admin-old").canary("k", DecoyGuard.canarySha256("ck_dp_alpha_conformance_7Qx")).record("h", "row-7").build())
                .onEvent(e -> { if ("decoy_hit".equals(e.type())) events.add(e); }));
        g.decide(Info.of("GET", "/app").ip("203.0.113.1").header("authorization", "Bearer ck_dp_alpha_conformance_7Qx")
                .header("Sec-Fetch-Site", " Cross-Site ").header("sec-fetch-mode", "evil"));
        g.decide(Info.of("GET", "/admin-old").ip("203.0.113.2").header("sec-fetch-site", "none").header("sec-fetch-mode", "NAVIGATE"));
        g.honeyRead("row-7", Info.of("GET", "/rows").ip("203.0.113.3"));
        assertEquals(3, events.size(), events.toString());
        Event canary = events.get(0), route = events.get(1), honey = events.get(2);
        assertEquals("k", canary.ref());
        assertEquals("cross-site", canary.fetchSite());
        assertEquals("", canary.fetchMode());
        assertEquals("authorization", canary.presentedHeader());
        assertEquals("bearer", canary.presentedScheme());
        assertEquals("none", route.fetchSite());
        assertEquals("navigate", route.fetchMode());
        assertEquals("", route.presentedHeader());
        assertEquals("", route.presentedScheme());
        assertEquals("h", honey.ref());
        assertEquals("", honey.fetchSite());
        assertEquals("", honey.presentedHeader());
    }
}
