package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;

/**
 * The local onEvent sink and the pure {@link Feeds} formatters, ported from test/defend-feeds.test.js (and the Go /
 * Python ports). Proves: onEvent is OFF by default; it fires with the same minimal, PII-light fields on a rule match, a
 * decoy hit and (via the adapter) a strict-uploads body.unscanned; a throwing onEvent never breaks the request
 * (onError is told); the event is never built when no sink is set; and toOcsf / toEcs / toSiemEvent are byte-for-byte
 * identical to feeds.js (a golden fixture generated with node) and schema-valid against the shared OCSF 1.10.0 fixture.
 */
class FeedsTest {
    static Info req(String ip, String url, String method) {
        return Info.of(method, url).header("user-agent", "ua/1").ip(ip);
    }

    static List<Event> sink(Options o, List<Event> events) {
        o.onEvent(e -> { synchronized (events) { events.add(e); } });
        return events;
    }

    static Event one(List<Event> events) {
        assertEquals(1, events.size(), "want exactly one event, got " + events);
        return events.get(0);
    }

    // ---- onEvent wired into the guard --------------------------------------------------------------------------------

    @Test void onEventOffByDefaultNoBehaviourChange() {
        XDefend g = XDefend.create(new Options().now(() -> 1000));
        Decision d = g.decide(req("203.0.113.1", "/.env", "GET"));
        assertNotNull(d.rule(), "the request still matches a rule");
        assertNull(d.respond(), "observe mode still lets it through");
    }

    @Test void onEventRuleMatchMinimalFieldsNoQueryNoBody() {
        List<Event> events = new ArrayList<>();
        Options o = new Options().now(() -> 2000);
        sink(o, events);
        XDefend g = XDefend.create(o);
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("note", "BODYSECRET");
        g.decide(Info.of("POST", "/.env?token=SECRETQS").header("user-agent", "ua/2").ip("203.0.113.2").parsedBody(body));
        Event ev = one(events);
        assertEquals("rule_match", ev.type());
        assertEquals("observed", ev.action());
        assertFalse(ev.ruleId().isEmpty(), "ruleId is set");
        assertEquals("", ev.ref());
        assertEquals("POST", ev.method());
        assertEquals("/.env", ev.path(), "path carries no query string");
        assertEquals("203.0.113.2", ev.ip());
        assertEquals("ua/2", ev.userAgent());
        assertEquals(2000.0, ev.timestamp(), "the guard's own clock");
        String json = Js.jsonStringify(Js.fromJava(Feeds.toSiemEvent(ev), 0)) + ev.path() + ev.userAgent();
        assertFalse(json.contains("SECRETQS"), "no query string leaks into the event");
        assertFalse(json.contains("BODYSECRET"), "no request body leaks into the event");
    }

    @Test void onEventBlockModeActionBlocked() {
        List<Event> events = new ArrayList<>();
        Options o = new Options().mode(Mode.BLOCK).now(() -> 3000);
        sink(o, events);
        XDefend g = XDefend.create(o);
        Decision d = g.decide(req("203.0.113.3", "/.env", "GET"));
        assertEquals(403, d.respond().status());
        Event ev = one(events);
        assertEquals("blocked", ev.action());
        assertEquals("rule_match", ev.type());
    }

    @Test void onEventDecoyHit() {
        List<Event> events = new ArrayList<>();
        DecoyGuard decoys = DecoyGuard.builder().route("d1", "/admin-old").build();
        Options o = new Options().decoys(decoys).now(() -> 4000);
        sink(o, events);
        XDefend g = XDefend.create(o);
        Decision d = g.decide(req("203.0.113.4", "/admin-old?x=1", "GET"));
        assertEquals(404, d.respond().status());
        Event ev = one(events);
        assertEquals("decoy_hit", ev.type());
        assertEquals("blocked", ev.action());
        assertEquals("d1", ev.ref());
        assertEquals("", ev.ruleId());
        assertEquals("/admin-old", ev.path(), "path carries no query string");
    }

    @Test void throwingOnEventNeverBreaksRequestReachesOnError() {
        List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());
        Options o = new Options().mode(Mode.BLOCK).now(() -> 6000).onError(errs::add).onEvent(e -> { throw new RuntimeException("sync boom"); });
        XDefend g = XDefend.create(o);
        Decision d = g.decide(req("203.0.113.6", "/.env", "GET"));
        assertEquals(403, d.respond().status(), "the request is still answered");
        assertEquals(1, errs.size());
        assertTrue(errs.get(0).toString().contains("sync boom"));
    }

    @Test void onEventThrowingErrorNeverBreaksRequest() {
        List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());
        Options o = new Options().mode(Mode.BLOCK).now(() -> 6000).onError(errs::add).onEvent(e -> { throw new Error("error boom"); });
        XDefend g = XDefend.create(o);
        Decision d = g.decide(req("203.0.113.16", "/.env", "GET"));
        assertEquals(403, d.respond().status(), "an Error (not a RuntimeException) from onEvent never flips the answer");
        assertTrue(errs.stream().anyMatch(e -> e.toString().contains("error boom")), "onError told: " + errs);
    }

    @Test void onEventUnsetBuildsNothingClockNeverRead() {
        AtomicInteger n = new AtomicInteger();
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).rateLimitOff().hints(false).now(() -> { n.incrementAndGet(); return 1000; }));
        Decision d = g.decide(req("203.0.113.8", "/.env", "GET"));
        assertEquals(403, d.respond().status(), "still blocks");
        assertEquals(0, n.get(), "no onEvent: the event timestamp's clock is never read on the match path");
    }

    @Test void throwingClockBuilderCaughtDoesNotFlipOpen() {
        List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());
        Options o = new Options().mode(Mode.BLOCK).rateLimitOff().hints(false).now(() -> { throw new RuntimeException("clock boom"); }).onError(errs::add).onEvent(e -> {});
        XDefend g = XDefend.create(o);
        Decision d = g.decide(req("203.0.113.9", "/.env", "GET"));
        assertEquals(403, d.respond().status(), "the 403 stands even though building the event threw");
        assertTrue(errs.stream().anyMatch(e -> e.toString().contains("clock boom")), "the builder throw reached onError");
    }

    @Test void throwingClockUnsetSinkStillBlocks() {
        List<Throwable> errs = Collections.synchronizedList(new ArrayList<>());
        XDefend g = XDefend.create(new Options().mode(Mode.BLOCK).rateLimitOff().hints(false).now(() -> { throw new RuntimeException("clock boom"); }).onError(errs::add));
        Decision d = g.decide(req("203.0.113.10", "/.env", "GET"));
        assertEquals(403, d.respond().status(), "no onEvent: the clock is never read on the match path, so 403 stands");
        assertEquals(0, errs.size(), "nothing threw");
    }

    // ---- body.unscanned (strict uploads) is emitted at the adapter level (answer), the three bugs baked in -----------

    static final String PNG = "\u0089PNG\r\n\u001a\n some-binary-bytes";

    static XDefend.Request multipart(String path, String body) {
        byte[] bytes = body.getBytes(StandardCharsets.ISO_8859_1);
        return new XDefend.Request("POST", path).peer("203.0.113.80")
                .header("content-type", Arrays.asList("multipart/form-data; boundary=XB"))
                .body(new ByteArrayInputStream(bytes), bytes.length);
    }

    static String opaqueUpload() {
        return "--XB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n" + PNG + "\r\n--XB--\r\n";
    }

    @Test void onEventBodyUnscannedBlockMode() {
        List<Event> events = new ArrayList<>();
        Options o = new Options().mode(Mode.BLOCK).hints(false).strictUploads(true);
        sink(o, events);
        XDefend g = XDefend.create(o);
        try (XDefend.Inspection ins = g.inspect(multipart("/upload", opaqueUpload()))) {
            Response resp = g.answer(ins);
            assertNotNull(resp, "strict uploads: an opaque binary part is refused");
            assertEquals(403, resp.status());
        }
        Event ev = one(events);
        assertEquals("rule_match", ev.type());
        assertEquals("body.unscanned", ev.ruleId());
        assertEquals("blocked", ev.action());
        assertEquals("POST", ev.method());
        assertEquals("/upload", ev.path());
    }

    @Test void onEventBodyUnscannedObserveMode() {
        List<Event> events = new ArrayList<>();
        Options o = new Options().hints(false).strictUploads(true); // observe mode
        sink(o, events);
        XDefend g = XDefend.create(o);
        try (XDefend.Inspection ins = g.inspect(multipart("/upload", opaqueUpload()))) {
            assertNull(g.answer(ins), "observe mode never blocks");
        }
        Event ev = one(events);
        assertEquals("rule_match", ev.type());
        assertEquals("body.unscanned", ev.ruleId());
        assertEquals("observed", ev.action());
    }

    @Test void bodyUnscannedDisabledEmitsNothing() {
        List<Event> events = new ArrayList<>();
        Options o = new Options().mode(Mode.BLOCK).hints(false).strictUploads(true).disable("body.unscanned");
        sink(o, events);
        XDefend g = XDefend.create(o);
        try (XDefend.Inspection ins = g.inspect(multipart("/upload", opaqueUpload()))) {
            assertNull(g.answer(ins), "body.unscanned disabled: the opaque part is not refused");
        }
        assertTrue(events.isEmpty(), "a disabled body.unscanned emits no event, got " + events);
    }

    @Test void decoyWithOpaqueUploadNoPhantomUnscanned() {
        // a request that BOTH hits a decoy route AND carries an opaque multipart part under strict uploads must emit
        // ONLY the decoy_hit (the early decoy response already answered, so no phantom body.unscanned). resp==null guard.
        List<Event> events = new ArrayList<>();
        DecoyGuard decoys = DecoyGuard.builder().route("d1", "/admin-old").build();
        Options o = new Options().mode(Mode.BLOCK).hints(false).strictUploads(true).decoys(decoys);
        sink(o, events);
        XDefend g = XDefend.create(o);
        try (XDefend.Inspection ins = g.inspect(multipart("/admin-old", opaqueUpload()))) {
            Response resp = g.answer(ins);
            assertEquals(404, resp.status(), "decoy route answers 404");
        }
        Event ev = one(events);
        assertEquals("decoy_hit", ev.type(), "a single decoy_hit, no phantom body.unscanned");
        assertEquals("", ev.ruleId());
    }

    @Test void bodyTooLargeEncodingUninspectableEmitNoEvent() {
        // among the body.* synthetic rules, ONLY body.unscanned reaches onEvent. too-large / encoding / uninspectable
        // are answered 413 / 415 / 403 with ZERO events.
        List<Event> events = new ArrayList<>();
        Options o = new Options().mode(Mode.BLOCK).hints(false).maxRead(16);
        sink(o, events);
        XDefend g = XDefend.create(o);
        // too-large: a JSON body whose declared length is past maxRead
        byte[] big = ("{\"x\":\"" + "A".repeat(100) + "\"}").getBytes(StandardCharsets.UTF_8);
        XDefend.Request tooBig = new XDefend.Request("POST", "/a").peer("203.0.113.81")
                .header("content-type", Arrays.asList("application/json")).body(new ByteArrayInputStream(big), big.length);
        try (XDefend.Inspection ins = g.inspect(tooBig)) {
            assertEquals(413, g.answer(ins).status(), "too-large -> 413");
        }
        // encoding: a Content-Encoding the guard cannot undo
        byte[] small = "{\"x\":1}".getBytes(StandardCharsets.UTF_8);
        XDefend.Request enc = new XDefend.Request("POST", "/b").peer("203.0.113.82")
                .header("content-type", Arrays.asList("application/json")).header("content-encoding", Arrays.asList("br"))
                .body(new ByteArrayInputStream(small), small.length);
        try (XDefend.Inspection ins = g.inspect(enc)) {
            assertEquals(415, g.answer(ins).status(), "encoding -> 415");
        }
        assertTrue(events.isEmpty(), "body.too-large / body.encoding never reach onEvent, got " + events);
    }

    // ---- formatters: byte-for-byte against the node golden + OCSF schema validity ------------------------------------

    static final Event SAMPLE = new Event("rule_match", "blocked", "sql.union", "", "POST", "/api/pay", "203.0.113.9", 64500, "US", "ua/9", 1_700_000_000_000.0);

    static Event sampleOf(String key) {
        switch (key) {
            case "withIp": return SAMPLE;
            case "ipless": return new Event("rule_match", "observed", "x.y", "", "GET", "/a", "", 0, "", "", 2);
            case "decoy": return new Event("decoy_hit", "blocked", "", "d1", "GET", "/admin-old", "", 0, "", "", 4000);
            case "slam": return new Event("slam_blocked", "blocked", "api.rule", "slam-id", "GET", "/api/export", "203.0.113.5", 0, "", "", 5000);
            default: throw new IllegalArgumentException(key);
        }
    }

    static String json(Map<String, Object> m) { return Js.jsonStringify(Js.fromJava(m, 0)); }

    @Test void feedSeverity() {
        assertEquals("low", Feeds.feedSeverity(new Event("rule_match", "observed", "", "", "", "", "", 0, "", "", 0)));
        assertEquals("medium", Feeds.feedSeverity(new Event("rule_match", "blocked", "", "", "", "", "", 0, "", "", 0)));
        assertEquals("high", Feeds.feedSeverity(new Event("decoy_hit", "blocked", "", "", "", "", "", 0, "", "", 0)));
        assertEquals("high", Feeds.feedSeverity(new Event("slam_blocked", "blocked", "", "", "", "", "", 0, "", "", 0)));
        // XD022B: a write refused after an async timeout decided the response (block mode): informational, not a leak
        Event lw = new Event("response_tripwire", "late_write_refused", "", "", "GET", "/late", "", 0, "", "", 0);
        assertEquals("info", Feeds.feedSeverity(lw));
        assertTrue(Feeds.describeFeedEvent(lw).startsWith("Refused a write the app made after the guard had finished"));
    }

    /** a string field of a golden ev / opts object: the String, or null for a JSON null or a missing key (JS null). */
    static String str(Js.JsObject o, String k) {
        Object v = o == null ? null : o.get(k);
        return v instanceof String ? (String) v : null;
    }

    /**
     * The SHARED golden (python/tests/fixtures/feeds_golden.json, produced from feeds.js; the Go, Python, PHP and .NET
     * ports read the same file): every case, all three formatters, each with the case's own options, byte-for-byte
     * (key order included) against JSON.stringify of the expected value. ev strings go through {@link Event#of}, so an
     * explicit "" stays present and null/missing stays absent (the {@code empty-ruleid} case).
     */
    @Test void formattersAreByteIdenticalToFeedsJs() throws Exception {
        Js.JsObject golden = (Js.JsObject) Js.jsonParse(new String(
                Files.readAllBytes(Paths.get("../python/tests/fixtures/feeds_golden.json")), StandardCharsets.UTF_8));
        assertEquals(Js.jsonStringify(golden.get("columns")), Js.jsonStringify(Js.fromJava(Feeds.SIEM_COLUMNS, 0)), "SIEM columns");
        Js.JsObject cases = (Js.JsObject) golden.get("cases");
        assertTrue(cases.size() >= 8, "golden has every case");
        for (int i = 0; i < cases.size(); i++) {
            String key = cases.keys.get(i);
            Js.JsObject c = (Js.JsObject) cases.vals.get(i);
            Js.JsObject e = (Js.JsObject) c.get("ev");
            Object asn = e.get("asn"), ts = e.get("timestamp");
            Event ev = Event.of(str(e, "type"), str(e, "action"), str(e, "ruleId"), str(e, "ref"), str(e, "method"), str(e, "path"),
                    str(e, "ip"), asn instanceof Double ? (Integer) ((Double) asn).intValue() : null, str(e, "country"), str(e, "userAgent"),
                    ts instanceof Double ? (Double) ts : 0);
            Js.JsObject o = (Js.JsObject) c.get("opts");
            Feeds.FeedOptions opts = Feeds.FeedOptions.create().productVersion(str(o, "productVersion")).repoId(str(o, "repoId"));
            Object po = o == null ? null : o.get("product");
            if (po instanceof Js.JsObject) {
                Js.JsObject p = (Js.JsObject) po;
                opts.product(new Feeds.FeedProduct(str(p, "name"), str(p, "vendor"), str(p, "url"), str(p, "version")));
            }
            assertEquals((String) c.get("severity"), Feeds.feedSeverity(ev), key + " severity");
            assertEquals((String) c.get("describe"), Feeds.describeFeedEvent(ev), key + " describe");
            assertEquals(Js.jsonStringify(c.get("ocsf")), json(Feeds.toOcsf(ev, opts)), key + " OCSF not byte-identical to feeds.js");
            assertEquals(Js.jsonStringify(c.get("ecs")), json(Feeds.toEcs(ev, opts)), key + " ECS not byte-identical to feeds.js");
            assertEquals(Js.jsonStringify(c.get("siem")), json(Feeds.toSiemEvent(ev, opts)), key + " SIEM not byte-identical to feeds.js");
        }
    }

    /** feeds.js reads product fields with `??`: an explicit "" product name is kept, only null takes the default. */
    @Test void emptyProductFieldIsKeptLikeJs() {
        Feeds.FeedOptions opts = Feeds.FeedOptions.create().product(new Feeds.FeedProduct("", null, null, null));
        assertEquals("", Feeds.toSiemEvent(SAMPLE, opts).get("Tool"));
        assertEquals("XDefend", Feeds.toSiemEvent(SAMPLE, Feeds.FeedOptions.create()).get("Tool"));
    }

    @Test void toOcsfRequiredAndEnvelope() {
        Map<String, Object> o = Feeds.toOcsf(SAMPLE, Feeds.FeedOptions.create().productVersion("0.1.4").repoId("my-app"));
        for (String k : new String[] {"activity_id", "category_uid", "class_uid", "finding_info", "metadata", "severity_id", "time", "type_uid"}) {
            assertTrue(o.containsKey(k), "OCSF missing required " + k);
        }
        assertEquals(2004, o.get("class_uid"));
        assertEquals(2, o.get("category_uid"));
        assertEquals(200401, o.get("type_uid"));
        assertEquals(1_700_000_000_000.0, o.get("time"));
        assertEquals(3, o.get("severity_id"), "a block is Medium");
        assertEquals("Medium", o.get("severity"));
        assertEquals(Boolean.TRUE, o.get("is_alert"));
        @SuppressWarnings("unchecked") Map<String, Object> product = (Map<String, Object>) ((Map<String, Object>) o.get("metadata")).get("product");
        assertEquals("XDefend", product.get("name"));
        assertEquals("Xtarwall", product.get("vendor_name"));
        assertEquals("0.1.4", product.get("version"));
        assertFalse(json(o).contains("proven"), "XDefend never claims proven");
    }

    @Test void toOcsfNoVersionNoField() {
        Map<String, Object> o = Feeds.toOcsf(SAMPLE);
        @SuppressWarnings("unchecked") Map<String, Object> product = (Map<String, Object>) ((Map<String, Object>) o.get("metadata")).get("product");
        assertFalse(product.containsKey("version"), "no productVersion leaves out the version field");
    }

    static Js.JsObject ocsfSchema() throws Exception {
        return (Js.JsObject) Js.jsonParse(new String(
                Files.readAllBytes(Paths.get("..", "test", "fixtures", "ocsf-1.10.0-detection_finding.json")), StandardCharsets.UTF_8));
    }

    @Test @SuppressWarnings("unchecked")
    void toOcsfOnlySchemaKeys() throws Exception {
        Js.JsObject schema = ocsfSchema();
        Js.JsObject props = (Js.JsObject) schema.get("properties");
        Js.JsObject evDefs = (Js.JsObject) ((Js.JsObject) schema.get("$defs")).get("evidences");
        Js.JsObject evProps = (Js.JsObject) evDefs.get("properties");
        for (Event ev : new Event[] {sampleOf("withIp"), sampleOf("ipless"), sampleOf("decoy"), sampleOf("slam")}) {
            Map<String, Object> o = Feeds.toOcsf(ev);
            for (String k : o.keySet()) assertTrue(props.keys.contains(k), "OCSF top-level key not in schema: " + k);
            Map<String, Object> evidence = (Map<String, Object>) ((List<Object>) o.get("evidences")).get(0);
            for (String k : evidence.keySet()) assertTrue(evProps.keys.contains(k), "OCSF evidence key not in schema: " + k);
        }
    }

    @Test @SuppressWarnings("unchecked")
    void toOcsfEvidenceAnyOf() throws Exception {
        Js.JsObject schema = ocsfSchema();
        List<Object> anyOf = (List<Object>) ((Js.JsObject) ((Js.JsObject) schema.get("$defs")).get("evidences")).get("anyOf");
        for (Event ev : new Event[] {sampleOf("withIp"), sampleOf("ipless"), sampleOf("decoy")}) {
            Map<String, Object> evidence = (Map<String, Object>) ((List<Object>) Feeds.toOcsf(ev).get("evidences")).get(0);
            boolean ok = false;
            for (Object b : anyOf) {
                List<Object> req = (List<Object>) ((Js.JsObject) b).get("required");
                boolean all = true;
                for (Object k : req) if (!evidence.containsKey((String) k)) { all = false; break; }
                if (all) { ok = true; break; }
            }
            assertTrue(ok, "ip-less " + ev.type() + ": evidence needs an anyOf branch key (url), not only http_request");
        }
    }

    @Test @SuppressWarnings("unchecked")
    void toEcsAndObserved() {
        Map<String, Object> e = Feeds.toEcs(SAMPLE, Feeds.FeedOptions.create().productVersion("0.1.4"));
        assertEquals("2023-11-14T22:13:20.000Z", e.get("@timestamp"));
        Map<String, Object> event = (Map<String, Object>) e.get("event");
        assertEquals("alert", event.get("kind"));
        assertEquals("denied", ((List<Object>) event.get("type")).get(0));
        assertEquals("xdefend", event.get("module"));
        assertEquals("sql.union", ((Map<String, Object>) e.get("rule")).get("id"));
        Map<String, Object> src = (Map<String, Object>) e.get("source");
        assertEquals("203.0.113.9", src.get("ip"));
        assertEquals(64500, ((Map<String, Object>) src.get("as")).get("number"));
        assertEquals("US", ((Map<String, Object>) src.get("geo")).get("country_iso_code"));
        assertEquals("waf", ((Map<String, Object>) e.get("observer")).get("type"));
        // observed: kind event, outcome unknown, type allowed
        Event obsEv = new Event("rule_match", "observed", "sql.union", "", "POST", "/api/pay", "203.0.113.9", 64500, "US", "ua/9", 1_700_000_000_000.0);
        Map<String, Object> ob = (Map<String, Object>) Feeds.toEcs(obsEv).get("event");
        assertEquals("event", ob.get("kind"));
        assertEquals("unknown", ob.get("outcome"));
        assertEquals("allowed", ((List<Object>) ob.get("type")).get(0));
    }

    @Test void toSiemEventColumnsAndSeverity() {
        Map<String, Object> row = Feeds.toSiemEvent(SAMPLE, Feeds.FeedOptions.create().productVersion("0.1.4"));
        assertEquals(new java.util.HashSet<>(Feeds.SIEM_COLUMNS), new java.util.HashSet<>(row.keySet()));
        assertEquals("XDefend", row.get("Tool"));
        assertEquals("0.1.4", row.get("ToolVersion"));
        assertEquals("sql.union", row.get("RuleId"));
        assertEquals("Medium", row.get("Severity"));
        assertEquals("POST", row.get("Method"));
        assertEquals("/api/pay", row.get("Path"));
        assertEquals("203.0.113.9", row.get("SourceIp"));
        assertEquals(64500, row.get("Asn"));
        assertEquals("US", row.get("Country"));
    }

    /** the response_tripwire golden (written by scripts/gen-feeds-golden.mjs from feeds.js): every not_scannable reason
     *  gets feeds.js's own sentence and severity (FIX-LIST-XDB #20) */
    @Test void tripwireNotScannableSentencesMatchFeedsJs() throws Exception {
        List<?> rows = (List<?>) Js.jsonParse(new String(
                Files.readAllBytes(Paths.get("../python/tests/fixtures/tripwire_feed_golden.json")), StandardCharsets.UTF_8));
        List<String> seen = new ArrayList<>();
        for (Object o : rows) {
            Js.JsObject r = (Js.JsObject) o, e = (Js.JsObject) r.get("ev");
            String reason = str(e, "reason");
            if (!"not_scannable".equals(str(e, "action")) || "scan_timeout".equals(reason)) continue;
            Event ev = new Event(str(e, "type"), str(e, "action"), null, null, str(e, "method"), str(e, "path"), str(e, "ip"), 0,
                    null, str(e, "userAgent"), 0).withReason(reason);
            assertEquals(str(r, "message"), Feeds.describeFeedEvent(ev), String.valueOf(reason));
            assertEquals(str(r, "severity"), Feeds.feedSeverity(ev), String.valueOf(reason));
            seen.add(reason);
        }
        assertTrue(seen.containsAll(List.of("charset", "partial", "encoding", "offload", "upgrade", "unscanned", "async")), seen.toString());
    }
}
