package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * W13U-x5: the rising field of the console's signed pull, against the shared vectors (conformance/rising-cases.json).
 * An observe rule tags a match (one more event, ruleId = the rising id); a block rule also blocks, even in observe mode,
 * never with allowBlock false; anything malformed = no rules.
 */
class RisingTest {
    static Js.JsObject cases() throws IOException {
        return (Js.JsObject) ReporterTest.parse(new String(Files.readAllBytes(Paths.get("..", "conformance/rising-cases.json")), StandardCharsets.UTF_8));
    }

    static List<String> strs(Object v) {
        List<String> out = new ArrayList<>();
        for (Object x : (List<?>) v) out.add((String) x);
        return out;
    }

    @Test
    void limitsMatchTheVectors() throws IOException {
        Js.JsObject c = cases(), l = (Js.JsObject) c.get("limits");
        assertEquals(Rising.MAX, (int) (double) (Double) l.get("maxRules"));
        assertEquals(Rising.ID_MAX, (int) (double) (Double) l.get("maxIdLength"));
        assertEquals(Rising.TAGS_MAX, (int) (double) (Double) l.get("maxTagsPerRequest"));
        assertEquals(l.get("idPattern"), Rising.ID_PATTERN);
        assertTrue(((List<?>) c.get("parse")).size() >= 10 && ((List<?>) c.get("decide")).size() >= 8, "rising-cases.json too small");
    }

    @Test
    void parseVectors() throws IOException {
        List<String> fails = new ArrayList<>();
        for (Object x : (List<?>) cases().get("parse")) {
            Js.JsObject pc = (Js.JsObject) x;
            List<String> want = new ArrayList<>(), got = new ArrayList<>();
            for (Object e : (List<?>) pc.get("expect")) {
                Js.JsObject eo = (Js.JsObject) e;
                want.add(eo.get("id") + "|" + strs(eo.get("match")) + "|" + eo.get("action"));
            }
            for (Rising.Rule r : Rising.parse(ReporterTest.toJava(pc.get("input")))) got.add(r.id + "|" + r.match + "|" + r.action);
            if (!want.equals(got)) fails.add(pc.get("name") + ": got " + got + ", want " + want);
        }
        assertTrue(fails.isEmpty(), String.join("\n", fails));
    }

    @Test
    void decideVectors() throws IOException {
        Js.JsObject c = cases(), d0 = (Js.JsObject) c.get("defaults");
        List<String> fails = new ArrayList<>();
        for (Object x : (List<?>) c.get("decide")) {
            Js.JsObject d = (Js.JsObject) x, rq = (Js.JsObject) d.get("request"), ex = (Js.JsObject) d.get("expect");
            Js.JsObject op = d.get("options") instanceof Js.JsObject ? (Js.JsObject) d.get("options") : null;
            ReporterTest.Fake rep = new ReporterTest.Fake();
            List<String> local = new ArrayList<>();
            Options o = new Options().reporter(rep).hints(false).rateLimitOff()
                    .onEvent(e -> local.add(e.type() + "|" + e.ruleId() + "|" + e.action()));
            if (op != null && "block".equals(op.get("mode"))) o.mode(Mode.BLOCK);
            if (op != null && Boolean.FALSE.equals(op.get("allowBlock"))) o.allowBlock(false);
            XDefend g = XDefend.create(o);
            Map<String, Object> ans = new LinkedHashMap<>();
            ans.put("rising", ReporterTest.toJava(d.get("rising")));
            // the rules the org switched off in its console (W13U-x5F)
            if (d.get("disable") != null) ans.put("disable", ReporterTest.toJava(d.get("disable")));
            rep.sink.apply(ans);
            Decision dec = g.decide(Info.of((String) rq.get("method"), (String) rq.get("url"))
                    .header("user-agent", (String) d0.get("userAgent")).ip((String) d0.get("ip")));
            int status = dec.respond() == null ? 200 : dec.respond().status();
            String wantRule = ex.get("rule") == Js.NULL ? null : (String) ex.get("rule");
            int ws = (int) (double) (Double) ex.get("status");
            if (status != ws || !java.util.Objects.equals(dec.rule(), wantRule)) {
                fails.add(d.get("name") + ": got " + status + " " + dec.rule() + ", want " + ws + " " + wantRule);
                continue;
            }
            List<String> want = new ArrayList<>(), wantLocal = new ArrayList<>();
            if (wantRule != null) {
                String a = (String) ex.get("action");
                want.add(wantRule + "|" + a);
                for (String t : strs(ex.get("tags"))) want.add(t + "|" + a);
                for (String w : want) wantLocal.add("rule_match|" + w);
            }
            synchronized (rep) {
                if (!rep.events.equals(want)) fails.add(d.get("name") + ": reporter events " + rep.events + ", want " + want);
            }
            if (!local.equals(wantLocal)) fails.add(d.get("name") + ": onEvent " + local + ", want " + wantLocal);
        }
        assertTrue(fails.isEmpty(), String.join("\n", fails));
    }

    @Test
    void replacedClearedAndHostileValues() {
        ReporterTest.Fake rep = new ReporterTest.Fake();
        List<Throwable> errors = new ArrayList<>();
        XDefend g = XDefend.create(new Options().reporter(rep).hints(false).onError(errors::add));
        String rule = "{\"id\":\"g2.v1.x\",\"match\":[\"sqli.tautology\"],\"action\":\"block\"}";
        rep.apply("{\"rising\":[" + rule + "]}");
        assertEquals(1, g.rising().size());
        assertEquals("block", g.rising().get(0).action);
        // a value that is not a list clears (never the old list); the other fields still apply
        rep.apply("{\"mode\":\"block\",\"rising\":\"nope\"}");
        assertEquals(0, g.rising().size());
        assertEquals(Mode.BLOCK, g.mode());
        // an answer without the field keeps the list (only a pull answer carries rising: [] from the console artifact)
        rep.apply("{\"rising\":[" + rule + "]}");
        rep.apply("{\"mode\":\"observe\"}");
        assertEquals(1, g.rising().size());
        // a throw while reading the list = no rules (never the old list), told to onError; the fields before still apply
        Map<String, Object> hostile = new LinkedHashMap<>();
        hostile.put("mode", "block");
        hostile.put("rising", new ArrayList<Object>(Arrays.asList(new Object())) {
            @Override public int size() { throw new IllegalStateException("boom"); }
            @Override public java.util.Iterator<Object> iterator() { throw new IllegalStateException("boom"); }
            @Override public Object get(int i) { throw new IllegalStateException("boom"); }
        });
        rep.sink.apply(hostile);
        assertEquals(0, g.rising().size());
        assertEquals(Mode.BLOCK, g.mode());
        assertTrue(errors.stream().anyMatch(e -> String.valueOf(e.getMessage()).contains("rising")), errors.toString());
        // more than Rising.MAX entries: only the first Rising.MAX are read
        StringBuilder many = new StringBuilder("{\"rising\":[");
        for (int i = 0; i < Rising.MAX + 10; i++) many.append(i == 0 ? "" : ",").append("{\"id\":\"g2.v1.r").append(i).append("\",\"match\":[\"sqli.tautology\"]}");
        rep.apply(many.append("]}").toString());
        assertEquals(Rising.MAX, g.rising().size());
    }
}
