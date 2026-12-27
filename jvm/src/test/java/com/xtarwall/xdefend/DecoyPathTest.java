package com.xtarwall.xdefend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** XD042: the decoy-path canonical form, replayed from ../conformance/decoy-path-cases.json (one shared file, generated
 *  from client.js by scripts/gen-decoy-path-cases.mjs): every case must give the same decoyId (or null) as JavaScript. */
@SuppressWarnings("unchecked")
class DecoyPathTest {
    @Test
    void everyCaseAgreesWithJavaScript() throws Exception {
        Map<String, Object> d = (Map<String, Object>) AvadTest.plain(Js.jsonParse(new String(Files.readAllBytes(Paths.get("..", "conformance", "decoy-path-cases.json")), StandardCharsets.UTF_8)));
        DecoyGuard.Builder b = DecoyGuard.builder();
        for (Object o : (List<Object>) d.get("routes")) b.route((String) ((Map<String, Object>) o).get("decoyId"), (String) ((Map<String, Object>) o).get("path"));
        DecoyGuard g = b.build();
        List<Object> cases = (List<Object>) d.get("cases");
        List<String> bad = new ArrayList<>();
        for (Object o : cases) {
            List<Object> c = (List<Object>) o;
            String url = (String) c.get(0), want = (String) c.get(1);
            DecoyGuard.Hit h = g.inspect(Info.of("GET", url));
            String got = h == null ? null : h.decoyId;
            if (want == null ? got != null : !want.equals(got)) bad.add(url + " want " + want + " got " + got);
        }
        assertEquals(List.of(), bad.subList(0, Math.min(20, bad.size())), bad.size() + " of " + cases.size() + " disagree");
        assertTrue(cases.size() > 5000);
    }

    @Test
    void structureIsNeverDecoded() {
        assertEquals("/wp-backup/", DecoyGuard.canonicalPath("//wp-backup/;x"));
        assertEquals("/a", DecoyGuard.canonicalPath("/x/%2e%2e/../a"));
        assertEquals("/a%2Fb%5Cc\\d%3Be", DecoyGuard.canonicalPath("/a%2Fb%5Cc\\d%3Be"));
        assertEquals("/%2561", DecoyGuard.canonicalPath("/%2561"));
    }

    /** XD042B: a route that is not already canonical is refused at config time, exactly as client.js decides (routeChecks) */
    @Test
    void routeChecksAgreeWithJavaScript() throws Exception {
        Map<String, Object> d = (Map<String, Object>) AvadTest.plain(Js.jsonParse(new String(Files.readAllBytes(Paths.get("..", "conformance", "decoy-path-cases.json")), StandardCharsets.UTF_8)));
        List<Object> checks = (List<Object>) d.get("routeChecks");
        assertTrue(checks.size() >= 40);
        for (Object o : checks) {
            List<Object> c = (List<Object>) o;
            String path = (String) c.get(0);
            boolean refused = Boolean.TRUE.equals(c.get(1));
            String err = null;
            try { DecoyGuard.builder().route("d-check", path).build(); } catch (IllegalArgumentException e) { err = e.getMessage(); }
            if (refused) assertTrue(err != null && err.startsWith("decoy guard: route " + Js.jsonStringify(path) + " "), path + ": " + err);
            else assertEquals(null, err, path);
        }
    }
}
