package com.xtarwall.xdefend.servlet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.DecoyGuard;
import com.xtarwall.xdefend.Info;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * XD042B: the decoy-path cases WITH the path views the servlet filter adds (XDefendFilter.pathViews, what a servlet
 * container routes on). conformance/decoy-path-cases.json passes no view, so this is the only replay of the JVM's
 * pathView lookup: %2F and %5C stay encoded in a view, so "/admin%2Fbackup.zip" is a miss on JVM as in every port.
 * The JVM agrees with JavaScript on every case, "...//.." spellings included (XD045): the view merges repeated '/' before
 * resolving dot segments, as Tomcat's CoyoteAdapter.normalize does, so "/wp-backup//.." is the view "/" and no decoy.
 */
@SuppressWarnings("unchecked")
class DecoyPathViewTest {
    @Test
    void encodedSlashAndBackslashNeverBecomeAPathView() {
        assertEquals(List.of(), XDefendFilter.pathViews("/admin%2Fbackup.zip"));
        assertEquals(List.of(), XDefendFilter.pathViews("/admin%2fbackup.zip"));
        assertEquals(List.of(), XDefendFilter.pathViews("/admin%5Cbackup.zip"));
        assertEquals(List.of("/admin%2Fx/backup.zip"), XDefendFilter.pathViews("/admin%2F%78/backup.zip"));
        assertEquals(List.of("/admin/backup.zip"), XDefendFilter.pathViews("/admin;x/backup.zip"));
        // XD045: "//" merges before the dots resolve (Tomcat CoyoteAdapter.normalize), so ".." pops a real segment
        assertEquals(List.of("/"), XDefendFilter.pathViews("/wp-backup//.."));
        assertEquals(List.of("/a/"), XDefendFilter.pathViews("/a//b//.."));
        DecoyGuard g = DecoyGuard.builder().route("d-deep", "/admin/backup.zip").build();
        for (String uri : List.of("/admin%2Fbackup.zip", "/admin%5Cbackup.zip", "/admin%2fbackup.zip", "/x/..%2Fadmin/backup.zip")) {
            Info info = Info.of("GET", uri);
            for (String v : XDefendFilter.pathViews(uri)) info.pathView(v);
            assertNull(g.inspect(info), uri);
        }
    }

    @Test
    void everyDecoyPathCaseAgreesWithJavaScriptWithTheFiltersPathViews() throws Exception {
        String json = new String(Files.readAllBytes(Paths.get("..", "conformance", "decoy-path-cases.json")), StandardCharsets.UTF_8);
        Map<String, Object> d = (Map<String, Object>) HttpCasesTest.MiniJson.parse(json);
        DecoyGuard.Builder b = DecoyGuard.builder();
        for (Object o : (List<Object>) d.get("routes")) b.route((String) ((Map<String, Object>) o).get("decoyId"), (String) ((Map<String, Object>) o).get("path"));
        DecoyGuard g = b.build();
        List<String> bad = new ArrayList<>();
        int withViews = 0;
        for (Object o : (List<Object>) d.get("cases")) {
            List<Object> c = (List<Object>) o;
            String url = (String) c.get(0), want = (String) c.get(1);
            Info info = Info.of("GET", url);
            if (url.startsWith("/")) {
                String uri = url.split("[?#]", 2)[0];
                List<String> views = XDefendFilter.pathViews(uri);
                if (!views.isEmpty()) withViews++;
                for (String v : views) info.pathView(v);
            }
            DecoyGuard.Hit h = g.inspect(info);
            String got = h == null ? null : h.decoyId;
            if (want == null ? got != null : !want.equals(got)) bad.add(url + " want " + want + " got " + got);
        }
        assertEquals(List.of(), bad.subList(0, Math.min(20, bad.size())), bad.size() + " disagree");
        assertTrue(withViews > 1000, "cases with a path view: " + withViews);
    }
}
