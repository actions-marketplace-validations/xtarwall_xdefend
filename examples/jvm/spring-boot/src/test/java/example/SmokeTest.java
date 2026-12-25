package example;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.xtarwall.xdefend.Event;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestMethodOrder;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;

/**
 * The real app on embedded Tomcat (a random port), driven over real HTTP: no mocks. The guard's peer address is the
 * loopback for every request, so the decoy test (it blocks the source) runs last in each class.
 */
class SmokeTest {
    static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    static HttpResponse<String> send(HttpRequest.Builder b) throws Exception {
        return HTTP.send(b.timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.ofString());
    }

    static HttpRequest.Builder get(int port, String target) {
        return HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + target));
    }

    static List<String> events() {
        List<String> out = new ArrayList<>();
        for (Event e : App.EVENTS) out.add(e.type() + ":" + e.action() + (e.reason().isEmpty() ? "" : ":" + e.reason()));
        return out;
    }

    /** a multipart body with one field and one small file (well inside the 1 MB / 10 MB limits) */
    static HttpRequest.Builder upload(int port, String note) {
        String b = "xdefendSmokeBoundary";
        String body = "--" + b + "\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n" + note + "\r\n"
                + "--" + b + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\n"
                + "Content-Type: text/plain\r\n\r\n" + "x".repeat(4096) + "\r\n--" + b + "--\r\n";
        return get(port, "/upload").header("Content-Type", "multipart/form-data; boundary=" + b)
                .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8));
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "xdefend.mode=block")
    @TestMethodOrder(MethodOrderer.OrderAnnotation.class)
    class Block {
        @LocalServerPort int port;

        @BeforeEach void clear() { App.EVENTS.clear(); }

        @Test @Order(1) void cleanRequestIs200() throws Exception {
            var r = send(get(port, "/"));
            assertEquals(200, r.statusCode());
            assertEquals("hello", r.body());
            assertTrue(events().isEmpty(), events().toString());
        }

        @Test @Order(2) void attackProbeIsRefused() throws Exception {
            var r = send(get(port, "/?file=../../../../etc/passwd"));
            assertEquals(403, r.statusCode());
            assertFalse(r.body().contains("hello"));
            assertTrue(events().stream().anyMatch(e -> e.equals("rule_match:blocked")), events().toString());
        }

        @Test @Order(3) void multipartWithinLimitsReachesTheController() throws Exception {
            var r = send(upload(port, "hi"));
            assertEquals(200, r.statusCode(), r.body());
            assertEquals("got hi a.txt 4096", r.body());
        }

        @Test @Order(4) void attackInAMultipartFieldIsRefused() throws Exception {
            // the conformance case m-field-attack: a cloud metadata URL in a text field
            var r = send(upload(port, "http://169.254.169.254/latest/meta-data/"));
            assertEquals(403, r.statusCode(), r.body());
        }

        @Test @Order(5) void tripwireRefusesALeakingPage() throws Exception {
            var r = send(get(port, "/export"));
            assertEquals(403, r.statusCode());
            assertFalse(r.body().contains(App.MARKER));
            assertEquals(List.of("response_tripwire:blocked"), events());
        }

        @Test @Order(6) void tripwireScansTheErrorPage() throws Exception {
            // Spring Boot's /error page (include-message=always) repeats the exception message, marker included
            var r = send(get(port, "/boom").header("Accept", "application/json"));
            assertEquals(403, r.statusCode(), r.body());
            assertFalse(r.body().contains(App.MARKER));
            assertTrue(events().contains("response_tripwire:blocked"), events().toString());
        }

        @Test @Order(7) void asyncCleanIs200() throws Exception {
            var r = send(get(port, "/async"));
            assertEquals(200, r.statusCode());
            assertEquals("later", r.body());
        }

        @Test @Order(8) void asyncLeakIsRefusedOnTheAsyncDispatch() throws Exception {
            var r = send(get(port, "/async?leak=true"));
            Thread.sleep(200); // the async cycle's completion listener records after the body is sent
            // the REQUEST pass goes live when the async cycle starts (a not_scannable "async" event), but the filter is
            // registered for ASYNC too, so the DeferredResult is written on an ASYNC dispatch that passes the filter again:
            // that pass holds the body, finds the marker and refuses it
            List<String> ev = events();
            assertEquals(403, r.statusCode(), r.body());
            assertFalse(r.body().contains(App.MARKER));
            assertTrue(ev.contains("response_tripwire:blocked"), ev.toString());
        }

        @Test @Order(99) void decoyFirstTouchIs404ThenTheSourceIsBlocked() throws Exception {
            assertEquals(404, send(get(port, "/admin-old")).statusCode());
            assertTrue(events().contains("decoy_hit:blocked"), events().toString());
            var r = send(get(port, "/"));
            assertEquals(403, r.statusCode());
        }
    }

    @Nested
    @SpringBootTest(classes = App.class, webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "xdefend.mode=observe")
    @TestMethodOrder(MethodOrderer.OrderAnnotation.class)
    class Observe {
        @LocalServerPort int port;

        @BeforeEach void clear() { App.EVENTS.clear(); }

        @Test @Order(1) void attackProbeIsRecordedNotAnswered() throws Exception {
            var r = send(get(port, "/?file=../../../../etc/passwd"));
            assertEquals(200, r.statusCode());
            assertEquals("hello", r.body());
            assertTrue(events().stream().anyMatch(e -> e.equals("rule_match:observed")), events().toString());
        }

        @Test @Order(2) void tripwireDeliversAndRecords() throws Exception {
            var r = send(get(port, "/export"));
            assertEquals(200, r.statusCode());
            assertTrue(r.body().contains(App.MARKER));
            assertEquals(List.of("response_tripwire:observed"), events());
        }

        @Test @Order(3) void multipartWithinLimitsReachesTheController() throws Exception {
            var r = send(upload(port, "hi"));
            assertEquals(200, r.statusCode(), r.body());
            assertEquals("got hi a.txt 4096", r.body());
        }

        @Test @Order(99) void decoyIsRecordedAndTheSourceStillServed() throws Exception {
            assertEquals(404, send(get(port, "/admin-old")).statusCode());
            assertEquals(200, send(get(port, "/")).statusCode());
            // a decoy is a trap no real user touches: its event says "blocked" in either mode (as every port), but only
            // block mode refuses the source's next requests
            assertTrue(events().contains("decoy_hit:blocked"), events().toString());
        }
    }
}
