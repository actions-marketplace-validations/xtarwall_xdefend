package example

import com.xtarwall.xdefend.Mode
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.AfterAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.MethodOrderer
import org.junit.jupiter.api.Order
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestMethodOrder

/**
 * The real app on Netty (a random port), driven over real HTTP: no mocks. One server in block mode, one in observe
 * mode. The guard's peer address is the loopback for every request, so the decoy test (it blocks the source) runs last.
 */
@TestMethodOrder(MethodOrderer.OrderAnnotation::class)
class SmokeTest {
    companion object {
        private val http: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()
        private val servers = ArrayList<EmbeddedServer<*, *>>()
        private var block = 0
        private var observe = 0
        private var readme = 0

        private fun start(mode: Mode?): Int {
            val s = embeddedServer(Netty, port = 0, host = "127.0.0.1") {
                if (mode != null) module(mode)
                else { // the README's block (Readme.kt) as it stands
                    xdefend()
                    routing { get("/") { call.respondText("hello") } }
                }
            }.start(wait = false)
            servers.add(s)
            return runBlocking { s.engine.resolvedConnectors().first().port }
        }

        @JvmStatic @BeforeAll fun up() {
            block = start(Mode.BLOCK)
            observe = start(Mode.OBSERVE)
            readme = start(null)
        }

        @JvmStatic @AfterAll fun down() {
            servers.forEach { it.stop(100, 1000) }
        }
    }

    private fun send(b: HttpRequest.Builder): HttpResponse<String> =
        http.send(b.timeout(Duration.ofSeconds(10)).build(), HttpResponse.BodyHandlers.ofString())

    private fun get(port: Int, target: String) = HttpRequest.newBuilder(URI.create("http://127.0.0.1:$port$target"))

    private fun events() = EVENTS.map { it.type() + ":" + it.action() }

    /** a multipart body with one field and one small file */
    private fun upload(port: Int, note: String): HttpRequest.Builder {
        val b = "xdefendSmokeBoundary"
        val body = "--$b\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n$note\r\n" +
            "--$b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\n" +
            "x".repeat(4096) + "\r\n--$b--\r\n"
        return get(port, "/upload").header("Content-Type", "multipart/form-data; boundary=$b")
            .POST(HttpRequest.BodyPublishers.ofString(body))
    }

    @BeforeEach fun clear() = EVENTS.clear()

    @Test @Order(1) fun cleanRequestIs200() {
        val r = send(get(block, "/"))
        assertEquals(200, r.statusCode())
        assertEquals("hello", r.body())
        assertTrue(events().isEmpty(), events().toString())
    }

    @Test @Order(2) fun attackProbeIsRefusedInBlockMode() {
        val r = send(get(block, "/?file=../../../../etc/passwd"))
        assertEquals(403, r.statusCode())
        assertFalse(r.body().contains("hello"))
        assertTrue(r.headers().firstValue("Content-Type").orElse("").startsWith("text/plain"))
        assertTrue(events().contains("rule_match:blocked"), events().toString())
    }

    @Test @Order(3) fun attackProbeIsRecordedInObserveMode() {
        val r = send(get(observe, "/?file=../../../../etc/passwd"))
        assertEquals(200, r.statusCode())
        assertEquals("hello", r.body())
        assertTrue(events().contains("rule_match:observed"), events().toString())
    }

    @Test @Order(4) fun jsonBodyAttackIsRefused() {
        val ok = send(get(block, "/api/notes").header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("""{"note":"hi"}""")))
        assertEquals(200, ok.statusCode(), ok.body())
        val r = send(get(block, "/api/notes").header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofString("""{"url":"http://169.254.169.254/latest/meta-data/"}""")))
        assertEquals(403, r.statusCode(), r.body())
    }

    @Test @Order(5) fun multipartWithinLimitsReachesTheHandler() {
        for (port in listOf(block, observe)) {
            val r = send(upload(port, "hi"))
            assertEquals(200, r.statusCode(), r.body())
            assertEquals("got hi a.txt 4096", r.body())
        }
    }

    @Test @Order(6) fun attackInAMultipartFieldIsRefused() {
        val r = send(upload(block, "http://169.254.169.254/latest/meta-data/"))
        assertEquals(403, r.statusCode(), r.body())
    }

    @Test @Order(7) fun coroutineRouteIsGuarded() {
        val ok = send(get(block, "/async"))
        assertEquals(200, ok.statusCode())
        assertEquals("later", ok.body())
        assertEquals(403, send(get(block, "/async?file=../../../../etc/passwd")).statusCode())
    }

    @Test @Order(8) fun readmeBlockRunsAsWritten() {
        val ok = send(get(readme, "/"))
        assertEquals(200, ok.statusCode())
        assertEquals("hello", ok.body())
        val r = send(get(readme, "/?file=../../../../etc/passwd"))
        assertEquals(403, r.statusCode())
        assertTrue(r.headers().firstValue("Content-Type").orElse("").startsWith("text/plain"))
    }

    @Test @Order(9) fun readmeBlockIsReadmeKt() {
        val kt = File("src/main/kotlin/example/Readme.kt").readText()
        for (path in listOf("../../../jvm/README.md", "../../../README.md")) { // the jvm README and the repo's main guide
            val md = File(path).readText()
            val start = md.indexOf("```kotlin\nimport com.xtarwall")
            assertTrue(start >= 0, "$path has no Ktor block")
            val block = md.substring(start + "```kotlin\n".length, md.indexOf("```", start + 5))
            assertTrue(kt.endsWith(block), "Readme.kt differs from $path's Ktor block: keep them the same")
        }
    }

    @Test @Order(99) fun decoyFirstTouchIs404ThenTheSourceIsBlocked() {
        assertEquals(404, send(get(block, "/admin-old")).statusCode())
        assertTrue(events().contains("decoy_hit:blocked"), events().toString())
        assertEquals(403, send(get(block, "/")).statusCode())
        // observe mode: the decoy is recorded, the source is still served
        assertEquals(404, send(get(observe, "/admin-old")).statusCode())
        assertEquals(200, send(get(observe, "/")).statusCode())
    }
}
