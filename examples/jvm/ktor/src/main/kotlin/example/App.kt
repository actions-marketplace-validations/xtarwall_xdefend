package example

import com.xtarwall.xdefend.DecoyGuard
import com.xtarwall.xdefend.Event
import com.xtarwall.xdefend.Info
import com.xtarwall.xdefend.Mode
import com.xtarwall.xdefend.Options
import com.xtarwall.xdefend.Response
import com.xtarwall.xdefend.XDefend
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.content.PartData
import io.ktor.http.content.forEachPart
import io.ktor.server.application.Application
import io.ktor.server.application.ApplicationCall
import io.ktor.server.application.ApplicationCallPipeline
import io.ktor.server.application.call // Ktor 3: `call` inside an interceptor is this extension
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.request.httpMethod
import io.ktor.server.request.receiveMultipart
import io.ktor.server.request.receiveText
import io.ktor.server.request.uri
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import io.ktor.utils.io.jvm.javaio.toInputStream
import java.util.concurrent.ConcurrentLinkedQueue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/** every guard event, for the smoke test (a real app logs them or sends them on) */
val EVENTS = ConcurrentLinkedQueue<Event>()

fun main() {
    embeddedServer(Netty, port = 8080) { module(Mode.BLOCK) }.start(wait = true)
}

/** what the guard sees of a request: the raw target, every header value and the peer address */
fun infoOf(call: ApplicationCall): Info {
    val r = call.request
    // the TCP peer (r.local), not r.origin: origin trusts X-Forwarded-For once the ForwardedHeaders plugin is installed
    val info = Info.of(r.httpMethod.value, r.uri).ip(r.local.remoteAddress)
    r.headers.forEach { name, values -> info.headerValues(name, values) }
    return info
}

/** the guard's answer (403 / 404 / 429 ...), with its headers (Retry-After) */
suspend fun ApplicationCall.answer(it: Response) {
    it.headers().forEach { (name, value) -> response.header(name, value) }
    respondText(it.text(), ContentType.parse(Response.contentType()), HttpStatusCode.fromValue(it.status()))
}

fun Application.module(mode: Mode = Mode.BLOCK) {
    val guard = XDefend.create(Options()
        .mode(mode)                                                     // default OBSERVE: record, never answer
        .decoys(DecoyGuard.builder().route("d1", "/admin-old").build()) // optional: a path no page links to
        .onEvent { EVENTS.add(it) })                                    // optional, local only

    // before routing: the target and headers of every request
    intercept(ApplicationCallPipeline.Plugins) {
        guard.decide(infoOf(call)).respond()?.let { call.answer(it); finish() }
    }

    routing {
        get("/") { call.respondText("hello") }

        // a body the guard has not seen: the handler reads it, then asks the guard before acting on it
        post("/api/notes") {
            val text = call.receiveText()
            guard.decide(infoOf(call).jsonBody(text)).respond()?.let { return@post call.answer(it) }
            call.respondText("saved ${text.length}")
        }

        // multipart: the handler parses the parts with Ktor, then hands the guard the form fields it parsed
        post("/upload") {
            val fields = LinkedHashMap<String, Any>()
            var file = ""
            var size = 0
            call.receiveMultipart().forEachPart { part ->
                when (part) {
                    is PartData.FormItem -> fields[part.name ?: ""] = part.value
                    is PartData.FileItem -> {
                        file = part.originalFileName ?: ""
                        size = part.provider().toInputStream().use { it.readBytes().size }
                    }
                    else -> {}
                }
                part.dispose()
            }
            guard.decide(infoOf(call).parsedBody(fields)).respond()?.let { return@post call.answer(it) }
            call.respondText("got ${fields["note"]} $file $size")
        }

        // a coroutine that suspends and answers later on another thread: the interceptor decided before it ran
        get("/async") {
            val text = withContext(Dispatchers.Default) {
                delay(20)
                "later"
            }
            call.respondText(text)
        }
    }
}
