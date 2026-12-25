// jvm/README.md's Ktor block, word for word (SmokeTest checks it on a real server; keep the two the same)
package example

import com.xtarwall.xdefend.*
import io.ktor.http.*
import io.ktor.server.application.*   // in Ktor 3 `call` inside an interceptor is an extension imported from here
import io.ktor.server.request.*
import io.ktor.server.response.*

fun Application.xdefend() {   // call it from your module, before routing
    val guard = XDefend.create(Options().mode(Mode.BLOCK))
    intercept(ApplicationCallPipeline.Plugins) {
        val r = call.request
        // the TCP peer (r.local), not r.origin: origin trusts X-Forwarded-For once the ForwardedHeaders plugin is installed
        val info = Info.of(r.httpMethod.value, r.uri).ip(r.local.remoteAddress)
        r.headers.forEach { name, values -> info.headerValues(name, values) }
        guard.decide(info).respond()?.let {
            it.headers().forEach { (name, value) -> call.response.header(name, value) } // Retry-After on a 429
            call.respondText(it.text(), ContentType.parse(Response.contentType()), HttpStatusCode.fromValue(it.status()))
            finish()
        }
    }
}
