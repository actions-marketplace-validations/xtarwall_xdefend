package example;

import com.xtarwall.xdefend.DecoyGuard;
import com.xtarwall.xdefend.Event;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.XDefend;
import com.xtarwall.xdefend.servlet.XDefendFilter;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.MultipartConfigElement;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentLinkedQueue;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.core.Ordered;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.context.request.async.DeferredResult;
import org.springframework.web.multipart.MultipartFile;

/** A minimal Spring Boot 3 app with XDefend in front of it, wired as jvm/README.md shows. */
@SpringBootApplication
@RestController
public class App {
    /** a honey-marker no real page carries: a response that holds it is refused (block mode) */
    public static final String MARKER = "AKIA_CANARY_7f3a9b2c4d";
    /** every guard event, for the smoke test (a real app logs them or sends them on) */
    public static final Queue<Event> EVENTS = new ConcurrentLinkedQueue<>();

    public static void main(String[] args) {
        SpringApplication.run(App.class, args);
    }

    @Bean
    FilterRegistrationBean<XDefendFilter> xdefend(@Value("${xdefend.mode:block}") String mode) {
        var f = new XDefendFilter(XDefend.create(new Options()
                .mode("observe".equals(mode) ? Mode.OBSERVE : Mode.BLOCK)
                .decoys(DecoyGuard.builder().route("d1", "/admin-old").build()) // optional: a path no page links to
                .responseTripwire(List.of(MARKER))                             // optional: refuse a response carrying it
                .onEvent(EVENTS::add)))                                        // optional, local only
            .defaultCharset("UTF-8")                                                   // as CharacterEncodingFilter sets it
            .multipartConfig(new MultipartConfigElement("", 1L << 20, 10L << 20, 0)); // your spring.servlet.multipart limits
        var r = new FilterRegistrationBean<>(f);
        r.setOrder(Ordered.HIGHEST_PRECEDENCE);
        r.setDispatcherTypes(DispatcherType.REQUEST, DispatcherType.ERROR, DispatcherType.ASYNC); // error pages pass the filter too
        return r;
    }

    @GetMapping("/")
    String hello(@RequestParam(required = false) String file) {
        return "hello";
    }

    /** a page that leaks the planted marker (a data dump): the tripwire refuses it in block mode */
    @GetMapping("/export")
    String export() {
        return "rows: " + MARKER;
    }

    @PostMapping("/upload")
    String upload(@RequestParam("note") String note, @RequestParam("file") MultipartFile file) throws Exception {
        return "got " + note + " " + file.getOriginalFilename() + " " + file.getBytes().length;
    }

    /** Spring MVC async: the answer is written on an ASYNC dispatch after the request thread returned */
    @GetMapping("/async")
    DeferredResult<String> async(@RequestParam(defaultValue = "false") boolean leak) {
        DeferredResult<String> d = new DeferredResult<>(5000L);
        CompletableFuture.runAsync(() -> d.setResult(leak ? "rows: " + MARKER : "later"));
        return d;
    }

    /** an exception the app throws: Spring Boot's /error page runs on an ERROR dispatch */
    @GetMapping("/boom")
    String boom() {
        throw new IllegalStateException("boom " + MARKER);
    }
}
