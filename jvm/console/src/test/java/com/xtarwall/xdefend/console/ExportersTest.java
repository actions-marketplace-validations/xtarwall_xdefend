package com.xtarwall.xdefend.console;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import com.xtarwall.xdefend.Event;
import com.xtarwall.xdefend.Info;
import com.xtarwall.xdefend.Mode;
import com.xtarwall.xdefend.Options;
import com.xtarwall.xdefend.XDefend;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The OTLP/HTTP logs and syslog RFC 5424 exporters (the JVM port of console/exporters.js): local fake endpoints only. */
class ExportersTest {
    static final String BOM = String.valueOf((char) 0xFEFF), RLO = String.valueOf((char) 0x202E), NEL = String.valueOf((char) 0x85);
    static final String EMOJI = new String(Character.toChars(0x1F600)), REPL = String.valueOf((char) 0xFFFD);
    static SSLContext serverCtx;
    static String caPem;

    final List<String> errs = Collections.synchronizedList(new ArrayList<>());

    /** a throwaway self-signed certificate for 127.0.0.1 (IP SAN only), made at test time with the JDK's keytool */
    @BeforeAll
    static void cert() throws Exception {
        Path dir = Files.createTempDirectory("xd-exp");
        File ks = dir.resolve("ks.p12").toFile();
        String keytool = System.getProperty("java.home") + File.separator + "bin" + File.separator + "keytool";
        run(keytool, "-genkeypair", "-alias", "s", "-keyalg", "EC", "-groupname", "secp256r1", "-dname", "CN=xdefend-test", "-ext", "san=ip:127.0.0.1",
                "-validity", "2", "-storetype", "PKCS12", "-keystore", ks.getPath(), "-storepass", "changeit", "-keypass", "changeit");
        caPem = run(keytool, "-exportcert", "-rfc", "-alias", "s", "-keystore", ks.getPath(), "-storepass", "changeit");
        KeyStore k = KeyStore.getInstance("PKCS12");
        try (InputStream in = new FileInputStream(ks)) { k.load(in, "changeit".toCharArray()); }
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(k, "changeit".toCharArray());
        serverCtx = SSLContext.getInstance("TLS");
        serverCtx.init(kmf.getKeyManagers(), null, null);
        ks.delete();
        dir.toFile().delete();
    }

    static String run(String... cmd) throws Exception {
        Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
        String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, p.waitFor(), out);
        return out;
    }

    /** real guard events (the way DecoyAndJsonTest gets them) */
    static Event event(String path) {
        List<Event> got = new ArrayList<>();
        XDefend g = XDefend.create(new Options().hints(false).mode(Mode.BLOCK).onEvent(got::add));
        g.decide(Info.of("GET", path).ip("203.0.113.9").header("authorization", "Bearer SECRET-TOKEN"));
        assertFalse(got.isEmpty(), "the guard emitted an event for " + path);
        return got.get(0);
    }

    static Map<String, Object> m(Object... kv) {
        Map<String, Object> f = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) f.put((String) kv[i], kv[i + 1]);
        return f;
    }

    static byte[] b(String s) { return s.getBytes(StandardCharsets.UTF_8); }

    // the same record gives the same bytes as console/test/exporters.test.js (and the Python, Go and Ruby golden tests)
    @Test
    void syslogFormatIsTheJavaScriptOne() {
        String a64 = "a".repeat(64);
        String got = Exporters.formatSyslog(new Exporters.Record(1767000000000.0, "high", "line\nbreak", m("type", "response", "path", "/a\"b]c\\", "identity.hash", a64)),
                new Exporters.SyslogFormat().hostname("web-1").procId("42"));
        assertArrayEquals(b("<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type=\"response\" path=\"/a\\\"b\\]c\\\\\" identity.hash=\"" + a64 + "\"] " + BOM + "linebreak"),
                Exporters.utf8(got));
        // no fields: "-" structured data; control, C1 and bidi characters never reach the message; an unknown severity is low
        assertArrayEquals(b("<109>1 1970-01-01T00:00:00.000Z - xdefend - event - " + BOM + "abc"),
                Exporters.utf8(Exporters.formatSyslog(new Exporters.Record(0, "nope", "a" + RLO + "b" + NEL + "c", null), null)));
        // SD names made safe; numbers as JavaScript writes them; objects left out
        String g2 = Exporters.formatSyslog(new Exporters.Record(0, "low", "", m("a=b c]\"", "x", "n", 1.5, "z", 0.0, "ts", 1767000000000.0, "skip", List.of(1))), null);
        assertTrue(g2.contains("[xdefend@32473 a_b_c__=\"x\" n=\"1.5\" z=\"0\" ts=\"1767000000000\"]"), g2);
        // a cut through a surrogate pair is U+FFFD, as JavaScript's slice + UTF-8 encoding gives; an emoji in an SD name is "__"
        assertArrayEquals(b("a".repeat(2047) + REPL), Exporters.utf8(Exporters.inert("a".repeat(2047) + EMOJI, 2048)));
        assertEquals("k__", Exporters.sdName("k" + EMOJI));
        assertArrayEquals(new byte[] {(byte) 0xEF, (byte) 0xBF, (byte) 0xBD}, Exporters.utf8(String.valueOf((char) 0xD800)), "a lone surrogate is never '?'");
    }

    static HttpServer http(int status, List<Map<String, String>> hits, CountDownLatch hold) throws Exception {
        HttpServer s = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        s.createContext("/", x -> {
            Map<String, String> h = new LinkedHashMap<>();
            h.put("path", x.getRequestURI().getPath());
            h.put("auth", x.getRequestHeaders().getFirst("Authorization"));
            h.put("ctype", x.getRequestHeaders().getFirst("Content-Type"));
            h.put("body", new String(x.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            hits.add(h);
            if (hold != null) try { hold.await(10, TimeUnit.SECONDS); } catch (InterruptedException ignored) { /* test end */ }
            if (status >= 300 && status < 400) x.getResponseHeaders().add("Location", "http://127.0.0.1:1/elsewhere");
            x.sendResponseHeaders(status, -1);
            x.close();
        });
        s.start();
        return s;
    }

    static String url(HttpServer s) { return "http://127.0.0.1:" + s.getAddress().getPort() + "/v1/logs"; }

    @Test
    void otlpPostsOtlpJsonWithAllowListedFields() throws Exception {
        List<Map<String, String>> hits = Collections.synchronizedList(new ArrayList<>());
        HttpServer s = http(200, hits, null);
        try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint(url(s)).header("Authorization", "Bearer COLLECTOR-KEY").onError(e -> errs.add(e.getMessage())))) {
            assertTrue(x.push(event("/.env")));
            assertTrue(x.push(event("/.git/config")));
            x.flush();
            assertEquals(new Exporters.Stats(0, 2, 0, 0), x.stats());
        } finally {
            s.stop(0);
        }
        assertEquals(1, hits.size());
        Map<String, String> h = hits.get(0);
        assertEquals("/v1/logs", h.get("path"));
        assertEquals("Bearer COLLECTOR-KEY", h.get("auth"));
        assertEquals("application/json", h.get("ctype"));
        String body = h.get("body");
        assertTrue(body.startsWith("{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"xdefend\"}}]},\"scopeLogs\":[{\"scope\":{\"name\":\"xdefend\"},\"logRecords\":[{\"timeUnixNano\":\""), body);
        assertTrue(body.contains("{\"key\":\"xdefend.path\",\"value\":{\"stringValue\":\"/.env\"}}"), body);
        assertTrue(body.contains("{\"key\":\"xdefend.ip\",\"value\":{\"stringValue\":\"203.0.113.9\"}}"), body);
        assertTrue(body.contains("\"severityText\":\"WARN\"") || body.contains("\"severityText\":\"INFO\""), body);
        assertFalse(body.contains("SECRET-TOKEN") || body.contains("COLLECTOR-KEY"), "no request header or collector key in the body");
        assertTrue(errs.isEmpty(), errs.toString());
    }

    @Test
    void otlpHttpsOnlyNoCredentialsNoCrlfHeaders() {
        assertThrows(IllegalArgumentException.class, () -> Exporters.otlp(new Exporters.OtlpOptions().endpoint("http://collector.example/v1/logs")), "plain http off loopback");
        assertThrows(IllegalArgumentException.class, () -> Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://u:p@collector.example/v1/logs")));
        assertThrows(IllegalArgumentException.class, () -> Exporters.otlp(new Exporters.OtlpOptions().endpoint("/v1/logs")));
        assertThrows(IllegalArgumentException.class, () -> Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://c.example/").header("X-A", "v\r\nX-Evil: 1")));
        assertThrows(IllegalArgumentException.class, () -> Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://c.example/").header("Bad Name", "v")));
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class, () -> Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://c.example/").header("Host", "other.example")));
        assertFalse(e.getMessage().contains("other.example"), "the value is never echoed");
        String prev = System.setProperty("jdk.internal.httpclient.disableHostnameVerification", "true");
        try {
            assertThrows(IllegalArgumentException.class, () -> Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://c.example/")));
        } finally {
            if (prev == null) System.clearProperty("jdk.internal.httpclient.disableHostnameVerification");
            else System.setProperty("jdk.internal.httpclient.disableHostnameVerification", prev);
        }
    }

    @Test
    void otlpRedirectNeverFollowedErrorsNameTheHostOnly() throws Exception {
        List<Map<String, String>> hits = Collections.synchronizedList(new ArrayList<>());
        HttpServer s = http(302, hits, null);
        String where = "127.0.0.1:" + s.getAddress().getPort();
        try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint(url(s) + "?token=QUERY-SECRET").header("Authorization", "Bearer COLLECTOR-KEY").onError(e -> errs.add(e.getMessage())))) {
            x.push(event("/.env"));
            x.flush();
            assertEquals(1, x.stats().failed());
        } finally {
            s.stop(0);
        }
        assertEquals(1, hits.size(), "the redirect is never followed");
        String all = String.join("\n", errs);
        assertTrue(all.contains("HTTP 302 from " + where), all);
        assertFalse(all.contains("QUERY-SECRET") || all.contains("COLLECTOR-KEY") || all.contains("/.env"), all);
        errs.clear();
        // a dead collector: the batch is dropped, the error names the host only
        try (ServerSocket dead = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            int port = dead.getLocalPort();
            dead.close();
            try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint("http://127.0.0.1:" + port + "/v1/logs").onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.flush();
                assertEquals(1, x.stats().failed());
            }
            assertTrue(String.join("\n", errs).contains("request to 127.0.0.1:" + port + " failed"), errs.toString());
        }
    }

    // one total deadline: a collector that takes the request and never answers fails the batch at the timeout
    @Test
    void otlpOneTotalDeadlineAndBoundedQueue() throws Exception {
        List<Map<String, String>> hits = Collections.synchronizedList(new ArrayList<>());
        CountDownLatch hold = new CountDownLatch(1);
        HttpServer s = http(200, hits, hold);
        try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint(url(s)).timeoutMs(400).maxQueue(2).batchSize(1).flushMs(10).onError(e -> errs.add(e.getMessage())))) {
            Event ev = event("/.env");
            long t0 = System.nanoTime();
            int ok = 0;
            for (int i = 0; i < 10; i++) if (x.push(ev)) ok++;
            assertTrue((System.nanoTime() - t0) / 1_000_000 < 300, "push never waits");
            assertTrue(ok <= 3, "two queued plus at most one already taken by the sender: " + ok);
            assertTrue(x.stats().dropped() >= 7);
            long t1 = System.nanoTime();
            x.flush();
            long ms = (System.nanoTime() - t1) / 1_000_000;
            assertTrue(ms < 400 * 4 + 1500, "flush bounded by the deadline per batch: " + ms);
        } finally {
            hold.countDown();
            s.stop(0);
        }
        String all = String.join("\n", errs);
        assertEquals(1, errs.stream().filter(m -> m.contains("queue full")).count(), all);
        assertTrue(all.contains("timed out after 400 ms"), all);
    }

    HttpsServer https(List<String> hits) throws Exception {
        HttpsServer s = HttpsServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        s.setHttpsConfigurator(new HttpsConfigurator(serverCtx));
        s.createContext("/", x -> { hits.add(x.getRequestURI().getPath()); x.getRequestBody().readAllBytes(); x.sendResponseHeaders(204, -1); x.close(); });
        s.start();
        return s;
    }

    @Test
    void otlpTlsIsVerifiedAndCaTrustsAPrivateCaForThisExporterOnly() throws Exception {
        List<String> hits = Collections.synchronizedList(new ArrayList<>());
        HttpsServer s = https(hits);
        int port = s.getAddress().getPort();
        try {
            try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://127.0.0.1:" + port + "/v1/logs").onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.flush();
                assertEquals(1, x.stats().failed(), "an unknown CA is refused");
            }
            try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://localhost:" + port + "/v1/logs").ca(caPem).onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.flush();
                assertEquals(1, x.stats().failed(), "the CA is right but the name is not: refused");
            }
            assertTrue(hits.isEmpty());
            try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint("https://127.0.0.1:" + port + "/v1/logs").ca(caPem).onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.flush();
                assertEquals(1, x.stats().sent(), errs.toString());
            }
            assertEquals(List.of("/v1/logs"), hits);
            // the private CA never reached the JVM default trust
            javax.net.ssl.HttpsURLConnection c = (javax.net.ssl.HttpsURLConnection) new java.net.URL("https://127.0.0.1:" + port + "/").openConnection(java.net.Proxy.NO_PROXY);
            c.setConnectTimeout(2000);
            c.setReadTimeout(2000);
            assertThrows(javax.net.ssl.SSLException.class, c::getResponseCode);
        } finally {
            s.stop(0);
        }
    }

    static List<String> frames(byte[] buf) {
        List<String> out = new ArrayList<>();
        int i = 0;
        while (i < buf.length) {
            int sp = i;
            while (buf[sp] != ' ') sp++;
            int n = Integer.parseInt(new String(buf, i, sp - i, StandardCharsets.US_ASCII));
            out.add(new String(buf, sp + 1, n, StandardCharsets.UTF_8));
            i = sp + 1 + n;
        }
        return out;
    }

    @Test
    void syslogPlainTcpLoopbackOnlyAndFramesArrive() throws Exception {
        assertThrows(IllegalArgumentException.class, () -> Exporters.syslog(new Exporters.SyslogOptions().host("logs.example").plainTcp(true)));
        assertThrows(IllegalArgumentException.class, () -> Exporters.syslog(new Exporters.SyslogOptions().host("bad host")));
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        try (ServerSocket srv = new ServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            Thread t = new Thread(() -> {
                try (Socket c = srv.accept(); InputStream in = c.getInputStream()) { in.transferTo(got); } catch (Exception ignored) { /* test end */ }
            });
            t.start();
            Event cut = event("/.env;jsessionid=SESSION-SECRET");
            try (Exporters.Exporter x = Exporters.syslog(new Exporters.SyslogOptions().host("127.0.0.1").port(srv.getLocalPort()).plainTcp(true).hostname("web-1").batchSize(2)
                    .fields((ev, path) -> { Map<String, Object> f = Exporters.defaultFields(ev, path); f.put("raw", ev.path()); f.put("seen", path); return f; })
                    .onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.push(cut);
                x.flush();
                assertEquals(2, x.stats().sent(), errs.toString());
            }
            t.join(5000);
        }
        List<String> fr = frames(got.toByteArray());
        assertEquals(2, fr.size());
        assertTrue(fr.get(0).matches("^<\\d+>1 \\d{4}-\\d\\d-\\d\\dT\\d\\d:\\d\\d:\\d\\d\\.\\d{3}Z web-1 xdefend \\d+ \\w+ \\[xdefend@32473 .*"), fr.get(0));
        assertTrue(fr.get(1).contains("seen=\"/.env\""), "formatters get the cut path: " + fr.get(1));
        assertFalse(new String(got.toByteArray(), StandardCharsets.UTF_8).contains("SECRET-TOKEN"));
    }

    @Test
    void syslogTlsRefusesAnUnknownCertificateAndAWrongNameAndAcceptsItsCa() throws Exception {
        ByteArrayOutputStream got = new ByteArrayOutputStream();
        try (SSLServerSocket srv = (SSLServerSocket) serverCtx.getServerSocketFactory().createServerSocket(0, 5, InetAddress.getLoopbackAddress())) {
            Thread t = new Thread(() -> {
                for (int i = 0; i < 3; i++) {
                    try (Socket c = srv.accept(); InputStream in = c.getInputStream()) { in.transferTo(got); } catch (Exception ignored) { /* a refused handshake */ }
                }
            });
            t.start();
            int port = srv.getLocalPort();
            try (Exporters.Exporter x = Exporters.syslog(new Exporters.SyslogOptions().host("127.0.0.1").port(port).onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.flush();
                assertEquals(1, x.stats().failed(), "an unknown CA is refused");
            }
            try (Exporters.Exporter x = Exporters.syslog(new Exporters.SyslogOptions().host("127.0.0.1").port(port).ca(caPem).serverName("logs.example").onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.flush();
                assertEquals(1, x.stats().failed(), "the CA is right but the name is not: refused");
            }
            try (Exporters.Exporter x = Exporters.syslog(new Exporters.SyslogOptions().host("127.0.0.1").port(port).ca(caPem).hostname("web-1").onError(e -> errs.add(e.getMessage())))) {
                x.push(event("/.env"));
                x.flush();
                assertEquals(1, x.stats().sent(), errs.toString());
            }
            t.join(5000);
        }
        List<String> fr = frames(got.toByteArray());
        assertEquals(1, fr.size());
        assertTrue(fr.get(0).contains(" web-1 xdefend "), fr.get(0));
        assertTrue(String.join("\n", errs).contains("127.0.0.1:"), errs.toString());
    }

    // a server that accepts and never reads: the write is cut at the one deadline, flush and close return
    @Test
    void syslogWriteHasOneDeadline() throws Exception {
        try (ServerSocket srv = new ServerSocket()) {
            srv.setReceiveBufferSize(1024);
            srv.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 5);
            List<Socket> keep = Collections.synchronizedList(new ArrayList<>());
            Thread t = new Thread(() -> { try { keep.add(srv.accept()); } catch (Exception ignored) { /* test end */ } });
            t.start();
            String big = "x".repeat(2048);
            Exporters.Exporter x = Exporters.syslog(new Exporters.SyslogOptions().host("127.0.0.1").port(srv.getLocalPort()).plainTcp(true).timeoutMs(500).batchSize(1000).maxQueue(5000)
                    .describe((ev, p) -> big).fields((ev, p) -> m("a", big, "b", big, "c", big, "d", big)).onError(e -> errs.add(e.getMessage())));
            Event ev = event("/.env");
            for (int i = 0; i < 4000; i++) x.push(ev);
            long t0 = System.nanoTime();
            x.flush();
            x.close();
            long ms = (System.nanoTime() - t0) / 1_000_000;
            assertTrue(ms < 4 * 500 + 2000, "flush + close bounded: " + ms);
            assertTrue(x.stats().failed() > 0, x.stats().toString());
            assertTrue(String.join("\n", errs).contains("timed out after 500 ms (127.0.0.1:" + srv.getLocalPort() + ")"), errs.toString());
            for (Socket s : keep) s.close();
            t.join(2000);
        }
    }

    @Test
    void formatterThrowDropsTheEventOnly() throws Exception {
        List<Map<String, String>> hits = Collections.synchronizedList(new ArrayList<>());
        HttpServer s = http(200, hits, null);
        int[] n = {0};
        try (Exporters.Exporter x = Exporters.otlp(new Exporters.OtlpOptions().endpoint(url(s)).describe((ev, p) -> { if (n[0]++ == 0) throw new IllegalStateException("boom"); return "ok " + p; })
                .onError(e -> { errs.add(e.getMessage()); throw new IllegalStateException("onError may throw"); }))) {
            assertFalse(x.push(event("/.env")));
            assertTrue(x.push(event("/.env")));
            x.flush();
            assertEquals(new Exporters.Stats(0, 1, 1, 0), x.stats());
            x.close();
            assertFalse(x.push(event("/.env")), "closed");
        } finally {
            s.stop(0);
        }
        assertTrue(errs.get(0).contains("formatter threw"), errs.toString());
    }
}
