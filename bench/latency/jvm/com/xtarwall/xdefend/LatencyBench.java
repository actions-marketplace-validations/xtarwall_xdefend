package com.xtarwall.xdefend;

// Latency micro-bench for the JVM guard (Java/Kotlin): the per-request cost of XDefend.decide(info), the one call the
// servlet filter (and the Spring Boot / Ktor wiring) makes per request. Not part of the Maven artifact: it lives outside
// jvm/ and sits in the guard's package only to build each request exactly as jvm/src/test/.../ConformanceTest.java does
// (package-private Js.jsonParse and Info.body). From the repo root:
//
//   (cd jvm && mvn -q -DskipTests compile)
//   javac -d "$TMP/b" -cp jvm/target/classes:<re2j jar> bench/latency/jvm/com/xtarwall/xdefend/LatencyBench.java
//   java -cp "$TMP/b":jvm/target/classes:<re2j jar> com.xtarwall.xdefend.LatencyBench [--passes 50] [--warmup 10] [--out FILE]
//
// (.github/workflows/latency-bench.yml does exactly this.) Method: the same as bench/latency/js.mjs (read its header) and
// docs/LATENCY.md: the conformance corpus in file order, ONE long-lived guard (block, contain on, hints off, no reporter,
// other options default), the conformance decoys (blockSeconds 0), an injected clock (+60,000 ms per call), validation
// before and after timing, warm-up, then N passes timing each request with the guard and then with a no-op of the same
// shape (the "guard off" baseline). A fresh Info is built for every call on BOTH sides, before the timer starts (an Info
// is a mutable object: reusing one could let the guard skip work it does per request). Microseconds, rounded UP.

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.lang.management.ManagementFactory;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public final class LatencyBench {
    static Js.JsObject o(Object v) { return (Js.JsObject) v; }

    @SuppressWarnings("unchecked")
    static List<Object> l(Object v) { return v == null || v == Js.NULL ? new ArrayList<>() : (List<Object>) v; }

    static String s(Object v) { return v == null || v == Js.NULL ? null : (String) v; }

    static String arg(String[] a, String name, String dflt) {
        for (int i = 0; i + 1 < a.length; i++) if (a[i].equals("--" + name)) return a[i + 1];
        return dflt;
    }

    /** a case's request as decide() takes it: exactly ConformanceTest.info() */
    static Info info(Js.JsObject r) {
        Info in = Info.of(s(r.get("method")), s(r.get("url")));
        Object h = r.get("headers");
        if (h instanceof Js.JsObject) {
            Js.JsObject hh = (Js.JsObject) h;
            for (int i = 0; i < hh.size(); i++) {
                String k = hh.keys.get(i);
                if (k.equals(k.toLowerCase(Locale.ROOT))) in.header(k, (String) hh.vals.get(i));
            }
        }
        in.ip(s(r.get("ip")));
        Object b = r.get("body");
        if (b != null && b != Js.NULL) in.body = b;
        return in;
    }

    static boolean same(Decision d, Js.JsObject want) {
        if (!java.util.Objects.equals(d.rule(), s(want.get("rule")))) return false;
        Object wr = want.get("respond");
        boolean wantPass = wr == null || wr == Js.NULL;
        if ((d.respond() == null) != wantPass) return false;
        if (wantPass) return true;
        return d.respond().status() == Spec.num(o(wr).get("status")) && d.respond().text().equals(o(wr).get("text"));
    }

    static final Decision PASS_DECISION = null;

    static Decision off(Info in) { return PASS_DECISION; }

    static double up(double x) { return Math.ceil(x * 10) / 10; }

    static double[] stats(double[] arr) { // n, p50, p95, p99, max, mean
        double[] s = arr.clone();
        Arrays.sort(s);
        double sum = 0;
        for (double x : s) sum += x;
        return new double[] {s.length, pct(s, 0.5), pct(s, 0.95), pct(s, 0.99), s[s.length - 1], sum / s.length};
    }

    static double pct(double[] s, double q) { return s[Math.max(0, (int) Math.ceil(q * s.length) - 1)]; }

    static final String[] KEYS = {"p50", "p95", "p99", "max", "mean"};

    static Map<String, Object> rounded(double[] st) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("n", (long) st[0]);
        for (int k = 0; k < KEYS.length; k++) m.put(KEYS[k], up(st[k + 1]));
        return m;
    }

    static List<Double> loadavg() {
        try {
            Path p = Paths.get("/proc/loadavg");
            if (Files.exists(p)) {
                String[] f = new String(Files.readAllBytes(p), StandardCharsets.UTF_8).trim().split("\\s+");
                return Arrays.asList(r2(f[0]), r2(f[1]), r2(f[2]));
            }
            double one = ManagementFactory.getOperatingSystemMXBean().getSystemLoadAverage();
            return one < 0 ? null : Arrays.asList(Math.round(one * 100) / 100.0);
        } catch (Exception e) {
            return null;
        }
    }

    static double r2(String x) { return Math.round(Double.parseDouble(x) * 100) / 100.0; }

    static String cpuModel() {
        try {
            Path p = Paths.get("/proc/cpuinfo");
            if (Files.exists(p)) {
                for (String line : Files.readAllLines(p, StandardCharsets.UTF_8)) if (line.startsWith("model name")) return line.split(":", 2)[1].trim();
            }
            if (System.getProperty("os.name").toLowerCase(Locale.ROOT).contains("mac")) {
                Process pr = new ProcessBuilder("sysctl", "-n", "machdep.cpu.brand_string").start();
                try (BufferedReader r = new BufferedReader(new InputStreamReader(pr.getInputStream(), StandardCharsets.UTF_8))) {
                    String line = r.readLine();
                    if (line != null && !line.isEmpty()) return line.trim();
                }
            }
        } catch (Exception e) {
            // fall through
        }
        return "unknown";
    }

    // a small JSON writer for the result file (strings, numbers, booleans, lists, maps)
    static void json(StringBuilder b, Object v, String ind) {
        if (v == null) b.append("null");
        else if (v instanceof String) {
            b.append('"');
            for (char c : ((String) v).toCharArray()) {
                if (c == '"' || c == '\\') b.append('\\').append(c);
                else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
                else b.append(c);
            }
            b.append('"');
        } else if (v instanceof Double) {
            double d = (Double) v;
            b.append(d == Math.rint(d) && Math.abs(d) < 1e15 ? String.valueOf((long) d) : String.valueOf(d));
        } else if (v instanceof Number || v instanceof Boolean) b.append(v);
        else if (v instanceof List) {
            List<?> x = (List<?>) v;
            b.append('[');
            for (int i = 0; i < x.size(); i++) {
                b.append(i == 0 ? "\n" : ",\n").append(ind).append(' ');
                json(b, x.get(i), ind + " ");
            }
            b.append(x.isEmpty() ? "]" : "\n" + ind + "]");
        } else {
            Map<?, ?> x = (Map<?, ?>) v;
            b.append('{');
            int i = 0;
            for (Map.Entry<?, ?> e : x.entrySet()) {
                b.append(i++ == 0 ? "\n" : ",\n").append(ind).append(' ');
                json(b, String.valueOf(e.getKey()), ind + " ");
                b.append(": ");
                json(b, e.getValue(), ind + " ");
            }
            b.append(x.isEmpty() ? "}" : "\n" + ind + "}");
        }
    }

    static Map<String, Object> map(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
        return m;
    }

    public static void main(String[] a) throws Exception {
        int passes = Integer.parseInt(arg(a, "passes", "50")), warmup = Integer.parseInt(arg(a, "warmup", "10"));
        Path root = Paths.get(arg(a, "root", ".")).toAbsolutePath().normalize();
        String out = arg(a, "out", root.resolve("bench/latency/results-jvm.json").toString());
        byte[] raw = Files.readAllBytes(root.resolve("conformance/cases.json"));
        Js.JsObject cases = o(Js.jsonParse(new String(raw, StandardCharsets.UTF_8)));
        Js.JsObject dd = o(cases.get("decoys"));
        DecoyGuard.Builder db = DecoyGuard.builder().blockSeconds(0);
        for (Object r : l(dd.get("routes"))) db.route(s(o(r).get("decoyId")), s(o(r).get("path")));
        for (Object r : l(dd.get("canaries"))) db.canary(s(o(r).get("decoyId")), s(o(r).get("sha256")));
        for (Object r : l(dd.get("records"))) db.record(s(o(r).get("decoyId")), s(o(r).get("ref")));
        double[] clock = {1_700_000_000_000.0};
        XDefend guard = XDefend.create(new Options().mode(Mode.BLOCK).contain(true).hints(false).decoys(db.build()).now(() -> clock[0] += 60_000.0));

        List<Object> rc = l(cases.get("requests"));
        int n = rc.size();
        Js.JsObject[] req = new Js.JsObject[n], want = new Js.JsObject[n];
        String[] cls = new String[n], id = new String[n];
        for (int i = 0; i < n; i++) {
            Js.JsObject c = o(rc.get(i));
            req[i] = o(c.get("request"));
            want[i] = o(c.get("block"));
            boolean rule = s(want[i].get("rule")) != null, resp = want[i].get("respond") != null && want[i].get("respond") != Js.NULL;
            cls[i] = rule ? "attack" : resp ? "decoy" : "benign";
            id[i] = s(c.get("id"));
        }
        List<Double> load0 = loadavg();
        for (String when : new String[] {"before", null}) {
            if (when == null) break;
            List<String> bad = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                Decision d = guard.decide(info(req[i]));
                if (!same(d, want[i])) bad.add(id[i] + ": got " + d + " want " + Js.jsonStringify(want[i]));
            }
            if (!bad.isEmpty()) {
                System.err.println("validation failed " + when + " timing (" + bad.size() + "):\n" + String.join("\n", bad.subList(0, Math.min(20, bad.size()))));
                System.exit(1);
            }
        }
        double[] G = new double[n * passes], B = new double[n * passes];
        Info[] ig = new Info[n], ib = new Info[n];
        long sink = 0;
        for (int p = 0; p < warmup + passes; p++) {
            int k0 = (p - warmup) * n;
            boolean timed = p >= warmup;
            for (int i = 0; i < n; i++) { ig[i] = info(req[i]); ib[i] = info(req[i]); }
            for (int i = 0; i < n; i++) {
                long t0 = System.nanoTime();
                Decision d = guard.decide(ig[i]);
                long t1 = System.nanoTime();
                if (d != null) sink++;
                if (timed) G[k0 + i] = (t1 - t0) / 1000.0;
            }
            for (int i = 0; i < n; i++) {
                long t0 = System.nanoTime();
                Decision d = off(ib[i]);
                long t1 = System.nanoTime();
                if (d != null) sink++;
                if (timed) B[k0 + i] = (t1 - t0) / 1000.0;
            }
        }
        {
            List<String> bad = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                Decision d = guard.decide(info(req[i]));
                if (!same(d, want[i])) bad.add(id[i] + ": got " + d + " want " + Js.jsonStringify(want[i]));
            }
            if (!bad.isEmpty()) {
                System.err.println("validation failed after timing (" + bad.size() + "):\n" + String.join("\n", bad.subList(0, Math.min(20, bad.size()))));
                System.exit(1);
            }
        }
        List<Double> load1 = loadavg();

        Map<String, Object> results = new LinkedHashMap<>();
        Map<String, Integer> classes = new LinkedHashMap<>();
        for (String c : new String[] {"benign", "attack", "decoy"}) {
            int k = 0;
            for (String x : cls) if (x.equals(c)) k++;
            classes.put(c, k);
        }
        double[] gAll = null;
        for (String c : new String[] {"all", "benign", "attack", "decoy"}) {
            List<Integer> idx = new ArrayList<>();
            for (int i = 0; i < n; i++) if (c.equals("all") || cls[i].equals(c)) idx.add(i);
            double[] gs = new double[idx.size() * passes], bs = new double[idx.size() * passes];
            int k = 0;
            for (int p = 0; p < passes; p++) for (int i : idx) { gs[k] = G[p * n + i]; bs[k++] = B[p * n + i]; }
            double[] g = stats(gs), b = stats(bs);
            if (c.equals("all")) gAll = g;
            Map<String, Object> added = new LinkedHashMap<>();
            for (int q = 0; q < KEYS.length; q++) added.put(KEYS[q], up(g[q + 1] - b[q + 1]));
            results.put(c, map("guard", rounded(g), "baseline", rounded(b), "added", added));
        }
        String pom = new String(Files.readAllBytes(root.resolve("jvm/pom.xml")), StandardCharsets.UTF_8);
        Matcher vm = Pattern.compile("<artifactId>xdefend</artifactId>\\s*<version>([^<]+)</version>").matcher(pom);
        String guardVersion = vm.find() ? vm.group(1) : "unknown";
        String where = System.getenv("GITHUB_ACTIONS") != null ? "GitHub-hosted runner (" + System.getenv("RUNNER_OS") + ", " + System.getenv("RUNNER_ARCH") + ")" : "local machine";
        String sha = "";
        for (byte x : MessageDigest.getInstance("SHA-256").digest(raw)) sha += String.format("%02x", x);
        Map<String, Object> res = map(
                "format", "xdefend-latency", "formatVersion", 1, "runtime", "jvm",
                "runtimeVersion", "Java " + System.getProperty("java.version") + " (" + System.getProperty("java.vm.name") + ", " + System.getProperty("java.vendor") + ")",
                "guardVersion", guardVersion, "call", "XDefend.decide(info)", "where", where,
                "generatedAt", Instant.now().truncatedTo(ChronoUnit.MILLIS).toString(),
                "machine", map("os", System.getProperty("os.name") + " " + System.getProperty("os.version"), "arch", System.getProperty("os.arch"), "cpu", cpuModel(),
                        "cores", Runtime.getRuntime().availableProcessors()),
                "loadAverage", map("before", load0, "after", load1),
                "corpus", map("file", "conformance/cases.json", "sha256", sha, "requests", n, "classes", classes),
                "options", map("mode", "block", "contain", true, "hints", false, "reporter", "none (console off)", "decoys", "conformance decoys, blockSeconds 0",
                        "clock", "injected, +60000 ms per decide call", "other", "defaults"),
                "method", map("warmupPasses", warmup, "timedPasses", passes, "timedCallsPerSide", n * passes, "timer", "System.nanoTime()",
                        "percentile", "nearest rank", "rounding", "up to 0.1 us", "added", "guard minus baseline at each percentile",
                        "info", "a fresh Info per call on both sides, built before the timer starts"),
                "validation", map("checked", n * 2, "mismatches", 0),
                "unit", "microseconds",
                "results", results,
                "requestsPerSecondOneCore", (long) Math.floor(1e6 / gAll[5]));
        StringBuilder sb = new StringBuilder();
        json(sb, res, "");
        Files.write(Paths.get(out), (sb + "\n").getBytes(StandardCharsets.UTF_8));
        @SuppressWarnings("unchecked") Map<String, Object> all = (Map<String, Object>) ((Map<String, Object>) results.get("all")).get("added");
        @SuppressWarnings("unchecked") Map<String, Object> ben = (Map<String, Object>) ((Map<String, Object>) results.get("benign")).get("added");
        System.out.println("jvm: all p50 +" + all.get("p50") + " us, p99 +" + all.get("p99") + " us | benign p50 +" + ben.get("p50") + " us, p99 +" + ben.get("p99")
                + " us | " + res.get("requestsPerSecondOneCore") + " req/s one core | load " + load0 + " -> " + load1 + " | " + out + " (sink " + sink + ")");
    }
}
