package com.xtarwall.xdefend;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * XDefend avad: a PURE mapper, ported from avad.js, from one guard {@link Event} (what the guard hands your
 * {@link Options#onEvent} sink) to an AVAD event, the open agent-defence spec's wire format
 * (github.com/xtarwall/agent-defence-spec, DRAFT 0.2, wire identifier "avad/0.2", section 4.1). No dependencies, no
 * network code, no I/O, not used by the guard itself.
 *
 * <p>Every port gives the answers in conformance/avad-cases.json (generated from avad.js): the required fields (spec,
 * id, time as YYYY-MM-DDTHH:MM:SS.mmmZ, signal, class; decoy.kind + decoy.id on decoy signals; identity.kind +
 * identity.hash + identity.hash_key_id when known), the identity ONLY as a keyed hash (64 lower-case hex plus a kind
 * and a key id, else dropped), no query string, fragment or path parameter (the event's {@link Event#reportPath()}, cut
 * from the RAW target, wins over {@link Event#path()}; each segment is cut at ';' and '%3B' again here), every copied
 * string made inert (controls, line/paragraph separators, text-direction characters and lone surrogates removed, then
 * capped by code points), and signals outside the closed list prefixed "x-xtarwall." (class "context";
 * x-xtarwall.decoy_touched, a decoy hit of unnamed kind, is near-certain).
 *
 * <p>The result is an insertion-ordered {@code Map} (String / Long / nested Map values) in the avad.js key order: hand
 * it to your JSON library to ship.
 */
public final class Avad {
    private Avad() {}

    public static final String SPEC = "avad/0.2";
    /** caps, in Unicode code points, for each copied string (section 4.1 "its length capped") */
    public static final Map<String, Integer> CAPS;
    static {
        Map<String, Integer> c = new LinkedHashMap<>();
        c.put("path", 512); c.put("user_agent", 256); c.put("method", 16); c.put("ip", 64); c.put("country", 8); c.put("label", 128);
        CAPS = Collections.unmodifiableMap(c);
    }
    private static final int LABEL = 128;
    private static final DateTimeFormatter TIME = DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    /** C0 + DEL + C1 controls, the Arabic letter mark, LRM/RLM, the line and paragraph separators, the bidi embeddings /
     *  overrides and isolates, and a lone surrogate: the same set as avad.js */
    private static boolean notInert(int cp) {
        return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f) || cp == 0x61c || cp == 0x200e || cp == 0x200f || cp == 0x2028
                || cp == 0x2029 || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || (cp >= 0xd800 && cp <= 0xdfff);
    }

    /** make one copied string inert (section 4.1): drop control, line-break and text-direction characters, cap by code
     *  points. {@code null} becomes "". */
    public static String inert(String s, int cap) {
        if (s == null || cap <= 0) return "";
        StringBuilder b = new StringBuilder(Math.min(s.length(), cap * 2));
        int n = 0;
        for (int i = 0; i < s.length() && n < cap; ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if (notInert(cp)) continue;
            b.appendCodePoint(cp);
            n++;
        }
        return b.toString();
    }

    /** the identity block, or null: only a keyed hash (64 lower-case hex) with a non-empty kind and key id is kept */
    static Map<String, Object> identityBlock(String kind, String hash, String keyId) {
        if (!new AvadIdentity("k", hash, "k").wellFormed()) return null;
        String k = inert(kind, LABEL), key = inert(keyId, LABEL);
        if (k.isEmpty() || key.isEmpty()) return null;
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", k); m.put("hash", hash); m.put("hash_key_id", key);
        return m;
    }

    /** Where a canary was planted, exported as the spec's optional {@code decoy.placement} (§4.1) on a canary event that
     *  names one; any other value is dropped. The same closed list as DecoyGuard.CANARY_LOCATIONS (a test keeps them equal). */
    public static final List<String> PLACEMENTS = java.util.Collections.unmodifiableList(java.util.Arrays.asList(
            "env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret"));

    /** the closed section 6 response list (AVAD 0.2) */
    public static final List<String> RESPONSES = java.util.Collections.unmodifiableList(java.util.Arrays.asList(
            "session_kill", "key_rotate", "component_isolate", "identity_quarantine", "serve_decoys", "path_slam", "request_refuse", "source_refuse"));

    private static Map<String, Object> decoy(String kind, String id) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", kind); m.put("id", id);
        return m;
    }

    /** {signal, class} plus the decoy block (or null) for one event, as avad.js avadSignal */
    static Object[] signal(String type, String action, String ref, String decoyKind, boolean hasReason) {
        String t = type == null ? "" : type;
        switch (t) {
            case "decoy_hit": {
                String id = inert(ref == null ? "" : ref, LABEL);
                if (id.isEmpty()) id = "unknown";
                if ("route".equals(decoyKind)) return new Object[] {"decoy.route_touched", "near_certain", decoy("route", id)};
                if ("canary".equals(decoyKind)) return new Object[] {"decoy.canary_used", "near_certain", decoy("canary", id)};
                if ("honey".equals(decoyKind)) return new Object[] {"decoy.honey_read", "near_certain", decoy("honey", id)};
                return new Object[] {"x-xtarwall.decoy_touched", "near_certain", decoy("unknown", id)};
            }
            case "rule_match": return new Object[] {"rule.signature_match", "context", null};
            case "response_tripwire":
                // a planted marker seen in an outgoing response; a response that could not be scanned is a warning only
                if (("observed".equals(action) || "blocked".equals(action)) && !hasReason) {
                    return new Object[] {"decoy.marker_in_response", "near_certain", decoy("marker", "response-tripwire")};
                }
                return new Object[] {"x-xtarwall.response_unscanned", "context", null};
            case "slam_blocked": return new Object[] {"x-xtarwall.slam_blocked", "context", null};
            case "identity_denied": return new Object[] {"x-xtarwall.identity_denied", "context", null};
            case "response": {
                // an action the guard started (AVAD 0.2 section 6, level 2/3): response.<action>, class response; an action
                // outside the closed section 6 list goes out as x-xtarwall.response_<name> (context), never as a spec response
                if (action != null && RESPONSES.contains(action)) return new Object[] {"response." + action, "response", null};
                String in = inert(action == null ? "" : action, LABEL);
                StringBuilder b = new StringBuilder();
                for (int i = 0; i < in.length(); i++) {
                    char c = in.charAt(i);
                    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') b.append(c);
                }
                return new Object[] {"x-xtarwall.response_" + (b.length() == 0 ? "unknown" : b), "context", null};
            }
            default: {
                String in = inert(t, LABEL);
                StringBuilder b = new StringBuilder();
                for (int i = 0; i < in.length(); i++) {
                    char c = in.charAt(i);
                    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') b.append(c);
                }
                return new Object[] {"x-xtarwall." + (b.length() == 0 ? "unknown" : b), "context", null};
            }
        }
    }

    /** RFC 3339 UTC with milliseconds (the one shape every port writes); NaN / infinite = now */
    public static String time(double ms) {
        long t = Double.isFinite(ms) ? (long) ms : System.currentTimeMillis();
        return TIME.format(Instant.ofEpochMilli(t));
    }

    /** the path with no query string, fragment or path parameter (each segment cut at its first ';' or '%3B', any
     *  case), inert and capped; "/" when nothing is left (avad.js avadPath) */
    public static String path(String p) {
        String s = "";
        if (p != null) {
            int q = p.length();
            for (int i = 0; i < p.length(); i++) {
                char c = p.charAt(i);
                if (c == '?' || c == '#') { q = i; break; }
            }
            StringBuilder b = new StringBuilder();
            boolean cut = false;
            for (int i = 0; i < q; i++) {
                char c = p.charAt(i);
                if (c == '/') { cut = false; b.append(c); continue; }
                if (cut) continue;
                if (c == ';' || (c == '%' && i + 2 < q && p.charAt(i + 1) == '3' && (p.charAt(i + 2) == 'b' || p.charAt(i + 2) == 'B'))) { cut = true; continue; }
                b.append(c);
            }
            s = b.toString();
        }
        String out = inert(s, 512);
        return out.isEmpty() ? "/" : out;
    }

    private static boolean isUuid(String s) {
        if (s == null || s.length() != 36) return false;
        for (int i = 0; i < 36; i++) {
            char c = s.charAt(i);
            boolean dash = i == 8 || i == 13 || i == 18 || i == 23;
            if (dash ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }

    /** One guard event to one AVAD 0.2 event, with a random event id and the event's own identity (if any). */
    public static Map<String, Object> toAvad(Event ev) {
        return toAvad(ev, null);
    }

    /** One guard event to one AVAD 0.2 event. {@code id}: the event id to use (a UUID; anything else, or null, gets a
     *  random one). The identity is the one {@link Options#eventIdentity} attached to the event, if any. */
    public static Map<String, Object> toAvad(Event ev, String id) {
        Map<String, Object> m = new LinkedHashMap<>();
        if (ev == null) return toAvad(m, id, false, null);
        m.put("type", ev.type());
        m.put("action", ev.action());
        m.put("ref", ev.hasRef() ? ev.ref() : null);
        if (!ev.decoyKind().isEmpty()) m.put("decoyKind", ev.decoyKind());
        m.put("method", ev.method());
        m.put("path", ev.path());
        if (!ev.reportPath().isEmpty()) m.put("reportPath", ev.reportPath());
        if (!ev.decoyLocation().isEmpty()) m.put("decoyLocation", ev.decoyLocation());
        if (ev.hasIp()) m.put("ip", ev.ip());
        if (ev.hasAsn()) m.put("asn", (double) ev.asn());
        m.put("country", ev.country());
        m.put("userAgent", ev.userAgent());
        m.put("timestamp", ev.timestamp());
        if (!ev.reason().isEmpty()) m.put("reason", ev.reason());
        if (Double.isFinite(ev.expires())) m.put("expires", ev.expires());
        AvadIdentity i = ev.identity();
        if (i != null) {
            Map<String, Object> im = new LinkedHashMap<>();
            im.put("kind", i.kind()); im.put("hash", i.hash()); im.put("hash_key_id", i.hashKeyId());
            m.put("identity", im);
        }
        return toAvad(m, id, false, null);
    }

    private static String str(Object v) { return v instanceof String ? (String) v : null; }

    /** a JS-shaped event (String / Number / Map values; null = absent), as conformance/avad-cases.json carries it.
     *  {@code optsHasIdentity}: the caller passed opts.identity (it then wins over the event's, even when null). */
    @SuppressWarnings("unchecked")
    static Map<String, Object> toAvad(Map<String, Object> e, String optId, boolean optsHasIdentity, Map<String, Object> optIdentity) {
        Object ref = e.get("ref");
        String refStr = ref == null ? "" : ref instanceof String ? (String) ref
                : ref instanceof Number ? jsNumber(((Number) ref).doubleValue()) : String.valueOf(ref);
        Object[] sig = signal(str(e.get("type")), str(e.get("action")), refStr, str(e.get("decoyKind")), e.get("reason") != null);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("spec", SPEC);
        out.put("id", isUuid(optId) ? optId.toLowerCase(java.util.Locale.ROOT) : UUID.randomUUID().toString());
        Object ts = e.get("timestamp");
        out.put("time", time(ts instanceof Number ? ((Number) ts).doubleValue() : Double.NaN));
        out.put("signal", sig[0]);
        out.put("class", sig[1]);
        Object idv = optsHasIdentity ? optIdentity : e.get("identity");
        if (idv instanceof Map) {
            Map<String, Object> im = (Map<String, Object>) idv;
            Map<String, Object> ib = identityBlock(str(im.get("kind")), str(im.get("hash")), str(im.get("hash_key_id")));
            if (ib != null) out.put("identity", ib);
        }
        if (sig[2] != null) {
            @SuppressWarnings("unchecked") Map<String, Object> d = (Map<String, Object>) sig[2];
            // decoy.placement only for a canary whose location is a string on the closed list; absent otherwise (never null)
            Object loc = e.get("decoyLocation");
            if ("canary".equals(d.get("kind")) && "canary".equals(str(e.get("decoyKind"))) && loc instanceof String && PLACEMENTS.contains(loc)) d.put("placement", loc);
            out.put("decoy", d);
        }
        if ("response".equals(sig[1])) {
            // action.taken + action.mode (section 4.1, required for class response); the guard acts on its own ("auto");
            // action.expires (optional) when the action has a time limit
            Map<String, Object> act = new LinkedHashMap<>();
            act.put("taken", e.get("action"));
            act.put("mode", "auto");
            Object x = e.get("expires");
            if (x instanceof Number && Double.isFinite(((Number) x).doubleValue())) act.put("expires", time(((Number) x).doubleValue()));
            out.put("action", act);
        }
        String method = inert(str(e.get("method")), 16);
        StringBuilder mb = new StringBuilder(method.length());
        for (int i = 0; i < method.length(); i++) {
            char c = method.charAt(i);
            mb.append(c >= 'a' && c <= 'z' ? (char) (c - 32) : c); // ASCII only: every port agrees
        }
        Map<String, Object> http = new LinkedHashMap<>();
        if (mb.length() > 0) http.put("method", mb.toString());
        String rp = str(e.get("reportPath"));
        http.put("path", path(rp != null ? rp : str(e.get("path")))); // the raw-cut path wins (no path parameter)
        out.put("http", http);
        Map<String, Object> source = new LinkedHashMap<>();
        String ip = inert(str(e.get("ip")), 64);
        if (!ip.isEmpty()) source.put("ip", ip);
        Object asn = e.get("asn");
        if (asn instanceof Number) {
            double a = ((Number) asn).doubleValue();
            if (Double.isFinite(a) && a == Math.floor(a) && a >= 0) source.put("asn", (long) a);
        }
        String country = inert(str(e.get("country")), 8);
        if (!country.isEmpty()) source.put("country", country);
        String ua = inert(str(e.get("userAgent")), 256);
        if (!ua.isEmpty()) source.put("user_agent", ua);
        if (!source.isEmpty()) out.put("source", source);
        return out;
    }

    private static String jsNumber(double d) {
        return d == Math.rint(d) && Math.abs(d) < 1e15 ? Long.toString((long) d) : Double.toString(d);
    }
}
