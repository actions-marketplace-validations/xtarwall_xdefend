package com.xtarwall.xdefend;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * IPv4 / IPv6 parsing (rules.js parseV4, parseV6), the metadata-host checks, and the WHATWG URL host parser (what
 * new URL("http://" + authority + "/").hostname gives, or a failure where it throws). Host mapping: UTS 46 as the Go
 * and Python ports approximate it, from idna.txt (generated from go/idna_table.go by scripts/gen-jvm-idna.py).
 */
final class Hosts {
    private Hosts() {}

    static final String DEC = "0123456789", HEXALL = "0123456789abcdefABCDEF";

    // ---- code point ranges -------------------------------------------------------------------------------------------

    static final class Ranges {
        final int[] lo, hi;

        Ranges(List<int[]> r) {
            r.sort((a, b) -> Integer.compare(a[0], b[0]));
            lo = new int[r.size()];
            hi = new int[r.size()];
            for (int i = 0; i < r.size(); i++) { lo[i] = r.get(i)[0]; hi[i] = r.get(i)[1]; }
        }

        boolean has(int cp) {
            int a = 0, b = lo.length;
            while (a < b) {
                int m = (a + b) >>> 1;
                if (hi[m] >= cp) b = m; else a = m + 1;
            }
            return a < lo.length && lo[a] <= cp;
        }
    }

    static final Map<Integer, int[]> IDNA_MAP = new HashMap<>();
    static final Ranges IDNA_BAD, IDNA_MARKS;

    static {
        List<int[]> bad = new ArrayList<>(), marks = new ArrayList<>();
        try (InputStream in = Hosts.class.getResourceAsStream("idna.txt")) {
            if (in == null) throw new IllegalStateException("xdefend: idna.txt is missing");
            BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.US_ASCII));
            for (String line; (line = r.readLine()) != null; ) {
                String[] f = line.split(" ");
                switch (f[0]) {
                    case "M":
                        int[] m = new int[f.length - 2];
                        for (int i = 2; i < f.length; i++) m[i - 2] = Integer.parseInt(f[i], 16);
                        IDNA_MAP.put(Integer.parseInt(f[1], 16), m);
                        break;
                    case "B":
                        bad.add(new int[] {Integer.parseInt(f[1], 16), Integer.parseInt(f[2], 16)});
                        break;
                    case "K":
                        marks.add(new int[] {Integer.parseInt(f[1], 16), Integer.parseInt(f[2], 16)});
                        break;
                    default:
                }
            }
        } catch (IOException e) {
            throw new IllegalStateException("xdefend: idna.txt does not read", e);
        }
        IDNA_BAD = new Ranges(bad);
        IDNA_MARKS = new Ranges(marks);
    }

    // set by init() from rules.json
    static Ranges hostIgnored;
    static Set<String> metadataNames;
    static Set<Long> metadataV4;
    static long linkLocalBase, linkLocalSize;
    static int[] metadataV6, metadataV6Net;
    static int metadataV6Bits;

    static void init(Js.JsObject c) {
        List<int[]> ig = new ArrayList<>();
        for (Object o : Spec.list(c.get("hostIgnored"))) {
            List<Object> p = Spec.list(o);
            ig.add(new int[] {Spec.num(p.get(0)), Spec.num(p.get(1))});
        }
        hostIgnored = new Ranges(ig);
        metadataNames = new HashSet<>(Spec.strings(c.get("metadataNames")));
        metadataV4 = new HashSet<>();
        for (String a : Spec.strings(c.get("metadataV4"))) metadataV4.add(parseV4(a));
        String[] ab = ((String) c.get("linkLocalV4")).split("/", 2);
        linkLocalBase = parseV4(ab[0]);
        linkLocalSize = 1L << (32 - Integer.parseInt(ab[1]));
        metadataV6 = parseV6((String) c.get("metadataV6"));
        String[] nb = ((String) c.get("metadataV6Net")).split("/", 2);
        metadataV6Net = parseV6(nb[0]);
        metadataV6Bits = Integer.parseInt(nb[1]);
    }

    /** s without the hostIgnored code points (rules.js HOST_IGNORED_RE). */
    static String stripHostIgnored(String s) {
        if (Js.isAscii(s)) return s;
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            int n = Character.charCount(cp);
            if (!hostIgnored.has(cp)) b.append(s, i, i + n);
            i += n;
        }
        return b.toString();
    }

    // ---- IPv4 / IPv6 -------------------------------------------------------------------------------------------------

    /** IPv4 the way URL parsers and inet_aton read it; the 32-bit value or -1. */
    static long parseV4(String s) {
        if (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        List<String> parts = Js.split(s, ".");
        if (parts.isEmpty() || parts.size() > 4) return -1;
        long[] n = new long[parts.size()];
        int k = 0;
        for (String p : parts) {
            if (p.length() >= 2 && p.length() <= 10 && (p.startsWith("0x") || p.startsWith("0X")) && Js.allIn(p.substring(2), HEXALL)) {
                n[k++] = p.length() > 2 ? Long.parseLong(p.substring(2), 16) : 0;
            } else if (p.length() >= 2 && p.length() <= 12 && p.charAt(0) == '0' && Js.allIn(p.substring(1), "01234567")) {
                n[k++] = Long.parseLong(p, 8);
            } else if (p.equals("0") || (p.length() >= 1 && p.length() <= 10 && p.charAt(0) >= '1' && p.charAt(0) <= '9' && Js.allIn(p, DEC))) {
                n[k++] = Long.parseLong(p);
            } else return -1;
        }
        long last = n[k - 1];
        for (int i = 0; i < k - 1; i++) if (n[i] > 255) return -1;
        if (last >= 1L << (8 * (4 - (k - 1)))) return -1;
        long sum = 0;
        for (int i = 0; i < k - 1; i++) sum += n[i] << (8 * (3 - i));
        return sum + last;
    }

    static final Pattern V4_TAIL = Pattern.compile(":([0-9]{1,3}(?:\\.[0-9]{1,3}){3})$");

    static List<String> splitNonEmpty(String s, String sep) {
        return s.isEmpty() ? new ArrayList<>() : Js.split(s, sep);
    }

    /** An IPv6 address (brackets and a zone id allowed, a dotted IPv4 tail too) as 8 numbers, or null. */
    static int[] parseV6(String s) {
        if (s.startsWith("[") && s.endsWith("]") && s.length() >= 2) s = s.substring(1, s.length() - 1);
        int z = s.indexOf('%');
        if (z >= 0) s = s.substring(0, z);
        if (s.length() > 45 || s.indexOf(':') < 0) return null;
        Matcher d = V4_TAIL.matcher(s);
        if (d.find()) {
            String[] o = d.group(1).split("\\.");
            int[] v = new int[4];
            for (int i = 0; i < 4; i++) {
                v[i] = Integer.parseInt(o[i]);
                if (v[i] > 255) return null;
            }
            s = s.substring(0, d.start() + 1) + Integer.toHexString(v[0] << 8 | v[1]) + ":" + Integer.toHexString(v[2] << 8 | v[3]);
        }
        List<String> halves = Js.split(s, "::");
        if (halves.size() > 2) return null;
        List<String> head = splitNonEmpty(halves.get(0), ":");
        List<String> groups;
        if (halves.size() == 2) {
            List<String> rest = splitNonEmpty(halves.get(1), ":");
            if (head.size() + rest.size() > 7) return null;
            groups = new ArrayList<>(head);
            for (int i = 0; i < 8 - head.size() - rest.size(); i++) groups.add("0");
            groups.addAll(rest);
        } else groups = head;
        if (groups.size() != 8) return null;
        int[] out = new int[8];
        for (int i = 0; i < 8; i++) {
            String g = groups.get(i);
            if (g.length() < 1 || g.length() > 4 || !Js.allIn(g, HEXALL)) return null;
            out[i] = Integer.parseInt(g, 16);
        }
        return out;
    }

    static boolean linkLocalV4(long v) { return v >= linkLocalBase && v < linkLocalBase + linkLocalSize; }

    static boolean v4Hit(long v) { return v >= 0 && (linkLocalV4(v) || metadataV4.contains(v)); }

    static long embeddedV4(int[] g) {
        long v4 = (long) g[6] * 65536 + g[7];
        if (zero(g, 0, 5) && g[5] == 0xFFFF) return v4;
        if (zero(g, 0, 4) && g[4] == 0xFFFF && g[5] == 0) return v4;
        if (zero(g, 0, 6)) return v4;
        if (g[0] == 0x64 && g[1] == 0xFF9B && zero(g, 2, 6)) return v4;
        return -1;
    }

    private static boolean zero(int[] g, int a, int b) {
        for (int i = a; i < b; i++) if (g[i] != 0) return false;
        return true;
    }

    static boolean inV6Net(int[] g) {
        for (int bit = 0; bit < metadataV6Bits; bit += 16) {
            int take = Math.min(16, metadataV6Bits - bit), i = bit / 16;
            int mask = (0xFFFF << (16 - take)) & 0xFFFF;
            if ((g[i] & mask) != (metadataV6Net[i] & mask)) return false;
        }
        return true;
    }

    static boolean hostHit(String h) {
        if (metadataNames.contains(h)) return true;
        if (h.startsWith("[")) {
            int[] g = parseV6(h);
            if (g == null) return false;
            return inV6Net(g) || v4Hit(embeddedV4(g));
        }
        return v4Hit(parseV4(h));
    }

    static int atoi(String s) {
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    static boolean isDecOctet(String s) {
        return s.equals("0") || (s.length() >= 1 && s.length() <= 3 && s.charAt(0) >= '1' && s.charAt(0) <= '9' && Js.allIn(s, DEC));
    }

    static boolean embeddedHit(String h) {
        if (h.isEmpty() || h.startsWith("[")) return false;
        List<String> labels = Js.splitAny(h, ".-");
        int run = 0;
        for (int i = 0; i < labels.size(); i++) {
            String lab = labels.get(i);
            if (isDecOctet(lab) && atoi(lab) <= 255) run++; else run = 0;
            if (run >= 4) {
                long v = (((long) atoi(labels.get(i - 3)) * 256 + atoi(labels.get(i - 2))) * 256 + atoi(labels.get(i - 1))) * 256 + atoi(lab);
                if (v4Hit(v)) return true;
            }
        }
        for (String label : Js.split(h, ".")) {
            if (label.length() > 45 || (!label.contains("--") && Js.split(label, "-").size() < 8)) continue;
            if (label.isEmpty() || !Js.allIn(label, "0123456789abcdef-")) continue;
            int[] g = parseV6(label.replace('-', ':'));
            if (g == null) continue;
            if (inV6Net(g) || v4Hit(embeddedV4(g))) return true;
        }
        return false;
    }

    static final Pattern PORT_END = Pattern.compile(":[0-9]{1,5}$");

    static boolean bareHit(String u) {
        if (Rules.pat.metadataNameText.matcher(u).find() || Rules.pat.metadataLiteral.matcher(u).find()) return true;
        Matcher m = Rules.pat.ipToken.matcher(u);
        while (m.find()) {
            String t = m.group();
            boolean digit = false;
            for (int i = 0; i < t.length() && !digit; i++) digit = t.charAt(i) >= '0' && t.charAt(i) <= '9';
            if (!digit) continue;
            if (t.startsWith("[")) {
                int e = t.indexOf(']');
                t = e > 0 ? t.substring(1, e) : t.substring(1);
            }
            if (Js.count(t, ':') >= 2) {
                int[] g = parseV6(t);
                if (g == null) continue;
                if (Arrays.equals(g, metadataV6)) return true;
                long v4 = embeddedV4(g);
                if (v4 >= 0 && metadataV4.contains(v4)) return true;
                continue;
            }
            t = Js.trimLeft(t, ":.");
            Matcher pe = PORT_END.matcher(t);
            if (pe.find()) t = t.substring(0, pe.start());
            if (t.indexOf(':') >= 0 || (t.indexOf('.') < 0 && !(t.length() >= 2 && Js.lower(t.substring(0, 2)).equals("0x")))) continue;
            long v4 = parseV4(t);
            if (v4 >= 0 && metadataV4.contains(v4)) return true;
        }
        return false;
    }

    // ---- the WHATWG URL host parser ----------------------------------------------------------------------------------

    static final String FORBIDDEN_DOMAIN = " #%/:<>?@[\\]^|\u007f";

    /** UTS 46 mapping as the Go port applies it (hostIgnored dropped, idnaMap per code point, full stops as '.'). */
    static String mapHost(String s) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); ) {
            int r = s.codePointAt(i);
            i += Character.charCount(r);
            if (r < 0x80) {
                if (r >= 'A' && r <= 'Z') r += 32;
                b.append((char) r);
                continue;
            }
            if (hostIgnored.has(r)) continue;
            int[] m = IDNA_MAP.get(r);
            if (m == null) m = new int[] {r};
            for (int x : m) {
                if (x == 0x3002 || x == 0xFF0E || x == 0xFF61) x = '.';
                b.appendCodePoint(x);
            }
        }
        return b.toString();
    }

    static String domainToAscii(String domain) {
        String s = mapHost(domain);
        List<String> out = new ArrayList<>();
        for (String label : Js.split(s, ".")) {
            if (Js.isAscii(label)) { out.add(label); continue; }
            int[] rs = label.codePoints().toArray();
            for (int r : rs) if (r > 0x7F && IDNA_BAD.has(r)) return null;
            if (IDNA_MARKS.has(rs[0])) return null;
            String p = punycode(rs);
            if (p == null) return null;
            out.add("xn--" + p);
        }
        return String.join(".", out);
    }

    /** RFC 3492 encoding (the Python "punycode" codec); null on overflow. */
    static String punycode(int[] input) {
        final int base = 36, tmin = 1, tmax = 26, skew = 38, damp = 700;
        StringBuilder out = new StringBuilder();
        for (int r : input) if (r < 0x80) out.append((char) r);
        int b = out.length(), h = b;
        if (b > 0) out.append('-');
        int n = 128, bias = 72;
        long delta = 0;
        while (h < input.length) {
            int m = Integer.MAX_VALUE;
            for (int r : input) if (r >= n && r < m) m = r;
            if ((long) (m - n) * (h + 1) > (1L << 30)) return null;
            delta += (long) (m - n) * (h + 1);
            n = m;
            for (int r : input) {
                if (r < n) delta++;
                if (r == n) {
                    long q = delta;
                    for (int k = base; ; k += base) {
                        int t = k - bias;
                        if (t < tmin) t = tmin; else if (t > tmax) t = tmax;
                        if (q < t) break;
                        out.append(digit((int) (t + (q - t) % (base - t))));
                        q = (q - t) / (base - t);
                    }
                    out.append(digit((int) q));
                    bias = adapt((int) delta, h + 1, h == b, base, tmin, tmax, skew, damp);
                    delta = 0;
                    h++;
                }
            }
            delta++;
            n++;
        }
        return out.toString();
    }

    private static char digit(int d) { return (char) (d < 26 ? 'a' + d : '0' + d - 26); }

    private static int adapt(int delta, int numPoints, boolean first, int base, int tmin, int tmax, int skew, int damp) {
        delta = first ? delta / damp : delta / 2;
        delta += delta / numPoints;
        int k = 0;
        while (delta > ((base - tmin) * tmax) / 2) {
            delta /= base - tmin;
            k += base;
        }
        return k + (base - tmin + 1) * delta / (delta + skew);
    }

    static boolean endsInNumber(String s) {
        List<String> parts = Js.split(s, ".");
        if (parts.get(parts.size() - 1).isEmpty()) {
            if (parts.size() == 1) return false;
            parts.remove(parts.size() - 1);
        }
        String last = parts.get(parts.size() - 1);
        if (!last.isEmpty() && Js.allIn(last, DEC)) return true;
        return last.length() >= 2 && (last.startsWith("0x") || last.startsWith("0X")) && Js.allIn(last.substring(2), HEXALL);
    }

    /** the WHATWG IPv4 parser: the value, or -1 on failure. */
    static long whatwgV4(String s) {
        List<String> parts = Js.split(s, ".");
        if (parts.get(parts.size() - 1).isEmpty() && parts.size() > 1) parts.remove(parts.size() - 1);
        if (parts.size() > 4) return -1;
        long[] nums = new long[parts.size()];
        int k = 0;
        for (String p : parts) {
            if (p.isEmpty()) return -1;
            int r = 10;
            String set = DEC;
            if (p.length() >= 2 && (p.startsWith("0x") || p.startsWith("0X"))) { p = p.substring(2); r = 16; set = HEXALL; }
            else if (p.length() >= 2 && p.charAt(0) == '0') { p = p.substring(1); r = 8; set = "01234567"; }
            if (p.isEmpty()) { nums[k++] = 0; continue; }
            if (!Js.allIn(p, set)) return -1;
            long v = 0;
            for (int i = 0; i < p.length(); i++) {
                v = v * r + Js.hexVal(p.charAt(i));
                if (v > 1L << 40) { v = 1L << 40; break; }
            }
            nums[k++] = v;
        }
        for (int i = 0; i < k - 1; i++) if (nums[i] > 255) return -1;
        if (nums[k - 1] >= 1L << (8 * (5 - k))) return -1;
        long sum = 0;
        for (int i = 0; i < k - 1; i++) sum += nums[i] << (8 * (3 - i));
        return sum + nums[k - 1];
    }

    /** the WHATWG IPv6 parser: 8 numbers, or null. */
    static int[] whatwgV6(String s) {
        int[] a = new int[8];
        int piece = 0, compress = -1, i = 0, n = s.length();
        if (i < n && s.charAt(i) == ':') {
            if (i + 1 >= n || s.charAt(i + 1) != ':') return null;
            i += 2;
            piece++;
            compress = piece;
        }
        while (i < n) {
            if (piece == 8) return null;
            if (s.charAt(i) == ':') {
                if (compress >= 0) return null;
                i++;
                piece++;
                compress = piece;
                continue;
            }
            int value = 0, length = 0;
            while (length < 4 && i < n && Js.isHex(s.charAt(i))) {
                value = value * 16 + Js.hexVal(s.charAt(i));
                i++;
                length++;
            }
            if (i < n && s.charAt(i) == '.') {
                if (length == 0) return null;
                i -= length;
                if (piece > 6) return null;
                int seen = 0;
                while (i < n) {
                    int v4 = -1;
                    if (seen > 0) {
                        if (s.charAt(i) == '.' && seen < 4) i++;
                        else return null;
                    }
                    if (i >= n || s.charAt(i) < '0' || s.charAt(i) > '9') return null;
                    while (i < n && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
                        int num = s.charAt(i) - '0';
                        if (v4 < 0) v4 = num;
                        else if (v4 == 0) return null;
                        else v4 = v4 * 10 + num;
                        if (v4 > 255) return null;
                        i++;
                    }
                    a[piece] = a[piece] * 0x100 + v4;
                    seen++;
                    if (seen == 2 || seen == 4) piece++;
                }
                if (seen != 4) return null;
                break;
            } else if (i < n && s.charAt(i) == ':') {
                i++;
                if (i >= n) return null;
            } else if (i < n) return null;
            a[piece] = value;
            piece++;
        }
        if (compress >= 0) {
            int swaps = piece - compress;
            piece = 7;
            while (piece != 0 && swaps > 0) {
                int t = a[piece];
                a[piece] = a[compress + swaps - 1];
                a[compress + swaps - 1] = t;
                piece--;
                swaps--;
            }
        } else if (piece != 8) return null;
        return a;
    }

    static String serializeV6(int[] a) {
        int best = -1, bestLen = 1, cur = -1, curLen = 0;
        for (int i = 0; i <= 8; i++) {
            if (i < 8 && a[i] == 0) {
                if (cur < 0) { cur = i; curLen = 0; }
                curLen++;
            } else {
                if (cur >= 0 && curLen > bestLen) { best = cur; bestLen = curLen; }
                cur = -1;
            }
        }
        StringBuilder b = new StringBuilder("[");
        for (int i = 0; i < 8; ) {
            if (i == best) {
                b.append(i == 0 ? "::" : ":");
                i += bestLen;
                continue;
            }
            b.append(Integer.toHexString(a[i]));
            if (i < 7) b.append(':');
            i++;
        }
        return b.append(']').toString();
    }

    /** the WHATWG percent-decode of s's UTF-8 bytes, then UTF-8 decode (no BOM strip) with replacement. */
    static String percentDecodeUtf8(String s) {
        if (s.indexOf('%') < 0) return s;
        byte[] in = Js.utf8(s);
        ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
        for (int i = 0; i < in.length; i++) {
            if (in[i] == '%' && i + 2 < in.length && Js.isHex(in[i + 1]) && Js.isHex(in[i + 2])) {
                out.write(Js.hexVal(in[i + 1]) << 4 | Js.hexVal(in[i + 2]));
                i += 2;
                continue;
            }
            out.write(in[i]);
        }
        byte[] b = out.toByteArray();
        return Js.utf8Decode(b, 0, b.length, false);
    }

    /** the host part of an authority (no user-info, no port) as WHATWG serializes it; null on failure. */
    static String whatwgHost(String host) {
        if (host.startsWith("[")) {
            if (!host.endsWith("]") || host.length() < 2) return null;
            int[] a = whatwgV6(host.substring(1, host.length() - 1));
            return a == null ? null : serializeV6(a);
        }
        if (host.isEmpty()) return null;
        String ascii = domainToAscii(percentDecodeUtf8(host));
        if (ascii == null || ascii.isEmpty()) return null;
        for (int i = 0; i < ascii.length(); i++) {
            char c = ascii.charAt(i);
            if (c < 0x20 || FORBIDDEN_DOMAIN.indexOf(c) >= 0) return null;
        }
        if (endsInNumber(ascii)) {
            long v = whatwgV4(ascii);
            if (v < 0) return null;
            return (v >> 24 & 255) + "." + (v >> 16 & 255) + "." + (v >> 8 & 255) + "." + (v & 255);
        }
        return ascii;
    }

    /** new URL("http://" + authority + "/").hostname, or null where it throws. */
    static String whatwgAuthorityHost(String authority) {
        String rest = authority;
        int at = authority.lastIndexOf('@');
        if (at >= 0) {
            rest = authority.substring(at + 1);
            if (rest.isEmpty()) return null;
        }
        boolean inside = false;
        int cut = rest.length();
        for (int i = 0; i < rest.length() && cut == rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '[') inside = true;
            else if (c == ']') inside = false;
            else if (c == ':' && !inside) cut = i;
        }
        String host = rest.substring(0, cut), port = cut < rest.length() ? rest.substring(cut + 1) : "";
        if (host.isEmpty()) return null;
        if (!port.isEmpty()) {
            if (!Js.allIn(port, DEC)) return null;
            String p = Js.trimLeft(port, "0");
            if (p.length() > 5) return null;
            if (Integer.parseInt("0" + p) > 65535) return null;
        }
        return whatwgHost(host);
    }

    // ---- absolute URLs: what new URL(raw).pathname + .search give ------------------------------------------------------

    static final String PATH_ENCODE = " \"#<>?`{}", QUERY_ENCODE = " \"#<>'";

    static String pctEncode(String s, String extra) {
        StringBuilder b = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); ) {
            int r = s.codePointAt(i);
            int n = Character.charCount(r);
            if (r < 0x20 || r > 0x7E || extra.indexOf(r) >= 0) {
                for (byte c : Js.utf8(s.substring(i, i + n))) {
                    b.append('%').append("0123456789ABCDEF".charAt((c >> 4) & 15)).append("0123456789ABCDEF".charAt(c & 15));
                }
            } else b.append((char) r);
            i += n;
        }
        return b.toString();
    }

    static boolean isAbsoluteTarget(String s) { return Js.hasPrefixFold(s, "http://") || Js.hasPrefixFold(s, "https://"); }

    /** pathname + search of an http(s) URL; null where new URL(raw) throws. */
    static String whatwgPathSearch(String raw) {
        int a = 0, z = raw.length();
        while (a < z && raw.charAt(a) <= 0x20) a++;
        while (z > a && raw.charAt(z - 1) <= 0x20) z--;
        StringBuilder sb = new StringBuilder();
        for (int i = a; i < z; i++) {
            char c = raw.charAt(i);
            if (c != '\t' && c != '\n' && c != '\r') sb.append(c);
        }
        String s = sb.toString();
        if (Js.hasPrefixFold(s, "http:")) s = s.substring(5);
        else if (Js.hasPrefixFold(s, "https:")) s = s.substring(6);
        else return null;
        s = Js.trimLeft(s, "/\\");
        int end = s.length();
        for (int i = 0; i < s.length(); i++) {
            if ("/\\?#".indexOf(s.charAt(i)) >= 0) { end = i; break; }
        }
        if (whatwgAuthorityHost(s.substring(0, end)) == null) return null;
        s = s.substring(end);
        int h = s.indexOf('#');
        if (h >= 0) s = s.substring(0, h);
        String pathStr = s, query = "";
        boolean hasQuery = false;
        int q = s.indexOf('?');
        if (q >= 0) { pathStr = s.substring(0, q); query = s.substring(q + 1); hasQuery = true; }
        if (pathStr.startsWith("/") || pathStr.startsWith("\\")) pathStr = pathStr.substring(1);
        List<String> pieces = Js.splitAny(pathStr, "/\\");
        List<String> path = new ArrayList<>();
        for (int k = 0; k < pieces.size(); k++) {
            String piece = pieces.get(k);
            boolean last = k == pieces.size() - 1;
            String l = Js.asciiLower(piece);
            if (l.equals("..") || l.equals(".%2e") || l.equals("%2e.") || l.equals("%2e%2e")) {
                if (!path.isEmpty()) path.remove(path.size() - 1);
                if (last) path.add("");
            } else if (l.equals(".") || l.equals("%2e")) {
                if (last) path.add("");
            } else path.add(pctEncode(piece, PATH_ENCODE));
        }
        String search = hasQuery && !query.isEmpty() ? "?" + pctEncode(query, QUERY_ENCODE) : "";
        return "/" + String.join("/", path) + search;
    }

    /** pathname + search of an absolute-form target; where WHATWG rejects the host, the text after the authority. */
    static String absolutePathSearch(String raw) {
        String p = whatwgPathSearch(raw);
        if (p != null) return p;
        String rest = raw;
        int i = rest.indexOf("://");
        if (i >= 0) rest = rest.substring(i + 3);
        rest = Js.trimLeft(rest, "/");
        int j = -1;
        for (int k = 0; k < rest.length(); k++) {
            if ("/?#\\".indexOf(rest.charAt(k)) >= 0) { j = k; break; }
        }
        if (j < 0) return "/";
        char c = rest.charAt(j);
        if (c == '?' || c == '#') return "/" + rest.substring(j);
        return rest.substring(j);
    }
}
