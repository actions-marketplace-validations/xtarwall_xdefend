package com.xtarwall.xdefend;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * multipart/*: one strict streaming scanner, the same as go/multipart.go and python/xdefend/adapters.py MultipartScan.
 * Anything the frameworks read differently makes the body uninspectable. The app still gets the original bytes.
 */
final class Multipart {
    private Multipart() {}

    static final Pattern CD_HEAD = Pattern.compile("(?i)^[ \\t]*form-data[ \\t]*");
    static final Pattern CD_PARAM = Pattern.compile("^;[ \\t]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)[ \\t]*=[ \\t]*(?:\"([^\"\\\\]*)\"|([!#$%&'*+.^_`|~0-9A-Za-z-]+))[ \\t]*");
    static final Pattern RFC2231 = Pattern.compile("^(?i:utf-8|us-ascii)'[A-Za-z0-9-]*'(?:[A-Za-z0-9!#$&+.^_`|~-]|%[0-9A-Fa-f]{2})*$");

    /** the parameters of a part's Content-Disposition (lower-case names), or null when not plain form-data */
    static Map<String, String> dispositionParams(String v) {
        Matcher m = CD_HEAD.matcher(v);
        if (!m.find()) return null;
        int pos = m.end();
        Map<String, String> params = new HashMap<>();
        while (pos < v.length()) {
            Matcher p = CD_PARAM.matcher(new Rules.From(v, pos));
            if (!p.find()) return null;
            String k = p.group(1).toLowerCase(Locale.ROOT);
            if (params.containsKey(k)) return null;
            params.put(k, p.group(2) != null ? p.group(2) : p.group(3));
            pos += p.end();
        }
        return params;
    }

    /** {name, "file" or "field"}, or null when it is not plain form-data every framework reads the same way */
    static String[] disposition(String v) {
        Map<String, String> params = dispositionParams(v);
        if (params == null || !params.containsKey("name")) return null;
        String fs = params.get("filename*");
        if (fs != null && !rfc2231Clean(fs)) return null;
        int n = 0;
        boolean isFile = true;
        for (String k : new String[] {"filename", "filename*"}) {
            String f = params.get(k);
            if (f != null) {
                n++;
                isFile = isFile && fileName(f);
            }
        }
        return new String[] {params.get("name"), n > 0 && isFile ? "file" : "field"};
    }

    /** the file name a file part was submitted with: filename, else filename* decoded (never null for a file) */
    static String submittedName(Map<String, String> params) {
        String f = params == null ? null : params.get("filename");
        if (f != null) return f;
        String fs = params == null ? null : params.get("filename*");
        if (fs == null) return "";
        String[] parts = fs.split("'", 3);
        if (parts.length < 3) return fs;
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        String val = parts[2];
        for (int k = 0; k < val.length(); ) {
            if (val.charAt(k) == '%' && k + 3 <= val.length()) {
                raw.write(Integer.parseInt(val.substring(k + 1, k + 3), 16));
                k += 3;
            } else raw.write(val.charAt(k++));
        }
        return new String(raw.toByteArray(), parts[0].equalsIgnoreCase("us-ascii") ? java.nio.charset.StandardCharsets.US_ASCII : java.nio.charset.StandardCharsets.UTF_8);
    }

    /** the filename* shape matches AND its %XX bytes decode strictly in the declared charset */
    static boolean rfc2231Clean(String v) {
        if (!RFC2231.matcher(v).find()) return false;
        String[] parts = v.split("'", 3);
        String val = parts[2];
        ByteArrayOutputStream raw = new ByteArrayOutputStream();
        for (int k = 0; k < val.length(); ) {
            if (val.charAt(k) == '%') {
                raw.write(Integer.parseInt(val.substring(k + 1, k + 3), 16));
                k += 3;
            } else raw.write(val.charAt(k++));
        }
        byte[] b = raw.toByteArray();
        if (parts[0].equalsIgnoreCase("us-ascii")) {
            for (byte c : b) if ((c & 0xFF) >= 0x80) return false;
            return true;
        }
        return Body.sniffValidUtf8(b);
    }

    static final Pattern ENTITY = Pattern.compile("&(?:#[xX][0-9a-fA-F]+|#[0-9]+|[A-Za-z][A-Za-z0-9]*);?");
    static final Map<String, String> NAMED = new HashMap<>();

    static {
        String[] kv = {"sol", "/", "bsol", "\\", "period", ".", "amp", "&", "lt", "<", "gt", ">", "quot", "\"", "apos", "'",
            "nbsp", "\u00a0", "NonBreakingSpace", "\u00a0", "Tab", "\t", "NewLine", "\n", "num", "#", "semi", ";", "colon", ":"};
        for (int i = 0; i < kv.length; i += 2) NAMED.put(kv[i], kv[i + 1]);
    }

    /** html.unescape for the entities that can change the outcome; any other entity is dropped (the safe side: a field) */
    static String unescape(String v, boolean dropUnknown) {
        if (v.indexOf('&') < 0) return v;
        Matcher m = ENTITY.matcher(v);
        StringBuilder b = new StringBuilder();
        int last = 0;
        while (m.find()) {
            b.append(v, last, m.start());
            last = m.end();
            String e = m.group();
            String body = e.endsWith(";") ? e.substring(1, e.length() - 1) : e.substring(1);
            String rep = null;
            if (body.startsWith("#")) {
                try {
                    long cp = body.length() > 1 && (body.charAt(1) == 'x' || body.charAt(1) == 'X')
                            ? Long.parseLong(body.substring(2), 16) : Long.parseLong(body.substring(1));
                    rep = cp == 0 || cp > 0x10FFFF || (cp >= 0xD800 && cp < 0xE000) ? "\uFFFD" : new String(Character.toChars((int) cp));
                } catch (NumberFormatException ex) {
                    rep = "\uFFFD";
                }
            } else rep = NAMED.get(body);
            if (rep == null) rep = dropUnknown ? "" : e;
            b.append(rep);
        }
        return b.append(v.substring(last)).toString();
    }

    static boolean isPrint(int r) {
        if (r == ' ') return true;
        switch (Character.getType(r)) {
            case Character.UPPERCASE_LETTER: case Character.LOWERCASE_LETTER: case Character.TITLECASE_LETTER:
            case Character.MODIFIER_LETTER: case Character.OTHER_LETTER: case Character.NON_SPACING_MARK:
            case Character.ENCLOSING_MARK: case Character.COMBINING_SPACING_MARK: case Character.DECIMAL_DIGIT_NUMBER:
            case Character.LETTER_NUMBER: case Character.OTHER_NUMBER: case Character.CONNECTOR_PUNCTUATION:
            case Character.DASH_PUNCTUATION: case Character.START_PUNCTUATION: case Character.END_PUNCTUATION:
            case Character.INITIAL_QUOTE_PUNCTUATION: case Character.FINAL_QUOTE_PUNCTUATION: case Character.OTHER_PUNCTUATION:
            case Character.MATH_SYMBOL: case Character.CURRENCY_SYMBOL: case Character.MODIFIER_SYMBOL: case Character.OTHER_SYMBOL:
                return true;
            default:
                return false;
        }
    }

    /** whether Django keeps a file name; true only when both entity readings give one (an unknown entity may be invisible) */
    static boolean fileName(String v) { return fileName1(v, false) && fileName1(v, true); }

    static boolean fileName1(String v, boolean dropUnknown) {
        int i = v.indexOf("''");
        if (i >= 0) v = Js.lenientDecode(v.substring(i + 2));
        v = unescape(v, dropUnknown).replace('\\', '/');
        int j = v.lastIndexOf('/');
        if (j >= 0) v = v.substring(j + 1);
        StringBuilder b = new StringBuilder();
        for (int k = 0; k < v.length(); ) {
            int r = v.codePointAt(k);
            k += Character.charCount(r);
            if (isPrint(r)) b.appendCodePoint(r);
        }
        String s = Js.pyTrim(b.toString());
        return !s.isEmpty() && !s.equals(".") && !s.equals("..");
    }

    // ---- the scanner -------------------------------------------------------------------------------------------------

    static final class Part {
        String name, cte, ct;
        boolean file, over;
        final ByteArrayOutputStream raw = new ByteArrayOutputStream();
    }

    static final class Result {
        final List<Object> views;
        final boolean bad, tooLarge;

        Result(List<Object> v, boolean bad, boolean tooLarge) { views = v; this.bad = bad; this.tooLarge = tooLarge; }
    }

    static final Scan BAD = new Scan(new byte[0], 0, 0, null);

    /** a scanner for this Content-Type; null when it names no boundary (read like any body); BAD when it names two */
    static Scan start(String contentType, int max, int limit) {
        Matcher m = Body.BOUNDARY.matcher(contentType == null ? "" : contentType);
        List<String> found = new ArrayList<>();
        while (m.find()) found.add(m.group(1) != null ? m.group(1) : m.group(2));
        if (found.isEmpty()) return null;
        if (found.size() > 1) return BAD;
        String b = found.get(0);
        byte[] d = new byte[b.length() + 2];
        d[0] = '-';
        d[1] = '-';
        int k = 2;
        for (int i = 0; i < b.length(); ) {
            int r = b.codePointAt(i);
            i += Character.charCount(r);
            d[k++] = (byte) (r > 0xff ? '?' : r);
        }
        return new Scan(Arrays.copyOf(d, k), max, limit, Body.declaredCharsets(contentType));
    }

    static int indexOf(byte[] h, int hLen, byte[] n, int from) {
        outer:
        for (int i = from; i + n.length <= hLen; i++) {
            for (int j = 0; j < n.length; j++) if (h[i + j] != n[j]) continue outer;
            return i;
        }
        return -1;
    }

    static final class Scan {
        final byte[] d;
        final int max, limit;
        final List<String> declared;
        byte[] buf = new byte[0];
        int blen;
        long seen;
        String state = "start";
        boolean bad, tooLarge;
        // a part the guard could not fully inspect (opaque binary); XDefend.strictUploads turns this into body.unscanned
        boolean unscanned;
        final List<String> fieldNames = new ArrayList<>();
        final List<List<String>> fieldTexts = new ArrayList<>();
        final Body.ViewSet docs = new Body.ViewSet();
        int used, nfields, nfiles;
        Part part;
        /** every part as scanned, in order: what the servlet adapter hands the app (never a second parse) */
        final List<XDefend.BodyPart> slices = new ArrayList<>();
        XDefend.BodyPart cur;

        Scan(byte[] d, int max, int limit, List<String> declared) {
            this.d = d;
            this.max = max;
            this.limit = limit;
            this.declared = declared;
        }

        boolean overLimit() { return seen > limit; }

        void feed(byte[] chunk, int n, boolean fin) {
            seen += n;
            if (bad) return;
            if (blen + n > buf.length) buf = Arrays.copyOf(buf, Math.max(blen + n, buf.length * 2));
            System.arraycopy(chunk, 0, buf, blen, n);
            blen += n;
            run(fin);
            if (fin && !bad && !state.equals("epilogue") && !state.equals("after")) bad = true;
        }

        private void drop(int k) {
            System.arraycopy(buf, k, buf, 0, blen - k);
            blen -= k;
        }

        private boolean prefixOfD(int k) {
            for (int i = 0; i < k; i++) if (buf[i] != d[i]) return false;
            return true;
        }

        void run(boolean fin) {
            int n = d.length;
            while (!bad) {
                switch (state) {
                    case "start": {
                        if (blen < n + 2) {
                            if (fin || !prefixOfD(Math.min(blen, n))) bad = true;
                            return;
                        }
                        if (!prefixOfD(n)) { bad = true; return; }
                        byte a = buf[n], b = buf[n + 1];
                        drop(n + 2);
                        next(a, b);
                        break;
                    }
                    case "headers": {
                        int i = indexOf(buf, blen, new byte[] {'\r', '\n', '\r', '\n'}, 0);
                        if (i < 0) {
                            if (blen > Body.PART_HEADER_MAX || fin) bad = true;
                            return;
                        }
                        if (!headers(Arrays.copyOf(buf, i))) { bad = true; return; }
                        drop(i + 4);
                        if (cur != null) cur.start = seen - blen; // buf[0] sits at seen - blen in the stream (and the spool)
                        state = "body";
                        break;
                    }
                    case "body": {
                        int i = indexOf(buf, blen, d, 0);
                        if (i < 0) {
                            int keep = n + 2;
                            if (blen > keep) {
                                content(buf, 0, blen - keep);
                                drop(blen - keep);
                            }
                            return;
                        }
                        if (i < 2 || buf[i - 2] != '\r' || buf[i - 1] != '\n') { bad = true; return; }
                        if (blen < i + n + 2) {
                            if (fin) bad = true;
                            return;
                        }
                        if (cur != null) {
                            cur.end = seen - blen + i - 2;
                            cur = null;
                        }
                        content(buf, 0, i - 2);
                        endPart();
                        byte a = buf[i + n], b = buf[i + n + 1];
                        drop(i + n + 2);
                        next(a, b);
                        break;
                    }
                    case "epilogue": {
                        if (blen < 2) {
                            if (fin && blen > 0) bad = true;
                            return;
                        }
                        if (buf[0] != '\r' || buf[1] != '\n') { bad = true; return; }
                        drop(2);
                        state = "after";
                        break;
                    }
                    default: // "after": a plain epilogue holds no delimiter
                        if (indexOf(buf, blen, d, 0) >= 0) bad = true;
                        if (blen > n) drop(blen - n);
                        return;
                }
            }
        }

        void next(byte a, byte b) {
            if (a == '\r' && b == '\n') state = "headers";
            else if (a == '-' && b == '-') state = "epilogue";
            else bad = true;
        }

        boolean headers(byte[] block) {
            for (int i = 0; i < block.length; i++) {
                if (block[i] == '\r' && i + 1 < block.length && block[i + 1] == '\n') { i++; continue; }
                if (block[i] == '\r' || block[i] == '\n') return false;
            }
            Map<String, String> h = new java.util.LinkedHashMap<>();
            int start = 0;
            while (start <= block.length) {
                int e = indexOf(block, block.length, new byte[] {'\r', '\n'}, start);
                int end = e < 0 ? block.length : e;
                if (end == start || block[start] == ' ' || block[start] == '\t') return false;
                int colon = -1;
                for (int i = start; i < end; i++) if (block[i] == ':') { colon = i; break; }
                if (colon < 0) return false;
                StringBuilder kb = new StringBuilder();
                for (int i = start; i < colon; i++) kb.append((char) (block[i] & 0xFF));
                String k = kb.toString().toLowerCase(Locale.ROOT);
                if (k.isEmpty() || !k.equals(Js.pyTrim(k)) || h.containsKey(k)) return false;
                int vs = colon + 1, ve = end;
                while (vs < ve && " \t\n\r\u000b\f".indexOf(block[vs]) >= 0) vs++;
                while (ve > vs && " \t\n\r\u000b\f".indexOf(block[ve - 1]) >= 0) ve--;
                h.put(k, Js.utf8Text(Arrays.copyOfRange(block, vs, ve)));
                if (e < 0) break;
                start = e + 2;
            }
            String[] disp = disposition(h.getOrDefault("content-disposition", ""));
            String cte = Js.lower(Js.pyTrim(h.getOrDefault("content-transfer-encoding", "")));
            boolean ok = disp != null;
            switch (cte) {
                case "": case "7bit": case "8bit": case "binary": case "base64": case "quoted-printable": break;
                default: ok = false;
            }
            if (!ok) return false;
            boolean isFile = disp[1].equals("file");
            if (isFile) nfiles++; else nfields++;
            if (nfields > Body.MAX_PARTS || nfiles > Body.MAX_PARTS) return false;
            part = new Part();
            part.name = disp[0];
            part.file = isFile;
            part.cte = cte;
            part.ct = h.getOrDefault("content-type", "");
            cur = new XDefend.BodyPart(disp[0], isFile ? submittedName(dispositionParams(h.get("content-disposition"))) : null, h, cte, part.ct);
            slices.add(cur);
            return true;
        }

        /** every part was closed by a delimiter (offsets known) */
        boolean complete() {
            for (XDefend.BodyPart p : slices) if (p.start < 0 || p.end < p.start) return false;
            return true;
        }

        void content(byte[] b, int off, int len) {
            Part p = part;
            if (p == null || len == 0) return;
            int room = 2 * max + 8 - p.raw.size();
            if (room > 0) p.raw.write(b, off, Math.min(len, room));
            if (len > room) p.over = true;
        }

        void endPart() {
            Part p = part;
            part = null;
            if (p == null) return;
            byte[] raw = p.raw.toByteArray();
            List<byte[]> variants = new ArrayList<>();
            variants.add(raw);
            if (p.cte.equals("base64")) {
                ByteArrayOutputStream v = new ByteArrayOutputStream();
                for (byte c : raw) if (c != ' ' && c != '\t' && c != '\r' && c != '\n') v.write(c);
                byte[] vb = v.toByteArray();
                if (p.over) vb = Arrays.copyOf(vb, vb.length / 4 * 4);
                if (vb.length % 4 != 0) { bad = true; return; }
                try {
                    variants.add(0, Base64.getDecoder().decode(vb));
                } catch (IllegalArgumentException e) {
                    bad = true;
                    return;
                }
            } else if (p.cte.equals("quoted-printable")) variants.add(0, Body.qpDecode(raw));
            if (p.file && !Body.TEXT_CT.matcher(Js.pyTrim(p.ct)).find()) {
                byte[] head = variants.get(0);
                if (head.length > Body.SNIFF_BYTES) head = Arrays.copyOf(head, Body.SNIFF_BYTES);
                if (Body.sniff(head).isEmpty()) {
                    unscanned = true; // opaque binary bytes: a scanning blind spot (strictUploads can refuse it)
                    return; // a real binary upload: never inspected nor size-limited
                }
            }
            if (p.over) tooLarge = true;
            Body.ViewSet texts = new Body.ViewSet();
            List<String> fieldTextList = new ArrayList<>();
            for (byte[] v : variants) {
                int room = max - used;
                if (v.length > room) tooLarge = true;
                if (room <= 0) break;
                boolean whole = !p.over && v.length <= room;
                if (v.length > room) v = Arrays.copyOf(v, room);
                used += v.length;
                if (p.file) {
                    List<Object> views = Body.bodyViewsOf("any", v, whole, p.ct);
                    if (views == null) { bad = true; return; }
                    for (Object x : views) {
                        if (x instanceof String) texts.add(x);
                        else docs.add(x);
                    }
                    continue;
                }
                List<String> labels = new ArrayList<>();
                labels.add("utf-8");
                labels.addAll(declared);
                labels.addAll(Body.declaredCharsets(p.ct));
                String t = Body.oneText(v, labels, whole);
                if (t == null) { bad = true; return; }
                fieldTextList.add(t);
            }
            for (Object t : texts.list) fieldTextList.add((String) t);
            if (!fieldTextList.isEmpty()) {
                fieldNames.add(p.name);
                fieldTexts.add(fieldTextList);
            }
        }

        Result result() {
            if (bad) return new Result(null, true, false);
            Body.ViewSet vs = new Body.ViewSet();
            if (!fieldNames.isEmpty()) {
                Js.ObjBuilder all = new Js.ObjBuilder();
                int most = 0;
                for (int i = 0; i < fieldNames.size(); i++) {
                    for (String t : fieldTexts.get(i)) all.add(fieldNames.get(i), t);
                    most = Math.max(most, fieldTexts.get(i).size());
                }
                vs.add(all.done());
                for (int vi = 0; vi < most; vi++) {
                    Js.ObjBuilder first = new Js.ObjBuilder(), last = new Js.ObjBuilder();
                    for (int i = 0; i < fieldNames.size(); i++) {
                        List<String> ts = fieldTexts.get(i);
                        String t = vi < ts.size() ? ts.get(vi) : ts.get(0);
                        if (!first.has(fieldNames.get(i))) first.set(fieldNames.get(i), t);
                        last.set(fieldNames.get(i), t);
                    }
                    vs.add(first.done());
                    vs.add(last.done());
                }
            }
            if (!docs.list.isEmpty()) vs.add(new ArrayList<>(docs.list)); // every parsed JSON file in one view
            return new Result(vs.list, false, tooLarge);
        }
    }

    // ---- the copy of a multipart body the app is replayed from -------------------------------------------------------

    /** in memory up to 1 MiB, then in a temporary file (deleted when closed) */
    static final class Spool {
        static final int MEM = 1 << 20;
        /** the memory tail, read in place by slice() */
        static final class Mem extends ByteArrayOutputStream {
            byte[] buf() { return buf; }

            int count() { return count; }
        }

        Mem mem = new Mem();
        FileChannel file;
        long fileN;
        boolean noFile;

        void write(byte[] p, int n) {
            if (file == null && !noFile && mem.size() + n > MEM) {
                try {
                    Path t = Files.createTempFile("xdefend-", ".spool");
                    file = FileChannel.open(t, StandardOpenOption.READ, StandardOpenOption.WRITE, StandardOpenOption.DELETE_ON_CLOSE);
                    ByteBuffer b = ByteBuffer.wrap(mem.buf(), 0, mem.count());
                    while (b.hasRemaining()) fileN += file.write(b, fileN);
                    mem = new Mem();
                } catch (IOException | RuntimeException e) {
                    noFile = true;
                    closeFile();
                    fileN = 0; // everything is still in memory
                }
            }
            if (file != null && !noFile) {
                ByteBuffer b = ByteBuffer.wrap(p, 0, n);
                try {
                    while (b.hasRemaining()) fileN += file.write(b, fileN);
                    return;
                } catch (IOException e) {
                    noFile = true; // what was written stays in the file; only the rest goes to memory, in order
                }
                mem.write(p, b.position(), b.remaining());
                return;
            }
            mem.write(p, 0, n);
        }

        long size() { return fileN + mem.size(); }

        InputStream reader() { return slice(0, size()); }

        /** bytes [from, to) of the spooled body, read in place: the file part, then the memory tail */
        InputStream slice(long from, long to) {
            final FileChannel f = file;
            final Mem m = mem;
            final long fn = fileN;
            return new InputStream() {
                long pos = from;

                @Override public int read() throws IOException {
                    byte[] one = new byte[1];
                    return read(one, 0, 1) < 0 ? -1 : one[0] & 0xFF;
                }

                @Override public int read(byte[] b, int off, int len) throws IOException {
                    if (len == 0) return 0;
                    if (pos >= to) return -1;
                    int want = (int) Math.min(len, to - pos);
                    if (pos < fn) {
                        if (f == null || !f.isOpen()) throw new IOException("xdefend: the request's body copy is closed (the request is done)");
                        int k = f.read(ByteBuffer.wrap(b, off, (int) Math.min(want, fn - pos)), pos);
                        if (k < 0) return -1;
                        pos += k;
                        return k;
                    }
                    int at = (int) (pos - fn);
                    int k = Math.min(want, m.count() - at);
                    if (k <= 0) return -1;
                    System.arraycopy(m.buf(), at, b, off, k);
                    pos += k;
                    return k;
                }
            };
        }

        private void closeFile() {
            if (file != null) {
                try {
                    file.close();
                } catch (IOException ignored) {
                    // nothing to do
                }
                file = null;
            }
        }

        void close() { closeFile(); }
    }
}
