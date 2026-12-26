package com.xtarwall.xdefend.console;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

/** A fake transport (no socket): records every POST and answers with the responder. */
final class Fake implements Transport {
    static final String ORG = "0b8f3c1e-2d4a-4b6c-8e9f-1a2b3c4d5e6f";
    static final byte[] TRIP = new byte[32];
    static {
        for (int i = 0; i < 32; i++) TRIP[i] = (byte) (i * 7 + 1);
    }
    static final String TRIP_KEY = Base64.getUrlEncoder().withoutPadding().encodeToString(TRIP);
    static final byte[] KEY = Wire.hmac(TRIP, Console.DEFEND_KEY_CONTEXT.getBytes(StandardCharsets.US_ASCII));

    static final class Call {
        final String url;
        final Map<String, String> headers;
        final byte[] raw;
        final String body;
        final Map<String, Object> json;

        @SuppressWarnings("unchecked")
        Call(String url, Map<String, String> headers, byte[] raw) {
            this.url = url;
            this.headers = headers;
            this.raw = raw;
            this.body = new String(raw, StandardCharsets.UTF_8);
            try {
                this.json = (Map<String, Object>) Json.parse(body);
            } catch (Json.NotJson e) {
                throw new AssertionError(e);
            }
        }

        String kind() { return url.substring(url.lastIndexOf('/') + 1); }
    }

    final List<Call> calls = new ArrayList<>();
    volatile Function<Call, Reply> responder = c -> new Reply(200, Map.of(), new byte[0]);
    int active, maxActive;

    @Override
    public Reply post(String url, Map<String, String> headers, byte[] body, Duration timeout, int maxBody) throws java.io.IOException {
        Call c = new Call(url, headers, body);
        synchronized (this) {
            calls.add(c);
            active++;
            maxActive = Math.max(maxActive, active);
        }
        try {
            Reply r = responder.apply(c);
            if (r == null) throw new java.io.IOException("unreachable");
            return r;
        } finally {
            synchronized (this) {
                active--;
            }
        }
    }

    synchronized List<Call> calls(String kind) {
        List<Call> out = new ArrayList<>();
        for (Call c : calls) if (c.kind().equals(kind)) out.add(c);
        return out;
    }

    /** a console answer signed at t (unix seconds) */
    static Reply answer(long t, String json) {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        return new Reply(200, Map.of(Console.SIGNATURE_HEADER, List.of("t=" + t + ",v1=" + Wire.sign(KEY, t, b))), b);
    }
}
