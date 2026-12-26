package com.xtarwall.xdefend.console;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * How the console artifact sends one signed POST. The default is {@link #http} ({@code java.net.http.HttpClient} with
 * no proxy of any kind and no redirect followed); tests, or your own HTTP stack, pass another one. A transport throws
 * {@link IOException} for an unreachable / timed-out console (the reporter treats it as status 0, retryable).
 */
public interface Transport {
    /**
     * One POST of exactly these body bytes with these headers, within timeout. {@code maxBody}: a 200 answer whose declared
     * Content-Length is larger is not read (body null); otherwise at most maxBody + 1 bytes are read.
     */
    Reply post(String url, Map<String, String> headers, byte[] body, Duration timeout, int maxBody) throws IOException;

    /** What came back: the status, the headers (lower-case names, every value) and the body bytes read (null = not read). */
    final class Reply {
        final int status;
        final Map<String, List<String>> headers;
        final byte[] body;

        public Reply(int status, Map<String, List<String>> headers, byte[] body) {
            this.status = status;
            Map<String, List<String>> h = new TreeMap<>();
            if (headers != null) for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey() == null || e.getValue() == null) continue;
                h.computeIfAbsent(e.getKey().toLowerCase(Locale.ROOT), k -> new java.util.ArrayList<>()).addAll(e.getValue());
            }
            this.headers = Collections.unmodifiableMap(h);
            this.body = body;
        }

        public int status() { return status; }
        public Map<String, List<String>> headers() { return headers; }
        public byte[] body() { return body; }

        List<String> all(String name) {
            List<String> v = headers.get(name);
            return v == null ? Collections.emptyList() : v;
        }

        String first(String name) {
            List<String> v = all(name);
            return v.isEmpty() ? null : v.get(0);
        }
    }

    /**
     * The default transport: one {@code HttpClient} with {@link HttpClient.Builder#proxy} set to
     * {@link HttpClient.Builder#NO_PROXY} (no system or environment proxy), {@link HttpClient.Redirect#NEVER} (a 3xx is the
     * answer, never followed: the signed telemetry goes only to the configured console) and a connect timeout. ONE deadline
     * covers the whole exchange, the body included (REVIEW-AUTO-XD034 5): a console that sends its headers and then stalls
     * the body fails the post at the timeout (the exchange is cancelled), so it never holds a slot or the next pull. A body
     * that is not wanted (not a 200, a declared length past maxBody, or maxBody 0) is never read: the answer returns at the
     * headers and the stream is cancelled.
     */
    static Transport http(Duration connectTimeout, Executor executor) {
        HttpClient.Builder b = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).followRedirects(HttpClient.Redirect.NEVER)
                .connectTimeout(connectTimeout);
        if (executor != null) b.executor(executor);
        HttpClient client = b.build();
        return (url, headers, body, timeout, maxBody) -> {
            long deadline = System.nanoTime() + timeout.toNanos();
            HttpRequest.Builder rb = HttpRequest.newBuilder(URI.create(url)).timeout(timeout).POST(HttpRequest.BodyPublishers.ofByteArray(body));
            for (Map.Entry<String, String> e : headers.entrySet()) rb.header(e.getKey(), e.getValue());
            List<Bounded> subs = new java.util.concurrent.CopyOnWriteArrayList<>();
            CompletableFuture<HttpResponse<byte[]>> f = client.sendAsync(rb.build(), info -> {
                long declared = info.headers().firstValueAsLong("content-length").orElse(-1);
                Bounded s = new Bounded(info.statusCode() == 200 && maxBody > 0 && declared <= maxBody ? (int) Math.min(Integer.MAX_VALUE, maxBody + 1L) : 0);
                subs.add(s);
                return s;
            });
            HttpResponse<byte[]> res;
            try {
                res = f.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                abort(f, subs);
                throw new HttpTimeoutException("console exchange timed out after " + timeout.toMillis() + " ms (body included)");
            } catch (InterruptedException e) {
                abort(f, subs);
                Thread.currentThread().interrupt();
                throw new IOException("interrupted", e);
            } catch (ExecutionException e) {
                abort(f, subs);
                Throwable c = e.getCause() == null ? e : e.getCause();
                if (c instanceof IOException) throw (IOException) c;
                throw new IOException(String.valueOf(c), c);
            }
            return new Reply(res.statusCode(), res.headers().map(), res.body());
        };
    }

    private static void abort(CompletableFuture<?> f, List<Bounded> subs) {
        for (Bounded s : subs) s.cancel();
        f.cancel(true); // JDK 16+: cancels the exchange
    }
}

/**
 * Collects at most {@code limit} body bytes, then completes and cancels the stream; limit 0 = the body is not read at
 * all (completes with null at once). Bounded memory whatever the console sends.
 */
final class Bounded implements HttpResponse.BodySubscriber<byte[]> {
    private final int limit;
    private final CompletableFuture<byte[]> result = new CompletableFuture<>();
    private final java.io.ByteArrayOutputStream out;
    private volatile Flow.Subscription sub;

    Bounded(int limit) {
        this.limit = limit;
        this.out = limit > 0 ? new java.io.ByteArrayOutputStream(Math.min(limit, 8192)) : null;
    }

    @Override
    public CompletionStage<byte[]> getBody() { return result; }

    @Override
    public void onSubscribe(Flow.Subscription s) {
        sub = s;
        if (limit == 0) {
            result.complete(null);
            s.cancel();
        } else {
            s.request(1);
        }
    }

    @Override
    public void onNext(List<ByteBuffer> items) {
        if (result.isDone()) return;
        for (ByteBuffer bb : items) {
            int n = Math.min(bb.remaining(), limit - out.size());
            byte[] chunk = new byte[n];
            bb.get(chunk);
            out.write(chunk, 0, n);
            if (out.size() >= limit) {
                result.complete(out.toByteArray());
                sub.cancel();
                return;
            }
        }
        sub.request(1);
    }

    @Override
    public void onError(Throwable t) { result.completeExceptionally(t); }

    @Override
    public void onComplete() { result.complete(out == null ? null : out.toByteArray()); }

    void cancel() {
        result.completeExceptionally(new HttpTimeoutException("cancelled"));
        Flow.Subscription s = sub;
        if (s != null) s.cancel();
    }
}
