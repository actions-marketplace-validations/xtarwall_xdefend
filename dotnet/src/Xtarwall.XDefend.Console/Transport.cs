#nullable disable
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;

namespace Xtarwall.XDefend.Console;

/// <summary>
/// How the console package sends one signed POST. The default is <see cref="HttpTransport"/> (no proxy of any kind, no
/// redirect followed, one deadline over the whole exchange); tests, or your own HTTP stack, pass another one. A transport
/// throws (any exception) for an unreachable / timed-out console: the reporter treats that as status 0 (retryable).
/// </summary>
public interface ITransport
{
    /// <summary>One POST of exactly these body bytes with these headers, within timeout (the answer body included).
    /// maxBody: a 200 answer whose declared Content-Length is larger is not read (body null); otherwise at most
    /// maxBody + 1 bytes are read; any other status or maxBody 0: the body is not read.</summary>
    Task<TransportReply> PostAsync(string url, IReadOnlyList<KeyValuePair<string, string>> headers, byte[] body, TimeSpan timeout, int maxBody);
}

/// <summary>
/// The reporter-side deadline over ANY transport (a custom <see cref="ITransport"/> included): a PostAsync whose task has
/// not finished by timeout + 1 s counts as unreachable (status 0, retryable) and the reporter moves on; the abandoned
/// task's late result or failure is observed and dropped. As the JVM reporter's and console.js's leases.
/// </summary>
internal static class TransportDeadline
{
    internal static readonly TimeSpan Grace = TimeSpan.FromSeconds(1);

    internal static async Task<TransportReply> PostAsync(ITransport transport, string url, IReadOnlyList<KeyValuePair<string, string>> headers, byte[] body, TimeSpan timeout, int maxBody)
    {
        Task<TransportReply> task = transport.PostAsync(url, headers, body, timeout, maxBody);
        if (task == null) return null;
        try
        {
            return await task.WaitAsync(timeout + Grace).ConfigureAwait(false);
        }
        catch (TimeoutException) when (!task.IsCompleted)
        {
            _ = task.ContinueWith(x => _ = x.Exception, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            throw new TimeoutException("transport gave no answer within " + (long)(timeout + Grace).TotalMilliseconds + " ms");
        }
    }
}

/// <summary>What came back: the status, the headers (lower-case names, every value) and the body bytes read (null = not read).</summary>
public sealed class TransportReply
{
    private readonly Dictionary<string, List<string>> headers = new Dictionary<string, List<string>>(StringComparer.Ordinal);

    public TransportReply(int status, IEnumerable<KeyValuePair<string, string>> headers, byte[] body)
    {
        Status = status;
        Body = body;
        if (headers != null)
            foreach (var h in headers)
            {
                if (h.Key == null || h.Value == null) continue;
                string k = h.Key.ToLowerInvariant();
                if (!this.headers.TryGetValue(k, out var l)) this.headers[k] = l = new List<string>();
                l.Add(h.Value);
            }
    }

    public int Status { get; }
    public byte[] Body { get; }

    /// <summary>every value of a header (name in any case)</summary>
    public IReadOnlyList<string> All(string name) =>
        headers.TryGetValue(name.ToLowerInvariant(), out var l) ? l : (IReadOnlyList<string>)Array.Empty<string>();

    /// <summary>the first value of a header, or null</summary>
    public string First(string name)
    {
        var l = All(name);
        return l.Count == 0 ? null : l[0];
    }
}

/// <summary>
/// The default transport: one <see cref="HttpClient"/> over a <see cref="SocketsHttpHandler"/> with UseProxy = false (no
/// system or environment proxy), AllowAutoRedirect = false (a 3xx is the answer, never followed: the signed telemetry goes
/// only to the configured console), no cookies, no automatic decompression. ONE deadline covers the whole exchange, the
/// answer body included: a console that sends its headers and then trickles the body fails the post at the timeout, so it
/// never holds a slot or the next pull (the JVM #92 bug). DNS resolution is inside that deadline too (the connect is
/// cancelled with it).
/// </summary>
public sealed class HttpTransport : ITransport, IDisposable
{
    private readonly HttpClient client;

    public HttpTransport() : this(TimeSpan.FromSeconds(30)) { }

    public HttpTransport(TimeSpan connectTimeout)
    {
        var h = new SocketsHttpHandler
        {
            UseProxy = false,
            Proxy = null,
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.None,
            UseCookies = false,
            ConnectTimeout = connectTimeout <= TimeSpan.Zero ? TimeSpan.FromSeconds(30) : connectTimeout,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        client = new HttpClient(h, true) { Timeout = Timeout.InfiniteTimeSpan };
    }

    /// <summary>Releases the HttpClient (and its connections). A reporter keeps the transport it was given for its whole
    /// life; dispose your own HttpTransport only once no reporter uses it.</summary>
    public void Dispose() => client.Dispose();

    public async Task<TransportReply> PostAsync(string url, IReadOnlyList<KeyValuePair<string, string>> headers, byte[] body, TimeSpan timeout, int maxBody)
    {
        using var cts = new CancellationTokenSource(timeout);
        using var req = new HttpRequestMessage(HttpMethod.Post, url);
        var content = new ByteArrayContent(body ?? Array.Empty<byte>());
        foreach (var kv in headers)
        {
            if (string.Equals(kv.Key, "content-type", StringComparison.OrdinalIgnoreCase)) content.Headers.TryAddWithoutValidation("Content-Type", kv.Value);
            else req.Headers.TryAddWithoutValidation(kv.Key, kv.Value);
        }
        req.Content = content;
        try
        {
            using HttpResponseMessage res = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
            var hs = new List<KeyValuePair<string, string>>();
            foreach (var h in res.Headers.NonValidated) foreach (string v in h.Value) hs.Add(new KeyValuePair<string, string>(h.Key, v));
            foreach (var h in res.Content.Headers.NonValidated) foreach (string v in h.Value) hs.Add(new KeyValuePair<string, string>(h.Key, v));
            int status = (int)res.StatusCode;
            long? declared = res.Content.Headers.ContentLength;
            byte[] data = null;
            if (status == 200 && maxBody > 0 && (declared == null || declared.Value <= maxBody))
            {
                using Stream s = await res.Content.ReadAsStreamAsync(cts.Token).ConfigureAwait(false);
                int limit = maxBody + 1;
                var ms = new MemoryStream(Math.Min(limit, 8192));
                byte[] buf = new byte[8192];
                while (ms.Length < limit)
                {
                    int n = await s.ReadAsync(buf.AsMemory(0, (int)Math.Min(buf.Length, limit - ms.Length)), cts.Token).ConfigureAwait(false);
                    if (n <= 0) break;
                    ms.Write(buf, 0, n);
                }
                data = ms.ToArray();
            }
            return new TransportReply(status, hs, data);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
            throw new TimeoutException("console exchange timed out after " + (long)timeout.TotalMilliseconds + " ms (body included)");
        }
    }
}
