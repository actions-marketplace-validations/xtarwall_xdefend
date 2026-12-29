#nullable disable
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace Xtarwall.XDefend.Console;

/// <summary>One queued event as the exporters send it: Ts in ms since the epoch, Sev, the message and the fields in order
/// (string, number or bool values; anything else is left out).</summary>
public sealed class ExporterRecord
{
    public ExporterRecord(double ts, string sev, string msg, IEnumerable<KeyValuePair<string, object>> fields)
    {
        Ts = ts;
        Sev = sev != null && Exporters.Sev.ContainsKey(sev) ? sev : "low";
        Msg = msg ?? "";
        Fields = fields == null ? new List<KeyValuePair<string, object>>() : new List<KeyValuePair<string, object>>(fields);
    }

    public double Ts { get; }
    public string Sev { get; }
    public string Msg { get; }
    public IReadOnlyList<KeyValuePair<string, object>> Fields { get; }
}

/// <summary>What an exporter did so far.</summary>
public readonly record struct ExporterStats(int Queued, int Sent, int Dropped, int Failed);

/// <summary>The queue and formatting options every exporter shares; zero = the default.</summary>
public class ExporterOptions
{
    /// <summary>1..100000, default 1000</summary>
    public int MaxQueue { get; set; }
    /// <summary>1..1000, default 100</summary>
    public int BatchSize { get; set; }
    /// <summary>10 ms..60 s, default 1 s</summary>
    public TimeSpan FlushInterval { get; set; }
    /// <summary>One total deadline per request / connect + handshake + write, 100 ms..60 s, default 5 s</summary>
    public TimeSpan Timeout { get; set; }
    /// <summary>Told about drops and failed sends (host only); anything it throws is swallowed.</summary>
    public Action<Exception> OnError { get; set; }
    /// <summary>The message: (event, path to report). Use the path argument, never ev.Path.</summary>
    public Func<Event, string, string> Describe { get; set; }
    /// <summary>critical, high, medium, low or info: (event, path to report)</summary>
    public Func<Event, string, string> Severity { get; set; }
    /// <summary>The record fields in order: (event, path to report)</summary>
    public Func<Event, string, IEnumerable<KeyValuePair<string, object>>> Fields { get; set; }
}

/// <summary>Options of <see cref="Exporters.Otlp"/>.</summary>
public sealed class OtlpExporterOptions : ExporterOptions
{
    /// <summary>https://collector:4318/v1/logs (plain http only for localhost, 127.0.0.1, [::1])</summary>
    public string Endpoint { get; set; }
    /// <summary>Request headers (e.g. Authorization); names and values are checked, no CR, LF or NUL.</summary>
    public IDictionary<string, string> Headers { get; set; }
    /// <summary>resource service.name, default "xdefend"</summary>
    public string ServiceName { get; set; }
    /// <summary>A private CA: trusted by this exporter only (never added to the system trust); null = the system roots.</summary>
    public X509Certificate2Collection CaCertificates { get; set; }
}

/// <summary>Options of <see cref="Exporters.Syslog"/>.</summary>
public sealed class SyslogExporterOptions : ExporterOptions
{
    /// <summary>host name or address (an IPv6 address may be in brackets)</summary>
    public string Host { get; set; }
    /// <summary>default 6514 (TLS) or 601 (plain TCP)</summary>
    public int Port { get; set; }
    /// <summary>plain TCP: only for localhost, 127.0.0.1 or ::1</summary>
    public bool PlainTcp { get; set; }
    /// <summary>A private CA: trusted by this exporter only. Certificate checks cannot be turned off.</summary>
    public X509Certificate2Collection CaCertificates { get; set; }
    /// <summary>The name the certificate must carry when it differs from Host.</summary>
    public string ServerName { get; set; }
    /// <summary>0..23, default 13 (log audit)</summary>
    public int? Facility { get; set; }
    /// <summary>default "xdefend"</summary>
    public string AppName { get; set; }
    /// <summary>default this machine's name</summary>
    public string Hostname { get; set; }
}

/// <summary>The RFC 5424 header of <see cref="Exporters.FormatSyslog"/>; null = facility 13, app "xdefend", host and process "-", SD-ID xdefend@32473.</summary>
public sealed class SyslogFormat
{
    public int? Facility { get; set; }
    public string AppName { get; set; }
    public string Hostname { get; set; }
    public string ProcId { get; set; }
    public string SdId { get; set; }
}

/// <summary>A built exporter: Push from OnEvent, Close (or Dispose) at shutdown.</summary>
public sealed class Exporter : IDisposable
{
    private readonly ExportQueue q;

    internal Exporter(string kind, ExportQueue q) { Kind = kind; this.q = q; }

    public string Kind { get; }
    /// <summary>Queue one guard event; false = dropped (queue full, closed, or a formatter threw). Never blocks, never throws.</summary>
    public bool Push(Event ev) => q.Push(ev);
    /// <summary>Send everything queued now; returns when it is sent or dropped.</summary>
    public void Flush() => q.Flush();
    /// <summary>Stop taking events, send what is queued (bounded by Timeout per batch), then release the connection.</summary>
    public void Close() => q.Close();
    public void Dispose() => q.Close();
    public ExporterStats Stats => q.Snapshot();
}

internal sealed class ExportQueue
{
    private readonly string name;
    private readonly int maxQueue, batch;
    private readonly TimeSpan flushEvery;
    private readonly Action<Exception> userErr;
    private readonly Func<Event, string, string> describe, severity;
    private readonly Func<Event, string, IEnumerable<KeyValuePair<string, object>>> fields;
    private readonly Action<List<ExporterRecord>> send;
    private readonly Action after;
    private readonly Queue<ExporterRecord> q = new Queue<ExporterRecord>();
    private readonly object gate = new object();
    private readonly Thread worker;
    private int sent, dropped, failed;
    private bool closed;
    private long dropTold = long.MinValue / 2, flushReq, flushDone;

    internal ExportQueue(ExporterOptions o, string name, Action<List<ExporterRecord>> send, Action after)
    {
        this.name = name;
        maxQueue = Exporters.Clamp(o.MaxQueue, 1, 100_000, 1000);
        batch = Exporters.Clamp(o.BatchSize, 1, 1000, 100);
        flushEvery = Exporters.Clamp(o.FlushInterval, TimeSpan.FromMilliseconds(10), TimeSpan.FromMinutes(1), TimeSpan.FromSeconds(1));
        userErr = o.OnError;
        describe = o.Describe ?? Exporters.DefaultDescribe;
        severity = o.Severity ?? Exporters.DefaultSeverity;
        fields = o.Fields ?? Exporters.DefaultFields;
        this.send = send;
        this.after = after;
        worker = new Thread(Run) { IsBackground = true, Name = "xdefend-" + name.Replace(' ', '-') };
        worker.Start();
    }

    private void OnError(Exception e)
    {
        if (userErr == null) return;
        try { userErr(e); } catch (Exception) { /* never break the caller */ }
    }

    internal bool Push(Event ev)
    {
        try
        {
            if (ev == null) return false;
            bool tell = false;
            int n = -1;
            lock (gate)
            {
                if (closed) return false;
                if (q.Count >= maxQueue)
                {
                    dropped++;
                    long t = Environment.TickCount64;
                    if (t - dropTold >= 1000) { dropTold = t; tell = true; }
                    n = dropped;
                }
            }
            if (n >= 0)
            {
                if (tell) OnError(new IOException(name + ": queue full (" + maxQueue + "); events dropped (" + n + " so far)"));
                return false;
            }
            ExporterRecord r;
            try
            {
                string path = string.IsNullOrEmpty(ev.ReportPath) ? ev.Path ?? "" : ev.ReportPath; // the path cut from the RAW target
                string sev = (severity(ev, path) ?? "low").ToLowerInvariant();
                var f = fields(ev, path);
                string msg = Exporters.Inert(describe(ev, path), 2048);
                double ts = ev.Timestamp;
                if (double.IsNaN(ts) || double.IsInfinity(ts) || ts < 0 || ts > Exporters.MaxIsoMs) ts = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
                r = new ExporterRecord(ts, sev, msg, f);
            }
            catch (Exception)
            {
                lock (gate) dropped++;
                OnError(new IOException(name + ": formatter threw; event dropped"));
                return false;
            }
            lock (gate)
            {
                if (closed) return false;
                if (q.Count >= maxQueue) { dropped++; return false; } // filled while this one was formatted: still bounded
                q.Enqueue(r);
                if (q.Count >= batch) Monitor.PulseAll(gate);
            }
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private List<ExporterRecord> Take()
    {
        lock (gate)
        {
            if (q.Count == 0) return null;
            var b = new List<ExporterRecord>(Math.Min(batch, q.Count));
            while (b.Count < batch && q.Count > 0) b.Add(q.Dequeue());
            return b;
        }
    }

    private void Drain()
    {
        for (var b = Take(); b != null; b = Take())
        {
            Exception err = null;
            try { send(b); } catch (Exception e) { err = e; }
            lock (gate) { if (err == null) sent += b.Count; else failed += b.Count; }
            if (err != null) OnError(new IOException(name + ": send failed, " + b.Count + " event(s) dropped (" + Exporters.Inert(err.Message ?? "error", 200) + ")"));
        }
    }

    private void Run()
    {
        try
        {
            long next = Environment.TickCount64 + (long)flushEvery.TotalMilliseconds;
            while (true)
            {
                long req;
                lock (gate)
                {
                    while (!closed && q.Count < batch && flushReq == flushDone)
                    {
                        long wait = next - Environment.TickCount64;
                        if (wait <= 0) break;
                        Monitor.Wait(gate, (int)Math.Min(wait, int.MaxValue));
                    }
                    req = flushReq;
                }
                Drain();
                next = Environment.TickCount64 + (long)flushEvery.TotalMilliseconds;
                lock (gate)
                {
                    flushDone = req;
                    Monitor.PulseAll(gate);
                    if (closed && q.Count == 0) break;
                }
            }
        }
        finally
        {
            try { after?.Invoke(); } catch (Exception) { /* closing */ }
            lock (gate) { flushDone = long.MaxValue; Monitor.PulseAll(gate); }
        }
    }

    internal void Flush()
    {
        if (Thread.CurrentThread == worker) return;
        lock (gate)
        {
            long my = ++flushReq;
            Monitor.PulseAll(gate);
            while (flushDone < my && worker.IsAlive) Monitor.Wait(gate, 100);
        }
    }

    internal void Close()
    {
        lock (gate) { closed = true; Monitor.PulseAll(gate); }
        if (Thread.CurrentThread == worker) return;
        worker.Join();
    }

    internal ExporterStats Snapshot()
    {
        lock (gate) return new ExporterStats(q.Count, sent, dropped, failed);
    }
}

/// <summary>
/// Opt-in network exporters for the guard's events, the .NET port of @xtarwall/xdefend-console/exporters (row 67). OFF
/// by default: nothing is sent unless you build an exporter and call Push(ev) from your guard's OnEvent. No new dependency
/// (HttpClient, Socket, SslStream).
/// <para><see cref="Otlp"/>: OpenTelemetry logs, OTLP/HTTP JSON, POST to the exact endpoint you give. Its own handler: no
/// proxy, redirects never followed, the certificate and host name always verified (CaCertificates trusts a private CA for
/// this exporter only), the response body never read, one total deadline per request.</para>
/// <para><see cref="Syslog"/>: syslog RFC 5424 over TLS (RFC 5425 octet counting, port 6514), certificate and host name
/// always verified; the same bytes as the JavaScript exporter for the same record. One total deadline covers connect,
/// handshake and write (the socket is closed when it passes), and the close.</para>
/// Every exporter: a bounded queue (MaxQueue, default 1000): Push never blocks and never throws; a full queue DROPS the
/// new event (counted, OnError told at most once a second). One sender thread; a failed send drops that batch (never
/// retried). Plain http / TCP only to localhost, 127.0.0.1 or ::1. Errors name the host only.
/// </summary>
public static class Exporters
{
    internal static readonly Dictionary<string, (int Num, string Text, int Sys)> Sev = new Dictionary<string, (int, string, int)>(StringComparer.Ordinal)
    {
        ["critical"] = (21, "FATAL", 2), ["high"] = (17, "ERROR", 3), ["medium"] = (13, "WARN", 4), ["low"] = (9, "INFO", 5), ["info"] = (9, "INFO", 6),
    };
    internal const long MaxIsoMs = 253402300799999L; // year 9999: anything else is the push time
    private static readonly HashSet<string> Loopback = new HashSet<string>(StringComparer.Ordinal) { "localhost", "127.0.0.1", "[::1]", "::1" };
    private static readonly Regex Hex64 = new Regex("^[0-9a-f]{64}$", RegexOptions.CultureInvariant);
    private static readonly Regex HeaderName = new Regex("^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}$", RegexOptions.CultureInvariant);
    private static readonly Regex PrintableName = new Regex("^[\\x21-\\x7e]{1,128}$", RegexOptions.CultureInvariant);
    private static readonly Regex SyslogHost = new Regex("^[A-Za-z0-9.:\\-\\[\\]]{1,253}$", RegexOptions.CultureInvariant);
    private static readonly HashSet<string> Reserved = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "host", "content-length", "transfer-encoding", "connection", "expect", "upgrade", "te", "keep-alive", "trailer", "proxy-connection", "content-type",
    };

    internal static int Clamp(int v, int lo, int hi, int d) => v == 0 ? d : Math.Max(lo, Math.Min(hi, v));
    internal static TimeSpan Clamp(TimeSpan v, TimeSpan lo, TimeSpan hi, TimeSpan d) => v == TimeSpan.Zero ? d : v < lo ? lo : v > hi ? hi : v;

    private static bool Invisible(char c) =>
        c <= 0x1f || (c >= 0x7f && c <= 0x9f) || c == 0x200e || c == 0x200f || (c >= 0x202a && c <= 0x202e) || (c >= 0x2066 && c <= 0x2069);

    /// <summary>Drops control, C1 and bidi characters and cuts to max UTF-16 units, as JavaScript's replace + slice; an
    /// unpaired surrogate (a cut through a pair) becomes U+FFFD, which is what JavaScript's UTF-8 encoding writes.</summary>
    internal static string Inert(object v, int max)
    {
        string s = v as string ?? (v == null ? "" : Convert.ToString(v, CultureInfo.InvariantCulture));
        var b = new StringBuilder(Math.Min(s.Length, max));
        for (int i = 0; i < s.Length && b.Length < max; i++) if (!Invisible(s[i])) b.Append(s[i]);
        for (int i = 0; i < b.Length; i++)
        {
            if (char.IsHighSurrogate(b[i]))
            {
                if (i + 1 < b.Length && char.IsLowSurrogate(b[i + 1])) i++;
                else b[i] = (char)0xFFFD;
            }
            else if (char.IsLowSurrogate(b[i]))
            {
                b[i] = (char)0xFFFD;
            }
        }
        return b.ToString();
    }

    /// <summary>A number as JavaScript's String(n) writes the values events carry (no exponent).</summary>
    internal static string JsNumber(double n)
    {
        if (double.IsNaN(n)) return "NaN";
        if (double.IsPositiveInfinity(n)) return "Infinity";
        if (double.IsNegativeInfinity(n)) return "-Infinity";
        if (n == 0) return "0";
        if (n == Math.Floor(n) && Math.Abs(n) < 9.0e18) return ((long)n).ToString(CultureInfo.InvariantCulture);
        string r = n.ToString("R", CultureInfo.InvariantCulture);
        if (r.IndexOf('E') >= 0 && Math.Abs(n) < 7.9e28 && Math.Abs(n) > 1e-28) r = ((decimal)n).ToString(CultureInfo.InvariantCulture);
        return r;
    }

    /// <summary>The allow-list a record carries when no Fields function is given.</summary>
    public static IEnumerable<KeyValuePair<string, object>> DefaultFields(Event ev, string path)
    {
        var f = new List<KeyValuePair<string, object>>();
        void Str(string k, string v) { if (!string.IsNullOrEmpty(v)) f.Add(new KeyValuePair<string, object>(k, Inert(v, 512))); }
        Str("type", ev.Type);
        Str("action", ev.Action);
        Str("ruleId", ev.RuleId);
        Str("method", ev.Method);
        Str("path", path);
        Str("ip", ev.Ip);
        if (!double.IsNaN(ev.Timestamp) && !double.IsInfinity(ev.Timestamp)) f.Add(new KeyValuePair<string, object>("timestamp", ev.Timestamp));
        if (ev.Expires is double e && !double.IsNaN(e) && !double.IsInfinity(e)) f.Add(new KeyValuePair<string, object>("expires", e));
        if (ev.Identity != null && ev.Identity.Hash != null && Hex64.IsMatch(ev.Identity.Hash)) f.Add(new KeyValuePair<string, object>("identity.hash", ev.Identity.Hash));
        return f;
    }

    internal static string DefaultSeverity(Event ev, string path)
    {
        string t = ev.Type ?? "";
        if (t == "response" || t == "decoy_hit" || t == "slam_blocked") return "high";
        return ev.Action == "blocked" ? "medium" : "low";
    }

    internal static string DefaultDescribe(Event ev, string path)
    {
        var s = new StringBuilder(string.IsNullOrEmpty(ev.Type) ? "event" : ev.Type);
        foreach (string p in new[] { ev.Action, ev.Method, path }) if (!string.IsNullOrEmpty(p)) s.Append(' ').Append(p);
        return s.ToString();
    }

    /// <summary>a server certificate check: the system roots, or ONLY the private CA (a chain built against that CA as a
    /// custom root, never the system store); a name mismatch, a missing certificate or a certificate not issued for servers (no serverAuth) always fails</summary>
    internal static RemoteCertificateValidationCallback Verify(X509Certificate2Collection ca)
    {
        if (ca == null || ca.Count == 0) return null; // the platform default: errors must be None
        return (sender, cert, chain, errors) =>
        {
            if (cert == null || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None) return false;
            using var c = new X509Chain();
            c.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            c.ChainPolicy.CustomTrustStore.AddRange(ca);
            c.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            c.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1")); // serverAuth: a client-only certificate from the CA is refused
            if (chain != null) foreach (X509ChainElement el in chain.ChainElements) c.ChainPolicy.ExtraStore.Add(el.Certificate);
            using var leaf = new X509Certificate2(cert);
            return c.Build(leaf);
        };
    }

    // ---- OTLP --------------------------------------------------------------------------------------------------------

    /// <summary>Build an OpenTelemetry logs exporter (OTLP/HTTP, JSON). Off until built; a bad option throws ArgumentException.</summary>
    public static Exporter Otlp(OtlpExporterOptions o)
    {
        const string name = "otlp exporter";
        if (o == null || string.IsNullOrEmpty(o.Endpoint) || !Uri.TryCreate(o.Endpoint, UriKind.Absolute, out Uri u) || string.IsNullOrEmpty(u.Host))
            throw new ArgumentException(name + ": endpoint must be an absolute URL");
        if (!string.IsNullOrEmpty(u.UserInfo)) throw new ArgumentException(name + ": endpoint must not carry a user name or password (use headers)");
        string scheme = u.Scheme.ToLowerInvariant(), host = u.Host.ToLowerInvariant();
        if (scheme != "https" && !(scheme == "http" && Loopback.Contains(host)))
            throw new ArgumentException(name + ": endpoint must be https:// (plain http only for localhost, 127.0.0.1 or [::1])");
        var headers = new List<KeyValuePair<string, string>>();
        if (o.Headers != null)
            foreach (var h in o.Headers)
            {
                bool ok = h.Key != null && HeaderName.IsMatch(h.Key) && h.Value != null && h.Value.IndexOfAny(new[] { '\r', '\n', '\0' }) < 0 && !Reserved.Contains(h.Key);
                if (ok)
                {
                    using var probe = new HttpRequestMessage();
                    try { probe.Headers.Add(h.Key, h.Value); } catch (Exception) { ok = false; }
                }
                if (!ok) throw new ArgumentException(name + ": header " + (h.Key != null && PrintableName.IsMatch(h.Key) ? h.Key : "(bad name)") + " is not a valid header");
                headers.Add(h);
            }
        TimeSpan timeout = Clamp(o.Timeout, TimeSpan.FromMilliseconds(100), TimeSpan.FromMinutes(1), TimeSpan.FromSeconds(5));
        long timeoutMs = (long)timeout.TotalMilliseconds;
        var handler = new SocketsHttpHandler
        {
            UseProxy = false, // no system or environment proxy
            AllowAutoRedirect = false, // a 3xx is an error, never followed
            UseCookies = false,
            ConnectTimeout = timeout,
            PooledConnectionLifetime = TimeSpan.Zero,
            SslOptions = new SslClientAuthenticationOptions
            {
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                RemoteCertificateValidationCallback = Verify(o.CaCertificates),
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            },
        };
        var client = new HttpClient(handler) { Timeout = System.Threading.Timeout.InfiniteTimeSpan };
        string service = Inert(o.ServiceName ?? "xdefend", 128);
        if (service.Length == 0) service = "xdefend";
        string where = u.Authority; // host[:port] (no user info: refused above)
        void Send(List<ExporterRecord> batch)
        {
            var sb = new StringBuilder();
            sb.Append("{\"resourceLogs\":[{\"resource\":{\"attributes\":[").Append(OtlpAttr("service.name", service)).Append("]},\"scopeLogs\":[{\"scope\":{\"name\":\"xdefend\"},\"logRecords\":[");
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            for (int i = 0; i < batch.Count; i++)
            {
                var r = batch[i];
                if (i > 0) sb.Append(',');
                var s = Sev[r.Sev];
                sb.Append("{\"timeUnixNano\":\"").Append(((long)Math.Floor(r.Ts)).ToString(CultureInfo.InvariantCulture)).Append("000000\",\"observedTimeUnixNano\":\"")
                  .Append(now.ToString(CultureInfo.InvariantCulture)).Append("000000\",\"severityNumber\":").Append(s.Num.ToString(CultureInfo.InvariantCulture))
                  .Append(",\"severityText\":\"").Append(s.Text).Append("\",\"body\":{\"stringValue\":");
                JsonString(sb, r.Msg);
                sb.Append("},\"attributes\":[");
                bool first = true;
                foreach (var f in r.Fields)
                {
                    string a = OtlpAttr("xdefend." + Inert(f.Key, 64), f.Value);
                    if (a == null) continue;
                    if (!first) sb.Append(',');
                    sb.Append(a);
                    first = false;
                }
                sb.Append("]}");
            }
            sb.Append("]}]}]}");
            using var req = new HttpRequestMessage(HttpMethod.Post, u) { Content = new ByteArrayContent(new UTF8Encoding(false).GetBytes(sb.ToString())) };
            req.Content.Headers.TryAddWithoutValidation("Content-Type", "application/json");
            foreach (var h in headers) req.Headers.TryAddWithoutValidation(h.Key, h.Value);
            using var cts = new CancellationTokenSource(timeout); // one total deadline: connect, TLS, request, headers
            int status;
            try
            {
                using HttpResponseMessage res = client.Send(req, HttpCompletionOption.ResponseHeadersRead, cts.Token); // the body is never read
                status = (int)res.StatusCode;
            }
            catch (OperationCanceledException)
            {
                throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
            }
            catch (Exception)
            {
                if (cts.IsCancellationRequested) throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
                throw new IOException("request to " + where + " failed");
            }
            if (status < 200 || status > 299) throw new IOException("HTTP " + status + " from " + where);
        }
        return new Exporter("otlp", new ExportQueue(o, name, Send, client.Dispose));
    }

    internal static string OtlpAttr(string k, object v)
    {
        var s = new StringBuilder("{\"key\":");
        JsonString(s, k);
        s.Append(",\"value\":{");
        switch (v)
        {
            case bool b: s.Append("\"boolValue\":").Append(b ? "true" : "false"); break;
            case int or long or short or byte or uint: s.Append("\"intValue\":\"").Append(Convert.ToInt64(v, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture)).Append('"'); break;
            case double or float or decimal:
                double d = Convert.ToDouble(v, CultureInfo.InvariantCulture);
                if (double.IsNaN(d) || double.IsInfinity(d)) s.Append("\"doubleValue\":null");
                else if (d == Math.Floor(d)) s.Append("\"intValue\":\"").Append(JsNumber(d)).Append('"');
                else s.Append("\"doubleValue\":").Append(JsNumber(d));
                break;
            case string str: s.Append("\"stringValue\":"); JsonString(s, Inert(str, 1024)); break;
            default: return null;
        }
        return s.Append("}}").ToString();
    }

    /// <summary>a JSON string as JSON.stringify writes it</summary>
    internal static void JsonString(StringBuilder b, string s)
    {
        b.Append('"');
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            switch (c)
            {
                case '"': b.Append("\\\""); break;
                case '\\': b.Append("\\\\"); break;
                case '\n': b.Append("\\n"); break;
                case '\r': b.Append("\\r"); break;
                case '\t': b.Append("\\t"); break;
                case '\b': b.Append("\\b"); break;
                case '\f': b.Append("\\f"); break;
                default:
                    bool lone = char.IsSurrogate(c) && !(char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
                        && !(char.IsLowSurrogate(c) && i > 0 && char.IsHighSurrogate(s[i - 1]));
                    if (c < 0x20 || lone) b.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                    else b.Append(c);
                    break;
            }
        }
        b.Append('"');
    }

    // ---- syslog ------------------------------------------------------------------------------------------------------

    internal static string PrintUs(object s, int max, string d)
    {
        string inn = Inert(s, max);
        var b = new StringBuilder(inn.Length);
        foreach (char c in inn) if (c >= 0x21 && c <= 0x7e) b.Append(c);
        return b.Length == 0 ? d : b.ToString();
    }

    /// <summary>an SD-NAME per UTF-16 unit, as JavaScript's replace sees it (an emoji is two units, so "__")</summary>
    internal static string SdName(string k)
    {
        string inn = Inert(k, 32);
        var b = new StringBuilder(inn.Length);
        foreach (char c in inn) b.Append(c < 0x21 || c > 0x7e || c == '=' || c == ' ' || c == ']' || c == '"' ? '_' : c);
        return b.Length == 0 ? "_" : b.ToString();
    }

    internal static string SdValue(string v)
    {
        string inn = Inert(v, 512);
        var b = new StringBuilder(inn.Length + 8);
        foreach (char c in inn)
        {
            if (c == '\\' || c == '"' || c == ']') b.Append('\\');
            b.Append(c);
        }
        return b.ToString();
    }

    internal static string FieldString(object v) => v switch
    {
        string s => s,
        bool b => b ? "true" : "false",
        int or long or short or byte or uint => Convert.ToInt64(v, CultureInfo.InvariantCulture).ToString(CultureInfo.InvariantCulture),
        double or float or decimal => JsNumber(Convert.ToDouble(v, CultureInfo.InvariantCulture)),
        _ => null,
    };

    /// <summary>One record as an RFC 5424 message (no framing): byte for byte (UTF-8) the JavaScript formatSyslog.</summary>
    public static string FormatSyslog(ExporterRecord r, SyslogFormat f)
    {
        f ??= new SyslogFormat();
        int facility = f.Facility ?? 13;
        var s = Sev.TryGetValue(r.Sev, out var x) ? x : Sev["low"];
        string msgId = "event";
        var p = new StringBuilder();
        bool typeSeen = false;
        foreach (var kv in r.Fields)
        {
            string v = FieldString(kv.Value);
            if (v == null) continue;
            if (kv.Key == "type" && !typeSeen)
            {
                typeSeen = true;
                if (v.Length > 0 && v != "0" && v != "false" && v != "NaN") msgId = PrintUs(v, 32, "event");
            }
            if (p.Length > 0) p.Append(' ');
            p.Append(SdName(kv.Key)).Append("=\"").Append(SdValue(v)).Append('"');
        }
        string sd = p.Length > 0 ? "[" + (f.SdId ?? "xdefend@32473") + " " + p + "]" : "-";
        string time = DateTimeOffset.FromUnixTimeMilliseconds((long)r.Ts).UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture);
        return "<" + (facility * 8 + s.Sys).ToString(CultureInfo.InvariantCulture) + ">1 " + time + " " + PrintUs(f.Hostname ?? "-", 255, "-") + " "
            + PrintUs(f.AppName ?? "xdefend", 48, "-") + " " + PrintUs(f.ProcId ?? "-", 128, "-") + " " + msgId + " " + sd + " " + (char)0xFEFF + Inert(r.Msg, 2048);
    }

    /// <summary>Build a syslog RFC 5424 exporter over TLS (RFC 5425 framing). Off until built; a bad option throws ArgumentException.</summary>
    public static Exporter Syslog(SyslogExporterOptions o)
    {
        const string name = "syslog exporter";
        if (o == null || o.Host == null || !SyslogHost.IsMatch(o.Host)) throw new ArgumentException(name + ": host must be a host name or address");
        string host = o.Host.TrimStart('[').TrimEnd(']');
        if (o.PlainTcp && !Loopback.Contains(o.Host) && !Loopback.Contains(host)) throw new ArgumentException(name + ": plain TCP only for localhost, 127.0.0.1 or ::1; use TLS");
        int port = o.Port == 0 ? (o.PlainTcp ? 601 : 6514) : Math.Max(1, Math.Min(65535, o.Port));
        int facility = Math.Max(0, Math.Min(23, o.Facility ?? 13));
        string hn = string.IsNullOrEmpty(o.Hostname) ? Environment.MachineName : o.Hostname;
        var fmt = new SyslogFormat { Facility = facility, AppName = o.AppName ?? "xdefend", Hostname = hn, ProcId = Environment.ProcessId.ToString(CultureInfo.InvariantCulture) };
        TimeSpan timeout = Clamp(o.Timeout, TimeSpan.FromMilliseconds(100), TimeSpan.FromMinutes(1), TimeSpan.FromSeconds(5));
        long timeoutMs = (long)timeout.TotalMilliseconds;
        string sni = string.IsNullOrEmpty(o.ServerName) ? host : o.ServerName;
        string where = o.Host + ":" + port.ToString(CultureInfo.InvariantCulture);
        var verify = Verify(o.CaCertificates);
        Socket sock = null; // only the sender thread touches these
        Stream stream = null;
        void Drop()
        {
            try { stream?.Dispose(); } catch (Exception) { /* closing */ }
            try { sock?.Dispose(); } catch (Exception) { /* closing */ }
            stream = null;
            sock = null;
        }
        void Send(List<ExporterRecord> batch)
        {
            var data = new MemoryStream();
            var enc = new UTF8Encoding(false);
            foreach (var r in batch)
            {
                byte[] m = enc.GetBytes(FormatSyslog(r, fmt));
                byte[] len = enc.GetBytes(m.Length.ToString(CultureInfo.InvariantCulture) + " ");
                data.Write(len, 0, len.Length);
                data.Write(m, 0, m.Length);
            }
            using var cts = new CancellationTokenSource(timeout);
            Socket s = sock;
            bool connected = s != null;
            // ONE deadline for connect + handshake + write: disposing the socket unblocks any of them
            using var reg = cts.Token.Register(() => { try { (sock ?? s)?.Dispose(); } catch (Exception) { /* deadline */ } });
            try
            {
                if (stream == null)
                {
                    s = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    sock = s;
                    s.ConnectAsync(host, port, cts.Token).AsTask().GetAwaiter().GetResult();
                    connected = true;
                    Stream ns = new NetworkStream(s, ownsSocket: true);
                    if (!o.PlainTcp)
                    {
                        var ssl = new SslStream(ns, leaveInnerStreamOpen: false);
                        ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                        {
                            TargetHost = sni,
                            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                            RemoteCertificateValidationCallback = verify,
                            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                        }, cts.Token).GetAwaiter().GetResult();
                        ns = ssl;
                    }
                    stream = ns;
                }
                stream.WriteAsync(data.GetBuffer(), 0, (int)data.Length, cts.Token).GetAwaiter().GetResult();
                stream.FlushAsync(cts.Token).GetAwaiter().GetResult();
            }
            catch (Exception)
            {
                Drop();
                if (cts.IsCancellationRequested) throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
                throw new IOException((connected ? "write to " : "connect to ") + where + " failed");
            }
            if (cts.IsCancellationRequested)
            {
                Drop();
                throw new IOException("timed out after " + timeoutMs + " ms (" + where + ")");
            }
        }
        void After()
        {
            Socket s = sock;
            using var cts = new CancellationTokenSource(timeout);
            using var reg = cts.Token.Register(() => { try { s?.Dispose(); } catch (Exception) { /* closing */ } }); // a close_notify cannot hang
            Drop();
        }
        return new Exporter("syslog", new ExportQueue(o, name, Send, After));
    }
}
