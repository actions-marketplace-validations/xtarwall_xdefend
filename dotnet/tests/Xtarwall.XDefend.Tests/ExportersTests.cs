#nullable disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using Xtarwall.XDefend.Console;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>The OTLP/HTTP logs and syslog RFC 5424 exporters (the .NET port of console/exporters.js): local fake endpoints only.</summary>
public class ExportersTests
{
    static readonly string Bom = ((char)0xFEFF).ToString(), Rlo = ((char)0x202E).ToString(), Nel = ((char)0x85).ToString();
    static readonly string Emoji = char.ConvertFromUtf32(0x1F600), Repl = ((char)0xFFFD).ToString();
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);
    readonly List<string> errs = new List<string>();

    void Err(Exception e) { lock (errs) errs.Add(e.Message); }
    string Errs() { lock (errs) return string.Join("\n", errs); }

    static List<KeyValuePair<string, object>> M(params object[] kv)
    {
        var f = new List<KeyValuePair<string, object>>();
        for (int i = 0; i < kv.Length; i += 2) f.Add(new KeyValuePair<string, object>((string)kv[i], kv[i + 1]));
        return f;
    }

    static Event Ev(string path = "/.env") => new Event("blocked", "blocked", "R-1", null, "GET", path, "203.0.113.9", 0, "", "t/1", 1767000000000.0);

    // the same record gives the same bytes as console/test/exporters.test.js (and the Python, Go and Ruby golden tests)
    [Fact]
    public void SyslogFormatIsTheJavaScriptOne()
    {
        string a64 = new string('a', 64);
        string got = Exporters.FormatSyslog(new ExporterRecord(1767000000000.0, "high", "line\nbreak", M("type", "response", "path", "/a\"b]c\\", "identity.hash", a64)),
            new SyslogFormat { Hostname = "web-1", ProcId = "42" });
        Assert.Equal(Utf8.GetBytes("<107>1 2025-12-29T09:20:00.000Z web-1 xdefend 42 response [xdefend@32473 type=\"response\" path=\"/a\\\"b\\]c\\\\\" identity.hash=\"" + a64 + "\"] " + Bom + "linebreak"),
            Utf8.GetBytes(got));
        // no fields: "-" structured data; control, C1 and bidi characters never reach the message; an unknown severity is low
        Assert.Equal(Utf8.GetBytes("<109>1 1970-01-01T00:00:00.000Z - xdefend - event - " + Bom + "abc"),
            Utf8.GetBytes(Exporters.FormatSyslog(new ExporterRecord(0, "nope", "a" + Rlo + "b" + Nel + "c", null), null)));
        // SD names made safe; numbers as JavaScript writes them; objects left out
        string g2 = Exporters.FormatSyslog(new ExporterRecord(0, "low", "", M("a=b c]\"", "x", "n", 1.5, "z", 0.0, "ts", 1767000000000.0, "skip", new[] { 1 })), null);
        Assert.Contains("[xdefend@32473 a_b_c__=\"x\" n=\"1.5\" z=\"0\" ts=\"1767000000000\"]", g2);
        // a cut through a surrogate pair is U+FFFD, as JavaScript's slice + UTF-8 encoding gives; an emoji in an SD name is "__"
        Assert.Equal(Utf8.GetBytes(new string('a', 2047) + Repl), Utf8.GetBytes(Exporters.Inert(new string('a', 2047) + Emoji, 2048)));
        Assert.Equal("k__", Exporters.SdName("k" + Emoji));
    }

    /// <summary>a minimal HTTP/1.1 server on 127.0.0.1 (optionally TLS) that records each request and answers with a status</summary>
    sealed class FakeHttp : IDisposable
    {
        readonly TcpListener l = new TcpListener(IPAddress.Loopback, 0);
        readonly Thread t;
        public readonly List<(string Path, string Auth, string CType, string Body)> Hits = new List<(string, string, string, string)>();
        public int Status = 200;
        public ManualResetEventSlim Hold;
        public X509Certificate2 Cert;
        volatile bool stop;

        public FakeHttp() { l.Start(); t = new Thread(Loop) { IsBackground = true }; t.Start(); }
        public int Port => ((IPEndPoint)l.LocalEndpoint).Port;

        void Loop()
        {
            while (!stop)
            {
                TcpClient c;
                try { c = l.AcceptTcpClient(); } catch (Exception) { return; }
                new Thread(() => Serve(c)) { IsBackground = true }.Start();
            }
        }

        void Serve(TcpClient c)
        {
            try
            {
                using (c)
                {
                    Stream s = c.GetStream();
                    if (Cert != null) { var ssl = new SslStream(s); ssl.AuthenticateAsServer(Cert); s = ssl; }
                    var head = new MemoryStream();
                    int b;
                    while ((b = s.ReadByte()) >= 0)
                    {
                        head.WriteByte((byte)b);
                        var h = head.GetBuffer();
                        int n = (int)head.Length;
                        if (n >= 4 && h[n - 4] == '\r' && h[n - 3] == '\n' && h[n - 2] == '\r' && h[n - 1] == '\n') break;
                    }
                    string[] lines = Encoding.ASCII.GetString(head.ToArray()).Split("\r\n");
                    string Header(string name) => lines.Skip(1).Where(x => x.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase)).Select(x => x.Substring(name.Length + 1).Trim()).FirstOrDefault();
                    int len = int.Parse(Header("Content-Length") ?? "0");
                    var body = new byte[len];
                    int got = 0;
                    while (got < len) { int r = s.Read(body, got, len - got); if (r <= 0) break; got += r; }
                    lock (Hits) Hits.Add((lines[0].Split(' ')[1], Header("Authorization"), Header("Content-Type"), Utf8.GetString(body)));
                    Hold?.Wait(10000);
                    string extra = Status >= 300 && Status < 400 ? "Location: http://127.0.0.1:1/elsewhere\r\n" : "";
                    byte[] res = Encoding.ASCII.GetBytes("HTTP/1.1 " + Status + " X\r\n" + extra + "Content-Length: 0\r\nConnection: close\r\n\r\n");
                    s.Write(res, 0, res.Length);
                    s.Flush();
                }
            }
            catch (Exception) { /* a refused handshake or a test end */ }
        }

        public void Dispose() { stop = true; l.Stop(); }
    }

    /// <summary>a throwaway self-signed certificate for 127.0.0.1 (IP SAN only), made in memory</summary>
    static X509Certificate2 SelfSigned() => SelfSigned(null);

    /// <summary>the same, with an extended key usage list when one is given (e.g. client-only)</summary>
    static X509Certificate2 SelfSigned(OidCollection eku)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=xdefend-test", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        if (eku != null) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(eku, false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
#pragma warning disable SYSLIB0057
        return new X509Certificate2(cert.Export(X509ContentType.Pfx));
#pragma warning restore SYSLIB0057
    }

    static X509Certificate2Collection Ca(X509Certificate2 cert)
    {
#pragma warning disable SYSLIB0057
        return new X509Certificate2Collection(new X509Certificate2(cert.Export(X509ContentType.Cert)));
#pragma warning restore SYSLIB0057
    }

    [Fact]
    public void OtlpPostsOtlpJsonWithAllowListedFields()
    {
        using var srv = new FakeHttp();
        using (var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = "http://127.0.0.1:" + srv.Port + "/v1/logs", Headers = new Dictionary<string, string> { ["Authorization"] = "Bearer COLLECTOR-KEY" }, OnError = Err }))
        {
            Assert.True(x.Push(Ev("/.env")));
            Assert.True(x.Push(Ev("/.git/config")));
            x.Flush();
            Assert.Equal(new ExporterStats(0, 2, 0, 0), x.Stats);
        }
        var h = Assert.Single(srv.Hits);
        Assert.Equal("/v1/logs", h.Path);
        Assert.Equal("Bearer COLLECTOR-KEY", h.Auth);
        Assert.Equal("application/json", h.CType);
        Assert.StartsWith("{\"resourceLogs\":[{\"resource\":{\"attributes\":[{\"key\":\"service.name\",\"value\":{\"stringValue\":\"xdefend\"}}]},\"scopeLogs\":[{\"scope\":{\"name\":\"xdefend\"},\"logRecords\":[{\"timeUnixNano\":\"1767000000000000000\"", h.Body);
        Assert.Contains("{\"key\":\"xdefend.path\",\"value\":{\"stringValue\":\"/.env\"}}", h.Body);
        Assert.Contains("{\"key\":\"xdefend.timestamp\",\"value\":{\"intValue\":\"1767000000000\"}}", h.Body);
        Assert.Contains("\"severityText\":\"WARN\"", h.Body);
        Assert.DoesNotContain("COLLECTOR-KEY", h.Body);
        Assert.Equal("", Errs());
    }

    [Fact]
    public void OtlpHttpsOnlyNoCredentialsNoCrlfHeaders()
    {
        Assert.Throws<ArgumentException>(() => Exporters.Otlp(new OtlpExporterOptions { Endpoint = "http://collector.example/v1/logs" }));
        Assert.Throws<ArgumentException>(() => Exporters.Otlp(new OtlpExporterOptions { Endpoint = "https://u:p@collector.example/v1/logs" }));
        Assert.Throws<ArgumentException>(() => Exporters.Otlp(new OtlpExporterOptions { Endpoint = "/v1/logs" }));
        Assert.Throws<ArgumentException>(() => Exporters.Otlp(new OtlpExporterOptions { Endpoint = "https://c.example/", Headers = new Dictionary<string, string> { ["X-A"] = "v\r\nX-Evil: 1" } }));
        Assert.Throws<ArgumentException>(() => Exporters.Otlp(new OtlpExporterOptions { Endpoint = "https://c.example/", Headers = new Dictionary<string, string> { ["Bad Name"] = "v" } }));
        var e = Assert.Throws<ArgumentException>(() => Exporters.Otlp(new OtlpExporterOptions { Endpoint = "https://c.example/", Headers = new Dictionary<string, string> { ["Host"] = "other.example" } }));
        Assert.DoesNotContain("other.example", e.Message);
    }

    [Fact]
    public void OtlpRedirectNeverFollowedErrorsNameTheHostOnly()
    {
        using var srv = new FakeHttp { Status = 302 };
        using (var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = "http://127.0.0.1:" + srv.Port + "/v1/logs?token=QUERY-SECRET", Headers = new Dictionary<string, string> { ["Authorization"] = "Bearer COLLECTOR-KEY" }, OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.Equal(1, x.Stats.Failed);
        }
        Assert.Single(srv.Hits);
        Assert.Contains("HTTP 302 from 127.0.0.1:" + srv.Port, Errs());
        Assert.DoesNotContain("QUERY-SECRET", Errs());
        Assert.DoesNotContain("COLLECTOR-KEY", Errs());
        lock (errs) errs.Clear();
        var dead = new TcpListener(IPAddress.Loopback, 0);
        dead.Start();
        int port = ((IPEndPoint)dead.LocalEndpoint).Port;
        dead.Stop();
        using (var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = "http://127.0.0.1:" + port + "/v1/logs", OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.Equal(1, x.Stats.Failed);
        }
        Assert.Contains("request to 127.0.0.1:" + port + " failed", Errs());
    }

    // one total deadline: a collector that takes the request and never answers fails the batch at the timeout; push never waits
    [Fact]
    public void OtlpOneTotalDeadlineAndBoundedQueue()
    {
        using var hold = new ManualResetEventSlim(false);
        using var srv = new FakeHttp { Hold = hold };
        try
        {
            using var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = "http://127.0.0.1:" + srv.Port + "/v1/logs", Timeout = TimeSpan.FromMilliseconds(400), MaxQueue = 2, BatchSize = 1, FlushInterval = TimeSpan.FromMilliseconds(10), OnError = Err });
            var sw = Stopwatch.StartNew();
            int ok = 0;
            for (int i = 0; i < 10; i++) if (x.Push(Ev())) ok++;
            Assert.True(sw.ElapsedMilliseconds < 300, "push never waits");
            Assert.True(ok <= 3, "two queued plus at most one already taken by the sender: " + ok);
            sw.Restart();
            x.Flush();
            Assert.True(sw.ElapsedMilliseconds < 400 * 4 + 1500, "flush bounded by the deadline per batch: " + sw.ElapsedMilliseconds);
        }
        finally { hold.Set(); }
        Assert.Single(Errs().Split('\n').Where(m => m.Contains("queue full")));
        Assert.Contains("timed out after 400 ms", Errs());
    }

    [Fact]
    public void OtlpTlsIsVerifiedAndCaTrustsAPrivateCaForThisExporterOnly()
    {
        using var cert = SelfSigned();
        using var srv = new FakeHttp { Cert = cert, Status = 204 };
        string Url(string h) => "https://" + h + ":" + srv.Port + "/v1/logs";
        using (var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = Url("127.0.0.1"), OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.Equal(1, x.Stats.Failed); // an unknown CA is refused
        }
        using (var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = Url("localhost"), CaCertificates = Ca(cert), OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.Equal(1, x.Stats.Failed); // the CA is right but the name is not: refused
        }
        Assert.Empty(srv.Hits);
        using (var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = Url("127.0.0.1"), CaCertificates = Ca(cert), OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.True(x.Stats.Sent == 1, Errs());
        }
        Assert.Single(srv.Hits);
        // the private CA never reached the system trust: a plain client still refuses that server
        using var plain = new System.Net.Http.HttpClient(new System.Net.Http.SocketsHttpHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(3) };
        Assert.ThrowsAny<Exception>(() => plain.Send(new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod.Get, Url("127.0.0.1"))));
    }

    [Fact]
    public void OtlpPrivateCaRefusesACertificateNotIssuedForServers()
    {
        using var cert = SelfSigned(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }); // clientAuth only, right name
        using var srv = new FakeHttp { Cert = cert, Status = 204 };
        using (var x = Exporters.Otlp(new OtlpExporterOptions { Endpoint = "https://127.0.0.1:" + srv.Port + "/v1/logs", CaCertificates = Ca(cert), OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.Equal(1, x.Stats.Failed);
        }
        Assert.Empty(srv.Hits);
    }

    static List<string> Frames(byte[] buf)
    {
        var o = new List<string>();
        int i = 0;
        while (i < buf.Length)
        {
            int sp = Array.IndexOf(buf, (byte)' ', i);
            int n = int.Parse(Encoding.ASCII.GetString(buf, i, sp - i));
            o.Add(Utf8.GetString(buf, sp + 1, n));
            i = sp + 1 + n;
        }
        return o;
    }

    /// <summary>a syslog collector on 127.0.0.1 (optionally TLS) that keeps every byte it reads from up to `conns` connections</summary>
    static (int Port, Func<byte[]> Bytes, Action Stop) Collector(X509Certificate2 cert, int conns)
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var got = new MemoryStream();
        var t = new Thread(() =>
        {
            for (int i = 0; i < conns; i++)
            {
                try
                {
                    using var c = l.AcceptTcpClient();
                    Stream s = c.GetStream();
                    if (cert != null) { var ssl = new SslStream(s); ssl.AuthenticateAsServer(cert); s = ssl; }
                    var buf = new byte[8192];
                    int n;
                    while ((n = s.Read(buf, 0, buf.Length)) > 0) lock (got) got.Write(buf, 0, n);
                }
                catch (Exception) { /* a refused handshake */ }
            }
        }) { IsBackground = true };
        t.Start();
        return (((IPEndPoint)l.LocalEndpoint).Port, () => { t.Join(5000); lock (got) return got.ToArray(); }, l.Stop);
    }

    [Fact]
    public void SyslogPlainTcpLoopbackOnlyAndFramesArrive()
    {
        Assert.Throws<ArgumentException>(() => Exporters.Syslog(new SyslogExporterOptions { Host = "logs.example", PlainTcp = true }));
        Assert.Throws<ArgumentException>(() => Exporters.Syslog(new SyslogExporterOptions { Host = "bad host" }));
        var (g, events, _) = FeedsTests.Guard(o => o);
        g.Decide(Info.Of("GET", "/x/../etc/passwd;jsessionid=SESSION-SECRET").Header("User-Agent", "a").Ip("198.51.100.1"));
        Event cut = Assert.Single(events);
        var col = Collector(null, 1);
        using (var x = Exporters.Syslog(new SyslogExporterOptions
        {
            Host = "127.0.0.1", Port = col.Port, PlainTcp = true, Hostname = "web-1", BatchSize = 2, OnError = Err,
            Fields = (ev, path) => Exporters.DefaultFields(ev, path).Append(new KeyValuePair<string, object>("seen", path)),
        }))
        {
            x.Push(Ev());
            x.Push(cut);
            x.Flush();
            Assert.True(x.Stats.Sent == 2, Errs());
        }
        var fr = Frames(col.Bytes());
        col.Stop();
        Assert.Equal(2, fr.Count);
        Assert.StartsWith("<108>1 2025-12-29T09:20:00.000Z web-1 xdefend ", fr[0]);
        Assert.Contains(" blocked [xdefend@32473 type=\"blocked\" action=\"blocked\" ruleId=\"R-1\" method=\"GET\" path=\"/.env\" ip=\"203.0.113.9\" timestamp=\"1767000000000\" seen=\"/.env\"] " + Bom + "blocked blocked GET /.env", fr[0]);
        Assert.Contains("seen=\"/x/../etc/passwd\"", fr[1]); // formatters get the cut path
        Assert.DoesNotContain("SESSION-SECRET", string.Join("\n", fr));
    }

    [Fact]
    public void SyslogTlsRefusesAnUnknownCertificateAndAWrongNameAndAcceptsItsCa()
    {
        using var cert = SelfSigned();
        var col = Collector(cert, 3);
        using (var x = Exporters.Syslog(new SyslogExporterOptions { Host = "127.0.0.1", Port = col.Port, OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.Equal(1, x.Stats.Failed); // an unknown CA is refused
        }
        using (var x = Exporters.Syslog(new SyslogExporterOptions { Host = "127.0.0.1", Port = col.Port, CaCertificates = Ca(cert), ServerName = "logs.example", OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.Equal(1, x.Stats.Failed); // the CA is right but the name is not: refused
        }
        using (var x = Exporters.Syslog(new SyslogExporterOptions { Host = "127.0.0.1", Port = col.Port, CaCertificates = Ca(cert), Hostname = "web-1", OnError = Err }))
        {
            x.Push(Ev());
            x.Flush();
            Assert.True(x.Stats.Sent == 1, Errs());
        }
        var fr = Frames(col.Bytes());
        col.Stop();
        Assert.Single(fr);
        Assert.Contains(" web-1 xdefend ", fr[0]);
        Assert.Contains("127.0.0.1:" + col.Port, Errs());
    }

    // a server that accepts and never reads: the write is cut at the one deadline, flush and close return. The deadline is
    // per send (connect + handshake + write, as the JVM and JavaScript exporters). Nothing here measures wall time: the batch
    // is formatted before the deadline starts, so a stopwatch round Flush measured formatting on a loaded runner (4731 ms with
    // four batches, then 2752 ms with one). Instead it proves the cut by its outcome: the server never reads and the batch
    // (~6 MB) is above the send buffers, so only the deadline can end the write; the error is the deadline's own text (thrown
    // only once its token fired); every event failed; one connection was made. Flush and Close must return at all: a write
    // with no deadline would block forever, so the 30 s wait is a hang detector, not a margin.
    [Fact]
    public void SyslogWriteHasOneDeadline()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Server.ReceiveBufferSize = 1024;
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        var kept = new List<Socket>();
        int accepted = 0;
        var t = new Thread(() =>
        {
            try
            {
                while (true)
                {
                    var c = l.AcceptSocket();
                    lock (kept) kept.Add(c);
                    Interlocked.Increment(ref accepted);
                }
            }
            catch (Exception) { /* test end */ }
        }) { IsBackground = true };
        t.Start();
        string big = new string('x', 2048);
        var x = Exporters.Syslog(new SyslogExporterOptions
        {
            Host = "127.0.0.1", Port = port, PlainTcp = true, Timeout = TimeSpan.FromMilliseconds(500), BatchSize = 1000, MaxQueue = 5000, OnError = Err,
            FlushInterval = TimeSpan.FromMinutes(1), // no periodic flush splits the batch while it is pushed
            Describe = (ev, p) => big, Fields = (ev, p) => M("a", big, "b", big, "c", big, "d", big, "e", big, "f", big, "g", big, "h", big),
        });
        for (int i = 0; i < 1000; i++) x.Push(Ev());
        var done = System.Threading.Tasks.Task.Run(() => { x.Flush(); x.Close(); });
        Assert.True(done.Wait(TimeSpan.FromSeconds(30)), "flush + close never returned: the write has no deadline");
        Assert.True(x.Stats.Failed == 1000 && x.Stats.Sent == 0, x.Stats.ToString());
        Assert.Contains("timed out after 500 ms (127.0.0.1:" + port + ")", Errs());
        Assert.DoesNotContain("write to 127.0.0.1:" + port + " failed", Errs());
        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref accepted) >= 1, TimeSpan.FromSeconds(30)), "the server never saw the connection");
        Assert.Equal(1, Volatile.Read(ref accepted));
        l.Stop();
        lock (kept) foreach (var c in kept) c.Dispose();
    }

    [Fact]
    public void FormatterThrowDropsTheEventOnly()
    {
        using var srv = new FakeHttp();
        int n = 0;
        var x = Exporters.Otlp(new OtlpExporterOptions
        {
            Endpoint = "http://127.0.0.1:" + srv.Port + "/v1/logs",
            Describe = (ev, p) => n++ == 0 ? throw new InvalidOperationException("boom") : "ok " + p,
            OnError = e => { Err(e); throw new InvalidOperationException("onError may throw"); },
        });
        Assert.False(x.Push(Ev()));
        Assert.True(x.Push(Ev()));
        x.Flush();
        Assert.Equal(new ExporterStats(0, 1, 1, 0), x.Stats);
        x.Close();
        Assert.False(x.Push(Ev()), "closed");
        Assert.Contains("formatter threw", Errs());
    }
}
