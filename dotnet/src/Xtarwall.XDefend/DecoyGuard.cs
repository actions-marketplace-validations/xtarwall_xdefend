#nullable disable
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace Xtarwall.XDefend;

/// <summary>
/// Your decoys, as in JavaScript: decoy routes (a touch answers 404), canary keys (a credential header carrying one
/// answers 401; only the SHA-256 of each planted value is kept) and honey records. Give it to <see cref="Options.Decoys"/>.
/// </summary>
/// <example><code>
/// DecoyGuard d = DecoyGuard.Builder().Route("d1", "/admin-old").Canary("d2", DecoyGuard.CanarySha256("ck_live_...")).Build();
/// </code></example>
public sealed class DecoyGuard
{
    internal static readonly List<string> CREDENTIAL_HEADERS;
    internal static readonly double BLOCK_SECONDS_MAX;
    internal static readonly int BLOCK_TABLE_MAX;

    static DecoyGuard()
    {
        Js.JsObject d = Spec.at("decoys");
        CREDENTIAL_HEADERS = Spec.strings(d.get("credentialHeaders"));
        BLOCK_SECONDS_MAX = Spec.dbl(d.get("blockSecondsMax"));
        BLOCK_TABLE_MAX = Spec.num(d.get("blockTableMax"));
    }

    /// <summary>a decoy that was touched: its id and "route" or "canary"</summary>
    public sealed class Hit
    {
        /// <summary>the decoy's id</summary>
        public readonly string DecoyId;

        /// <summary>"route" or "canary"</summary>
        public readonly string Kind;

        /// <summary>the canary came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie)</summary>
        public readonly bool Basic;

        internal Hit(string id, string kind) : this(id, kind, false) { }

        internal Hit(string id, string kind, bool basic) { DecoyId = id; Kind = kind; Basic = basic; }
    }

    /// <summary>Builds a DecoyGuard (start one with <see cref="DecoyGuard.Builder"/>).</summary>
    public sealed class Setup
    {
        internal readonly Dictionary<string, string> routes = new Dictionary<string, string>(), canaries = new Dictionary<string, string>(), records = new Dictionary<string, string>();
        internal List<string> cred;
        internal double blockSeconds;
        internal Func<double> now;

        /// <summary>a decoy route: the exact path (no query)</summary>
        public Setup Route(string decoyId, string path) { routes[path] = decoyId; return this; }

        /// <summary>a canary key, by the SHA-256 hex of the planted value</summary>
        public Setup Canary(string decoyId, string sha256Hex) { canaries[sha256Hex.ToLowerInvariant()] = decoyId; return this; }

        /// <summary>a honey record, by its reference</summary>
        public Setup Record(string decoyId, string @ref) { records[@ref] = decoyId; return this; }

        /// <summary>the headers a canary is looked for in (default: authorization, x-api-key)</summary>
        public Setup CredentialHeaders(IEnumerable<string> names) { cred = new List<string>(names); return this; }

        /// <summary>how long <see cref="DecoyGuard.Report"/> blocks a source in this decoy guard (default 0 = never; at most a day)</summary>
        public Setup BlockSeconds(double s) { blockSeconds = s; return this; }

        /// <summary>The clock in milliseconds (tests).</summary>
        public Setup Now(Func<double> clock) { now = clock; return this; }

        /// <summary>the decoy guard</summary>
        public DecoyGuard Build() { return new DecoyGuard(this); }
    }

    /// <summary>A builder for a DecoyGuard.</summary>
    public static Setup Builder() { return new Setup(); }

    internal readonly Dictionary<string, string> routes, canaries, records;
    internal readonly List<string> cred;
    internal readonly double blockMs;
    internal readonly Func<double> now;
    private readonly Dictionary<string, double> blocked = new Dictionary<string, double>();
    private readonly object sync = new object();

    private DecoyGuard(Setup b)
    {
        routes = new Dictionary<string, string>(b.routes);
        canaries = new Dictionary<string, string>(b.canaries);
        records = new Dictionary<string, string>(b.records);
        cred = b.cred != null ? b.cred : CREDENTIAL_HEADERS;
        double bs = double.IsNaN(b.blockSeconds) ? 0 : b.blockSeconds;
        blockMs = Math.Max(0, Math.Min(bs, BLOCK_SECONDS_MAX)) * 1000;
        now = b.now != null ? b.now : () => (double)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    }

    /// <summary>the SHA-256 hex of a planted canary value (its UTF-8 bytes)</summary>
    public static string CanarySha256(string value)
    {
        byte[] d = SHA256.HashData(Js.utf8(value));
        return Convert.ToHexString(d).ToLowerInvariant();
    }

    private const RegexOptions RX = RegexOptions.NonBacktracking | RegexOptions.CultureInvariant;
    internal const string JS_WS = @"[\x09-\x0d    -     　﻿]";
    internal static readonly Regex BEARER = new Regex(@"^((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN]))" + JS_WS + @"+([^\n\r  ]+)\z", RX);
    internal static readonly Regex BASIC = new Regex(@"^[bB][aA][sS][iI][cC]" + JS_WS + @"+([A-Za-z0-9+/=]+)\z", RX);

    internal static string pathOnly(string url)
    {
        string s = url == null || url.Length == 0 ? "/" : url;
        string p;
        if (Hosts.isAbsoluteTarget(s)) p = Hosts.absolutePathSearch(s);
        else p = s;
        int i = -1;
        for (int k = 0; k < p.Length; k++)
        {
            if (p[k] == '?' || p[k] == '#') { i = k; break; }
        }
        if (i >= 0) p = p.Substring(0, i);
        return p.Length == 0 ? "/" : p;
    }

    internal static List<string> credential(string v)
    {
        List<string> @out = new List<string>();
        if (v == null || v.Length == 0 || v.Length > 4096) return @out;
        Match m = BEARER.Match(v);
        if (m.Success)
        {
            @out.Add(Js.jsTrim(m.Groups[2].Value));
            return @out;
        }
        m = BASIC.Match(v);
        if (m.Success)
        {
            string t = Js.atob(m.Groups[1].Value);
            if (t != null)
            {
                int c = t.IndexOf(':');
                @out.Add(c < 0 ? t : t.Substring(0, c));
                @out.Add(c < 0 ? "" : t.Substring(c + 1));
            }
            return @out;
        }
        @out.Add(Js.jsTrim(v));
        return @out;
    }

    internal List<string> credentials(Info info)
    {
        List<string> @out = new List<string>();
        foreach (string n in cred)
        {
            string ln = n.ToLowerInvariant();
            @out.AddRange(credential(info.headers.TryGetValue(ln, out var hv) ? hv : null));
            if (info.rawHeaders.TryGetValue(ln, out var raw) && raw != null) foreach (string v in raw) @out.AddRange(credential(v));
        }
        @out.RemoveAll(s => s.Length == 0);
        return @out;
    }

    /// <summary>the decoy this request touched, or null</summary>
    public Hit Inspect(Info info)
    {
        string p = pathOnly(info.url);
        string r = routes.TryGetValue(p, out var r0) ? r0 : null;
        if (r == null && p.Length > 1 && p.EndsWith("/", StringComparison.Ordinal)) r = routes.TryGetValue(p.Substring(0, p.Length - 1), out var r1) ? r1 : null;
        // each RAW segment's path parameter (";jsessionid=x", "%3Btoken=y") cut before matching: only an exact route after the cut
        string cutP = SlamCore.cutRawParams(p);
        if (r == null && cutP != p)
        {
            r = routes.TryGetValue(cutP, out var c0) ? c0 : null;
            if (r == null && cutP.Length > 1 && cutP.EndsWith("/", StringComparison.Ordinal)) r = routes.TryGetValue(cutP.Substring(0, cutP.Length - 1), out var c1) ? c1 : null;
        }
        if (r != null) return new Hit(r, "route");
        foreach (string v in info.pathViews)
        {
            string rv = routes.TryGetValue(v, out var v0) ? v0 : null;
            if (rv == null && v.Length > 1 && v.EndsWith("/", StringComparison.Ordinal)) rv = routes.TryGetValue(v.Substring(0, v.Length - 1), out var v1) ? v1 : null;
            if (rv != null) return new Hit(rv, "route");
        }
        if (canaries.Count != 0)
        {
            foreach (string n in cred)
            {
                string ln = n.ToLowerInvariant();
                var vals = new List<string>();
                if (info.headers.TryGetValue(ln, out var hv) && hv != null) vals.Add(hv);
                if (info.rawHeaders.TryGetValue(ln, out var raw) && raw != null) vals.AddRange(raw);
                foreach (string v in vals)
                {
                    bool basic = v != null && v.Length <= 4096 && !BEARER.Match(v).Success && BASIC.Match(v).Success;
                    foreach (string c in credential(v))
                    {
                        if (c.Length == 0) continue;
                        if (canaries.TryGetValue(CanarySha256(c), out var id) && id != null) return new Hit(id, "canary", basic);
                    }
                }
            }
        }
        return null;
    }

    /// <summary>whether ip's source was blocked by <see cref="Report"/></summary>
    public bool IsBlocked(string ip)
    {
        lock (sync)
        {
            string k = XDefend.sourceKey(ip);
            if (k.Length == 0 || blockMs == 0) return false;
            if (!blocked.TryGetValue(k, out double until)) return false;
            if (until <= now())
            {
                blocked.Remove(k);
                return false;
            }
            return true;
        }
    }

    /// <summary>reports a decoy touched outside the guard (a honey record read, a canary seen elsewhere); blocks the source here</summary>
    public void Report(string decoyId, Info info)
    {
        lock (sync)
        {
            string k = XDefend.sourceKey(info.ip);
            if (k.Length == 0 || blockMs <= 0) return;
            double t = now();
            if (!blocked.ContainsKey(k) && blocked.Count >= BLOCK_TABLE_MAX)
            {
                string soonest = null;
                double first = 0;
                List<string> expired = new List<string>();
                foreach (var e in blocked)
                {
                    if (e.Value <= t) { expired.Add(e.Key); continue; }
                    if (soonest == null || e.Value < first) { soonest = e.Key; first = e.Value; }
                }
                foreach (string x in expired) blocked.Remove(x);
                if (blocked.Count >= BLOCK_TABLE_MAX && soonest != null) blocked.Remove(soonest);
            }
            blocked[k] = t + blockMs;
        }
    }

    /// <summary>a honey record was read: reports its decoy; true when ref is one of yours</summary>
    public bool RecordRead(string @ref, Info info)
    {
        string id = @ref != null && records.TryGetValue(@ref, out var x) ? x : null;
        if (id == null || id.Length == 0) return false;
        Report(id, info);
        return true;
    }
}
