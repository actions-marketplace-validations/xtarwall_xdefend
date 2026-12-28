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
    /// <summary>WHERE a canary was planted (operator config, never read from a request), so a hit says where the value
    /// was stolen from. A closed list, exactly as client.js has it: anything else is refused when the decoy guard is built
    /// (docs/CANARY-LOCATIONS.md). <see cref="Avad.PLACEMENTS"/> keeps its own copy; a test keeps the copies equal.</summary>
    public static readonly IReadOnlyList<string> CANARY_LOCATIONS = Array.AsReadOnly(new[]
    {
        "env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret",
    });

    /// <summary>the list's own string equal to <paramref name="s"/> (ordinal, exact case), or null</summary>
    internal static string ListedLocation(string s)
    {
        if (s == null) return null;
        foreach (string l in CANARY_LOCATIONS) if (string.Equals(l, s, StringComparison.Ordinal)) return l;
        return null;
    }

    public sealed class Hit
    {
        /// <summary>the decoy's id</summary>
        public readonly string DecoyId;

        /// <summary>"route" or "canary"</summary>
        public readonly string Kind;

        /// <summary>the canary came in HTTP Basic credentials (a browser caches and resends those on its own, like a cookie)</summary>
        public readonly bool Basic;

        /// <summary>a canary configured with a location: where it was planted (one of <see cref="CANARY_LOCATIONS"/>);
        /// null otherwise</summary>
        public readonly string Location;

        /// <summary>a canary: the configured header that presented it, ASCII lower-case (client.js inspect() <c>header</c>);
        /// null for a route. The guard puts it on the <c>decoy_hit</c> event (<see cref="Event.PresentedHeader"/>).</summary>
        public readonly string Header;

        /// <summary>a canary: how it was presented, "bearer" | "token" | "basic" | "plain" (client.js <c>scheme</c>); null for
        /// a route</summary>
        public readonly string Scheme;

        internal Hit(string id, string kind) : this(id, kind, false, null) { }

        internal Hit(string id, string kind, bool basic) : this(id, kind, basic, null) { }

        internal Hit(string id, string kind, bool basic, string location) : this(id, kind, basic, location, null, null) { }

        internal Hit(string id, string kind, bool basic, string location, string header, string scheme)
        {
            DecoyId = id; Kind = kind; Basic = basic; Location = location; Header = header; Scheme = scheme;
        }
    }

    /// <summary>headers a cross-site page can make a browser send without a preflight the app allows (cookies, the
    /// CORS-safelisted request headers): client.js BROWSER_SENDABLE</summary>
    private static readonly HashSet<string> BROWSER_SENDABLE = new HashSet<string>(StringComparer.Ordinal)
        { "cookie", "accept", "accept-language", "content-language", "content-type" };

    /// <summary>how strongly a canary match proves a scripted use (client.js presentationRank): 0 = a header a browser
    /// cannot send on its own (x-api-key, Bearer / Token, any other header), 1 = a Basic credential, 2 = a cookie /
    /// CORS-safelisted header. The lowest rank wins; a tie keeps the first match in CredentialHeaders order.</summary>
    internal static int PresentationRank(string scheme, string header) => scheme == "basic" ? 1 : BROWSER_SENDABLE.Contains(header) ? 2 : 0;

    /// <summary>Builds a DecoyGuard (start one with <see cref="DecoyGuard.Builder"/>).</summary>
    public sealed class Setup
    {
        internal readonly Dictionary<string, string> routes = new Dictionary<string, string>(), records = new Dictionary<string, string>();
        // {decoyId, sha256, location (null = none)} in order; validated by Build(), at config time
        internal readonly List<string[]> canaries = new List<string[]>();
        internal List<string> cred;
        internal double blockSeconds;
        internal bool ignoreCase;
        internal Func<double> now;

        /// <summary>a decoy route: the exact path (no query)</summary>
        public Setup Route(string decoyId, string path) { routes[path] = decoyId; return this; }

        /// <summary>a canary key, by the SHA-256 hex of the planted value</summary>
        public Setup Canary(string decoyId, string sha256Hex) { return Canary(decoyId, sha256Hex, null); }

        /// <summary>a canary key planted in <paramref name="location"/> (one of <see cref="CANARY_LOCATIONS"/>; null = no
        /// location). A location not on the list (wrong case, empty) or one sha256 given two different locations makes
        /// <see cref="Build"/> throw.</summary>
        public Setup Canary(string decoyId, string sha256Hex, string location)
        {
            canaries.Add(new[] { decoyId, sha256Hex.ToLowerInvariant(), location });
            return this;
        }

        /// <summary>every canary <see cref="MintCanaries"/> returned</summary>
        public Setup Canaries(IEnumerable<MintedCanary> minted)
        {
            foreach (MintedCanary c in minted) Canary(c.DecoyId, c.Sha256, c.Location);
            return this;
        }

        /// <summary>a honey record, by its reference</summary>
        public Setup Record(string decoyId, string @ref) { records[@ref] = decoyId; return this; }

        /// <summary>the headers a canary is looked for in (default: authorization, x-api-key)</summary>
        public Setup CredentialHeaders(IEnumerable<string> names) { cred = new List<string>(names); return this; }

        /// <summary>how long <see cref="DecoyGuard.Report"/> blocks a source in this decoy guard (default 0 = never; at most a day)</summary>
        public Setup BlockSeconds(double s) { blockSeconds = s; return this; }

        /// <summary>XD045, as JavaScript's <c>ignoreCase</c> (off by default): a decoy route also matches when only ASCII A-Z
        /// case differs ("/ADMIN-OLD" reaches "/admin-old"); no Unicode case mapping ("/ADMİN-OLD" and the Kelvin sign stay
        /// misses). ASP.NET routes case-insensitively, so turn it on for an ASP.NET app. The exact lookups keep case; the
        /// canonical form (and, here, the server's path views) is compared folded.</summary>
        public Setup IgnoreCase(bool on) { ignoreCase = on; return this; }

        /// <summary>The clock in milliseconds (tests).</summary>
        public Setup Now(Func<double> clock) { now = clock; return this; }

        /// <summary>the decoy guard</summary>
        /// <exception cref="ArgumentException">a canary location not on <see cref="CANARY_LOCATIONS"/>, or one sha256 given
        /// two different locations (a typo stops the app at start-up, never at request time)</exception>
        public DecoyGuard Build() { return new DecoyGuard(this); }
    }

    /// <summary>A builder for a DecoyGuard.</summary>
    public static Setup Builder() { return new Setup(); }

    internal readonly Dictionary<string, string> routes, canaries, records;
    /// <summary>the routes by their canonical spelling (XD042, CanonicalPath)</summary>
    internal readonly Dictionary<string, string> canon = new Dictionary<string, string>();
    /// <summary>XD045: <see cref="canon"/> is keyed ASCII-folded and every canonical lookup folds (JavaScript ignoreCase)</summary>
    internal readonly bool ignoreCase;
    // sha256 -> location, only for canaries configured with one (each value is the list's own string)
    internal readonly Dictionary<string, string> canaryLocations;
    internal readonly List<string> cred;
    internal readonly double blockMs;
    internal readonly Func<double> now;
    private readonly Dictionary<string, double> blocked = new Dictionary<string, double>();
    private readonly object sync = new object();

    private DecoyGuard(Setup b)
    {
        foreach (var r in b.routes.Keys) RefuseNonCanonicalRoute(r);
        routes = new Dictionary<string, string>(b.routes);
        ignoreCase = b.ignoreCase;
        foreach (var e in b.routes) canon[Fold(CanonicalPath(e.Key))] = e.Value;
        // refused HERE, at config time: a location not on the list, and the same sha256 given two different locations
        // (none counts as one: a hit would be ambiguous). The same sha256 with the same location again is fine.
        canaries = new Dictionary<string, string>();
        canaryLocations = new Dictionary<string, string>();
        foreach (string[] c in b.canaries)
        {
            string loc = null;
            if (c[2] != null)
            {
                loc = ListedLocation(c[2]);
                if (loc == null)
                    throw new ArgumentException("decoy guard: canary " + Js.jsonStringify(c[0] ?? "null") + " location " + Js.jsonStringify(c[2])
                        + " is not one of " + string.Join(", ", CANARY_LOCATIONS) + " (leave it out for no location)");
            }
            if (canaries.ContainsKey(c[1]))
            {
                canaryLocations.TryGetValue(c[1], out string prev);
                if (!string.Equals(prev, loc, StringComparison.Ordinal))
                    throw new ArgumentException("decoy guard: canary sha256 " + c[1].Substring(0, Math.Min(12, c[1].Length)) + "... is given two different locations ("
                        + (prev ?? "none") + ", " + (loc ?? "none") + "): mint one value per location (MintCanaries)");
            }
            canaries[c[1]] = c[0];
            if (loc != null) canaryLocations[c[1]] = loc;
        }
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
    internal static readonly Regex BEARER = new Regex(@"^((?:[bB][eE][aA][rR][eE][rR]|[tT][oO][kK][eE][nN]))" + JS_WS + @"+([^\n\r  ]+)\z", RX, Regex.InfiniteMatchTimeout);
    internal static readonly Regex BASIC = new Regex(@"^[bB][aA][sS][iI][cC]" + JS_WS + @"+([A-Za-z0-9+/=]+)\z", RX, Regex.InfiniteMatchTimeout);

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
        // the raw path's canonical form (XD042: raw ';' cut, unreserved escapes, "//", "." and ".."), the same in all 8 ports
        if (r == null) r = CanonOf(Fold(CanonicalPath(p)));
        // ignoreCase: the cut path, folded, as client.js does ("/ADMIN-OLD%3Bx": canonicalPath never cuts an encoded ';')
        if (r == null && ignoreCase && cutP != p) r = CanonOf(AsciiLower(cutP));
        if (r != null) return new Hit(r, "route");
        foreach (string v in info.pathViews)
        {
            string rv = routes.TryGetValue(v, out var v0) ? v0 : null;
            if (rv == null && v.Length > 1 && v.EndsWith("/", StringComparison.Ordinal)) rv = routes.TryGetValue(v.Substring(0, v.Length - 1), out var v1) ? v1 : null;
            // ignoreCase: the server's view compared folded too (every route is canonical, so this is the route in any ASCII case)
            if (rv == null && ignoreCase) rv = CanonOf(AsciiLower(v));
            if (rv != null) return new Hit(rv, "route");
        }
        if (canaries.Count != 0)
        {
            // every presented credential is checked and the strongest match is reported (PresentationRank), so a canary
            // also sent in a header a browser cannot send on its own (x-api-key, Bearer) is never reported as its cookie /
            // Basic copy; a tie keeps the first match
            Hit best = null;
            int bestRank = 3;
            foreach (string n in cred)
            {
                string ln = n.ToLowerInvariant();
                string header = AsciiLower(n);
                var vals = new List<string>();
                if (info.headers.TryGetValue(ln, out var hv) && hv != null) vals.Add(hv);
                if (info.rawHeaders.TryGetValue(ln, out var raw) && raw != null) vals.AddRange(raw);
                foreach (string v in vals)
                {
                    if (v == null || v.Length == 0 || v.Length > 4096) continue;
                    Match bm = BEARER.Match(v);
                    string scheme = bm.Success ? (string.Equals(bm.Groups[1].Value, "token", StringComparison.OrdinalIgnoreCase) ? "token" : "bearer")
                        : BASIC.Match(v).Success ? "basic" : "plain";
                    bool basic = scheme == "basic";
                    foreach (string c in credential(v))
                    {
                        if (c.Length == 0) continue;
                        string h = CanarySha256(c);
                        if (!canaries.TryGetValue(h, out var id) || id == null) continue;
                        int rank = PresentationRank(scheme, header);
                        if (rank < bestRank)
                        {
                            // location only when one was configured: an existing config gets exactly today's hit fields
                            best = new Hit(id, "canary", basic, canaryLocations.TryGetValue(h, out var loc) ? loc : null, header, scheme);
                            bestRank = rank;
                        }
                    }
                }
            }
            if (best != null) return best;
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

    /// <summary>real vendor key shapes a canary must never imitate (secret scanners and push protection act on them); the
    /// same list as client.js VENDOR_KEY_PREFIXES</summary>
    internal static readonly IReadOnlyList<string> VENDOR_KEY_PREFIXES = Array.AsReadOnly(new[]
    {
        "sk_live_", "sk_test_", "rk_live_", "rk_test_", "pk_live_", "pk_test_", "whsec_", "akia", "asia", "ghp_", "gho_", "ghu_", "ghs_", "ghr_",
        "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "aiza", "sk-ant-", "sk-proj-", "sk-", "npm_", "pypi-", "shpat_", "shpss_",
        "sg.", "sq0", "dop_v1_", "hf_",
    });
    internal const string B62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

    /// <summary>one value to plant: put <see cref="Value"/> in <see cref="Location"/>, then throw it away (shown once;
    /// never kept by the guard)</summary>
    public sealed class PlantedCanary
    {
        public readonly string DecoyId, Location, Value;

        internal PlantedCanary(string decoyId, string location, string value) { DecoyId = decoyId; Location = location; Value = value; }
    }

    /// <summary>what the decoy guard is given (<see cref="Setup.Canaries"/>): the decoy id, the SHA-256 hex of the value,
    /// the location; never the value</summary>
    public sealed class MintedCanary
    {
        public readonly string DecoyId, Sha256, Location;

        internal MintedCanary(string decoyId, string sha256, string location) { DecoyId = decoyId; Sha256 = sha256; Location = location; }
    }

    /// <summary><see cref="MintCanaries"/>: <see cref="Plant"/> (the values, shown once) and <see cref="Canaries"/> (no
    /// value, for the decoy guard)</summary>
    public sealed class Minted
    {
        public readonly IReadOnlyList<PlantedCanary> Plant;
        public readonly IReadOnlyList<MintedCanary> Canaries;

        internal Minted(List<PlantedCanary> plant, List<MintedCanary> canaries) { Plant = plant.AsReadOnly(); Canaries = canaries.AsReadOnly(); }
    }

    internal static bool PrefixOk(string p)
    {
        // the whole string, by hand (no regex anchoring to get wrong): ^[A-Za-z][A-Za-z0-9_-]{1,15}$
        if (p == null || p.Length < 2 || p.Length > 16) return false;
        for (int i = 0; i < p.Length; i++)
        {
            char c = p[i];
            bool letter = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
            if (i == 0 ? !letter : !(letter || (c >= '0' && c <= '9') || c == '_' || c == '-')) return false;
        }
        return true;
    }

    /// <summary>
    /// Mint one DISTINCT canary per location (so one hit names one location), once, in a setup script, never on the
    /// request path. <paramref name="prefix"/> is REQUIRED (no default: a default shape would be public): 2-16 characters,
    /// a letter first, then letters, digits, _ or -, never a real vendor key shape. <paramref name="idPrefix"/> (null =
    /// "canary-") + the location is each decoy id; <paramref name="length"/> random base62 characters (16 to 128) from
    /// <see cref="RandomNumberGenerator"/>, bytes &gt;= 248 drawn again (no modulo bias).
    /// </summary>
    /// <exception cref="ArgumentException">empty locations, a location not on the list or listed twice, a bad prefix or
    /// length</exception>
    public static Minted MintCanaries(IEnumerable<string> locations, string prefix, string idPrefix = "canary-", int length = 32)
    {
        var locs = locations == null ? new List<string>() : new List<string>(locations);
        if (locs.Count == 0) throw new ArgumentException("MintCanaries: locations must be a non-empty array");
        if (!PrefixOk(prefix)) throw new ArgumentException("MintCanaries: opts.prefix is required: 2-16 characters, a letter first, then letters, digits, _ or - (pick one your own services would plausibly use)");
        string lower = prefix.ToLowerInvariant();
        foreach (string v in VENDOR_KEY_PREFIXES)
        {
            if (lower.StartsWith(v, StringComparison.Ordinal)) throw new ArgumentException("MintCanaries: prefix " + Js.jsonStringify(prefix) + " looks like a real vendor key (" + v + "); use a prefix of your own");
        }
        string idp = idPrefix ?? "canary-";
        if (length < 16 || length > 128) throw new ArgumentException("MintCanaries: length must be an integer from 16 to 128");
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var plant = new List<PlantedCanary>();
        var canaries = new List<MintedCanary>();
        byte[] buf = new byte[length];
        foreach (string location in locs)
        {
            string loc = ListedLocation(location);
            if (loc == null) throw new ArgumentException("MintCanaries: location " + (location == null ? "null" : Js.jsonStringify(location)) + " is not one of " + string.Join(", ", CANARY_LOCATIONS));
            if (!seen.Add(loc)) throw new ArgumentException("MintCanaries: location " + loc + " is listed twice (one canary per location)");
            var value = new System.Text.StringBuilder(prefix);
            int want = prefix.Length + length;
            while (value.Length < want)
            {
                RandomNumberGenerator.Fill(buf);
                foreach (byte b in buf)
                {
                    // 62 does not divide 256: bytes >= 248 are drawn again (no modulo bias)
                    if (b < 248 && value.Length < want) value.Append(B62[b % 62]);
                }
            }
            string decoyId = idp + loc, val = value.ToString();
            plant.Add(new PlantedCanary(decoyId, loc, val));
            canaries.Add(new MintedCanary(decoyId, CanarySha256(val), loc));
        }
        return new Minted(plant, canaries);
    }

    /// <summary>
    /// XD042: the ONE decoy-path canonical form, the same in all 8 ports (conformance/README.md "Decoy path canonical form",
    /// replayed from conformance/decoy-path-cases.json). Split on a literal '/' only; per segment cut at the first RAW ';'
    /// (an encoded %3B stays literal); decode ONLY an unreserved escape (%61 -> a), one pass; drop "" and "." segments, ".."
    /// pops one (never above the root); a trailing '/' when the LAST segment (after cut and decode) is "", "." or "..".
    /// %2F, %5C, a backslash and %3B never become structure. A path not starting with '/' is left as it is. Case is kept.
    /// </summary>
    /// <summary>XD042B: a decoy route whose canonical form is not the route itself is refused at config time: the
    /// canonical lookup would make it trap that other path ("/..;/" -> "/", "/.;/admin" -> "/admin"). The same rule and
    /// message in all 8 ports and the front door (conformance/decoy-path-cases.json routeChecks).</summary>
    internal static void RefuseNonCanonicalRoute(string r)
    {
        // XD045: "/" is canonical, but a decoy there traps every visitor of the homepage (by explicit config): refused too
        if (string.Equals(r, "/", StringComparison.Ordinal)) throw new ArgumentException("decoy guard: route \"/\" is the site root: every visitor of the homepage would be trapped; configure a path no real visitor uses, such as \"/admin-old\"");
        string c = CanonicalPath(r);
        if (!string.Equals(c, r, StringComparison.Ordinal))
            throw new ArgumentException("decoy guard: route " + Js.jsonStringify(r) + " is not a plain path: it resolves to " + Js.jsonStringify(c)
                + " (dot segments, ';' parameters, repeated '/' and %XX of unreserved characters are resolved before matching), so requests to "
                + Js.jsonStringify(c) + " would be trapped; configure the resolved path itself");
    }

    /// <summary>the route whose (folded, with ignoreCase) canonical form is <paramref name="k"/>, or with one trailing '/'
    /// dropped; null otherwise</summary>
    string CanonOf(string k)
    {
        if (canon.TryGetValue(k, out var r)) return r;
        if (k.Length > 1 && k.EndsWith("/", StringComparison.Ordinal) && canon.TryGetValue(k.Substring(0, k.Length - 1), out var r1)) return r1;
        return null;
    }

    string Fold(string s) => ignoreCase ? AsciiLower(s) : s;

    /// <summary>ASCII A-Z to a-z only (client.js asciiLower): never ToLowerInvariant, which also maps U+0130 and the Kelvin sign</summary>
    internal static string AsciiLower(string s)
    {
        int i = 0;
        while (i < s.Length && (s[i] < 'A' || s[i] > 'Z')) i++;
        if (i == s.Length) return s;
        var b = new System.Text.StringBuilder(s);
        for (; i < b.Length; i++) if (b[i] >= 'A' && b[i] <= 'Z') b[i] = (char)(b[i] + 32);
        return b.ToString();
    }

    internal static string CanonicalPath(string p)
    {
        if (!p.StartsWith("/", StringComparison.Ordinal)) return p;
        var output = new List<string>();
        bool trailing = false;
        string[] segs = p.Split('/');
        for (int n = 1; n < segs.Length; n++)
        {
            string raw = segs[n];
            int semi = raw.IndexOf(';');
            if (semi >= 0) raw = raw.Substring(0, semi);
            string seg = DecodeUnreserved(raw);
            if (seg.Length == 0 || seg == ".") { trailing = true; continue; }
            if (seg == "..") { if (output.Count > 0) output.RemoveAt(output.Count - 1); trailing = true; continue; }
            output.Add(seg);
            trailing = false;
        }
        return "/" + string.Join("/", output) + (trailing && output.Count > 0 ? "/" : "");
    }

    static int Unhex(char c) => c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;

    static string DecodeUnreserved(string s)
    {
        if (s.IndexOf('%') < 0) return s;
        var b = new System.Text.StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char ch = s[i];
            if (ch == '%' && i + 2 < s.Length)
            {
                int h = Unhex(s[i + 1]), l = Unhex(s[i + 2]);
                if (h >= 0 && l >= 0)
                {
                    char v = (char)(h * 16 + l);
                    if ((v >= 'A' && v <= 'Z') || (v >= 'a' && v <= 'z') || (v >= '0' && v <= '9') || v == '-' || v == '.' || v == '_' || v == '~') b.Append(v);
                    else b.Append(s, i, 3);
                    i += 2;
                    continue;
                }
            }
            b.Append(ch);
        }
        return b.ToString();
    }
}
