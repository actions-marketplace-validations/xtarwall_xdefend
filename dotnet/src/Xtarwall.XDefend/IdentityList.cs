using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using System.Threading;

namespace Xtarwall.XDefend;

/// <summary>
/// ONE opaque-token identity list that every guard you run can share, OFF by default (a port of identity-list.js, the
/// reference; conformance/avad-l2-l3-cases.json is replayed on it). Nothing uses it unless you build one and hand the SAME
/// list to each guard as <c>Options.IdentityList</c> (with that guard's <c>IdentityOf</c>). No network code.
///
/// What it holds: only keyed identity hashes, the 64 lower-case hex HMAC-SHA-256 tokens <c>Identity.HashIdentity</c>
/// makes (AVAD 0.2 section 4.2). Anything else is refused, so a raw identity can never sit on the list.
///
/// Bounds (AVAD section 4.4 and section 6 identity_quarantine): at most MaxEntries tokens (the one that expires soonest
/// makes room, but never a live console-order entry: when the list is full of those, a local catch is refused and
/// <see cref="Add(string)"/> returns false, so the guard tells OnError), every entry has an expiry and none lives longer
/// than MaxTtlSeconds. A signed order from your console must verify (HMAC-SHA-256 over "&lt;unix seconds&gt;.&lt;raw
/// body&gt;", header "t=&lt;s&gt;,v1=&lt;hex&gt;"), name your org, be at most 300 s old or ahead and be newer than the
/// last order applied; anything else is dropped and the list keeps its last verified state (fail open).
///
/// Three sources, kept apart so one never wipes another: Add (a guard that caught an identity on a near-certain decoy
/// trigger, or your own code), ApplySignedOrder (your console's full list; an empty list clears the console's entries
/// only) and Load (THIS process's own restart cache). The ONLY cross-guard path is your console's signed order. Orders
/// are sequenced per org by issuedAt (whole seconds): one at or below the last applied is a replay and is dropped.
/// Snapshot / Load are a LOCAL restart cache: Load takes only a snapshot this list's own origin made, merges it (an empty
/// or older copy never erases newer state) and refuses a snapshot whose generation is not above one this list already
/// made or loaded. A release (Remove) keeps a tombstone for MaxTtlSeconds, so no copy made before the release can bring
/// the identity back. Every method takes the list's own lock: one list is safe to share between threads. The order key is
/// never printed (ToString shows the origin only).
/// </summary>
public sealed class IdentityList
{
    /// <summary>The snapshot format name every port writes and reads.</summary>
    public const string Format = "xdefend-identity-list/1";
    internal const int OrderSkewSeconds = 300;
    internal const int MaxOrderBytes = 4 * 1024 * 1024;
    const double MaxSafeInt = 9007199254740991.0;

    /// <summary>What ApplySignedOrder returns: Ok with Applied (tokens taken), or not Ok with a Reason ("not_configured",
    /// "bad_body", "bad_signature", "stale", "wrong_org", "replay", "error").</summary>
    public sealed class OrderResult
    {
        internal OrderResult(bool ok, int applied, string reason) { Ok = ok; Applied = applied; Reason = reason; }
        public bool Ok { get; }
        public int Applied { get; }
        /// <summary>null when Ok.</summary>
        public string Reason { get; }
        public override string ToString() => Ok ? "OrderResult[ok, applied=" + Applied + "]" : "OrderResult[" + Reason + "]";
    }

    /// <summary>Options for a list. Unset numbers take the defaults: MaxEntries 10000 (1..100000), MaxTtlSeconds 86400
    /// (60..604800), DefaultTtlSeconds 3600 (1..604800, never above MaxTtlSeconds). OrgId + OrderKey are needed only for
    /// ApplySignedOrder (OrderKey: the key that signs your console's orders, at least 16 characters; never the report key).
    /// OriginId names this list for its restart cache (random by default; give a stable one, unique per worker process, to
    /// Load the cache after a restart): 1-64 of A-Z a-z 0-9 . _ : -. Now returns ms since the epoch (tests); it is called
    /// under the list's lock, so it must not call back into the list.</summary>
    public sealed class Options
    {
        public double? MaxEntries { get; set; }
        public double? MaxTtlSeconds { get; set; }
        public double? DefaultTtlSeconds { get; set; }
        public string OrgId { get; set; }
        /// <summary>set only: the key is never readable from outside the library, so a serializer, a logger that
        /// destructures objects or a debugger display cannot print it</summary>
        [JsonIgnore, DebuggerBrowsable(DebuggerBrowsableState.Never)]
        public string OrderKey { internal get; set; }
        public string OriginId { get; set; }
        public Func<double> Now { get; set; }
        public override string ToString() => "IdentityList.Options[OriginId=" + OriginId + "]"; // never the order key
    }

    sealed class Entry
    {
        internal double local, localAt, order;
        internal long seq; // insertion order (a JS Map keeps it): ties evict the earlier entry
    }

    sealed class Tomb
    {
        internal double at, until;
        internal long seq;
    }

    readonly object gate = new object();
    readonly int maxEntries;
    readonly double maxTtl, defTtl;
    readonly string orgId, orderKey, origin;
    readonly Func<double> now;
    readonly Dictionary<string, Entry> entries = new Dictionary<string, Entry>(StringComparer.Ordinal);
    readonly Dictionary<string, Tomb> tombs = new Dictionary<string, Tomb>(StringComparer.Ordinal);
    long seq;
    double lastOrderAt = double.NegativeInfinity; // issuedAt (s) of the last order applied (written under the lock)
    long generation; // the highest snapshot generation this list made or loaded

    /// <summary>A list with every default (no console orders, a random origin).</summary>
    public IdentityList() : this(new Options()) { }

    /// <summary>Build one shared list. Hand the SAME list to every guard. An OrderKey shorter than 16 characters, an empty
    /// OrgId or an OriginId outside 1-64 of A-Z a-z 0-9 . _ : - throws ArgumentException.</summary>
    public IdentityList(Options o)
    {
        Options opts = o ?? new Options();
        if (opts.OrderKey != null && opts.OrderKey.Length < 16) throw new ArgumentException("identity list: orderKey must be a string of at least 16 characters");
        if (opts.OrgId != null && opts.OrgId.Length == 0) throw new ArgumentException("identity list: orgId must be a non-empty string");
        if (opts.OriginId != null && !IsOrigin(opts.OriginId)) throw new ArgumentException("identity list: originId must be 1-64 characters of A-Z a-z 0-9 . _ : -");
        maxEntries = (int)ClampInt(opts.MaxEntries, 10_000, 1, 100_000);
        maxTtl = ClampInt(opts.MaxTtlSeconds, 86_400, 60, 604_800);
        defTtl = Math.Min(maxTtl, ClampInt(opts.DefaultTtlSeconds, 3_600, 1, 604_800));
        orgId = opts.OrgId;
        orderKey = opts.OrderKey;
        origin = opts.OriginId ?? RandomOrigin();
        now = opts.Now ?? (() => (double)DateTimeOffset.UtcNow.ToUnixTimeMilliseconds());
    }

    /// <summary>true for a token this list accepts: 64 lower-case hex (an HMAC-SHA-256 from Identity.HashIdentity).</summary>
    public static bool IsIdentityToken(string t)
    {
        if (t == null || t.Length != 64) return false;
        foreach (char c in t) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        return true;
    }

    internal static bool IsOrigin(string s)
    {
        if (s == null || s.Length < 1 || s.Length > 64) return false;
        foreach (char c in s)
        {
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '-')) return false;
        }
        return true;
    }

    static double ClampInt(double? v, double d, double lo, double hi)
    {
        if (v == null || double.IsNaN(v.Value) || double.IsInfinity(v.Value)) return d;
        return Math.Min(hi, Math.Max(lo, Math.Floor(v.Value)));
    }

    static string RandomOrigin()
    {
        byte[] b = RandomNumberGenerator.GetBytes(8);
        return "o-" + Convert.ToHexString(b).ToLowerInvariant();
    }

    /// <summary>This list's origin id: its snapshots carry it and Load takes only its own.</summary>
    public string Origin => origin;

    public override string ToString() => "IdentityList[origin=" + origin + "]";

    double CapAt(double t) => t + maxTtl * 1000;

    static double Expiry(Entry e) => Math.Max(e.local, e.order);

    void Purge(double t)
    {
        foreach (var k in entries.Keys.ToList())
        {
            Entry e = entries[k];
            if (e.local <= t) { e.local = 0; e.localAt = 0; }
            if (e.order <= t) e.order = 0;
            if (Expiry(e) == 0) entries.Remove(k);
        }
        foreach (var k in tombs.Where(x => x.Value.until <= t).Select(x => x.Key).ToList()) tombs.Remove(k);
    }

    // room for one more token: expired entries first, then the entry that expires soonest among those with NO live
    // console-order part. A live console-order entry is never evicted to make room; false = no room.
    bool MakeRoom(double t)
    {
        if (entries.Count < maxEntries) return true;
        Purge(t);
        if (entries.Count < maxEntries) return true;
        string worst = null;
        double w = double.PositiveInfinity;
        long wSeq = long.MaxValue;
        foreach (var kv in entries)
        {
            Entry e = kv.Value;
            if (e.order > t) continue;
            double x = Expiry(e);
            if (x < w || (x == w && e.seq < wSeq)) { w = x; wSeq = e.seq; worst = kv.Key; }
        }
        if (worst == null) return false;
        entries.Remove(worst);
        return true;
    }

    Entry Get(string token, double t)
    {
        if (entries.TryGetValue(token, out Entry e)) return e;
        if (!MakeRoom(t)) return null;
        e = new Entry { seq = ++seq };
        entries[token] = e;
        return e;
    }

    double TtlOf(object v)
    {
        if (v is double d && !double.IsNaN(d) && !double.IsInfinity(d)) return Math.Min(maxTtl, Math.Max(1, Math.Floor(d)));
        return defTtl;
    }

    void AddTomb(string token, double at, double until, double t)
    {
        if (tombs.TryGetValue(token, out Tomb old)) { old.at = Math.Max(old.at, at); old.until = Math.Max(old.until, until); return; }
        if (tombs.Count >= maxEntries)
        {
            foreach (var k in tombs.Where(x => x.Value.until <= t).Select(x => x.Key).ToList()) tombs.Remove(k);
            if (tombs.Count >= maxEntries)
            {
                string worst = null;
                double w = double.PositiveInfinity;
                long wSeq = long.MaxValue;
                foreach (var kv in tombs) if (kv.Value.until < w || (kv.Value.until == w && kv.Value.seq < wSeq)) { w = kv.Value.until; wSeq = kv.Value.seq; worst = kv.Key; }
                if (worst != null) tombs.Remove(worst);
            }
        }
        tombs[token] = new Tomb { at = at, until = until, seq = ++seq };
    }

    // a release drops this list's own entry when it was caught at or before `at`; console orders stay
    void Honour(string token, double at)
    {
        if (!entries.TryGetValue(token, out Entry e)) return;
        if (e.local != 0 && e.localAt <= at) { e.local = 0; e.localAt = 0; }
        if (Expiry(e) == 0) entries.Remove(token);
    }

    void ClearOrder()
    {
        foreach (var k in entries.Keys.ToList())
        {
            Entry e = entries[k];
            e.order = 0;
            if (Expiry(e) == 0) entries.Remove(k);
        }
    }

    /// <summary>Put one token on the list for DefaultTtlSeconds. false = refused (not a keyed token, or the list is full of
    /// live console-order entries).</summary>
    public bool Add(string token) => AddTtl(token, null);

    /// <summary>Put one token on the list for ttlSeconds (capped at MaxTtlSeconds; NaN or an infinity = the default). A
    /// release (tombstone) of that token stays; the new catch is stamped strictly after it, so it survives a reload. false =
    /// refused (not a keyed token, or the list is full of live console-order entries: a local catch never evicts one).</summary>
    public bool Add(string token, double ttlSeconds) => AddTtl(token, ttlSeconds);

    bool AddTtl(string token, object ttl)
    {
        if (!IsIdentityToken(token)) return false;
        lock (gate)
        {
            double t = now();
            Entry e = Get(token, t);
            if (e == null) return false;
            double after = tombs.TryGetValue(token, out Tomb d) ? d.at + 1 : 0;
            e.local = Math.Max(e.local, t + TtlOf(ttl) * 1000);
            e.localAt = Math.Max(e.localAt, Math.Max(t, after));
            return true;
        }
    }

    /// <summary>true while the token is on the list (any source) and not expired. Never throws on its own.</summary>
    public bool Has(string token)
    {
        if (token == null) return false;
        lock (gate)
        {
            if (!entries.TryGetValue(token, out Entry e)) return false;
            if (Expiry(e) > now()) return true;
            entries.Remove(token);
            return false;
        }
    }

    /// <summary>When the token comes off the list (ms since the epoch), or null when it is not on it.</summary>
    public double? ExpiresAt(string token)
    {
        if (token == null) return null;
        lock (gate)
        {
            if (!entries.TryGetValue(token, out Entry e)) return null;
            double x = Expiry(e);
            return x > now() ? x : (double?)null;
        }
    }

    /// <summary>Take one token off every source (your release step: AVAD section 6 "a one-step release") and keep a tombstone
    /// for MaxTtlSeconds: a restart cache made before the release never brings that catch back. true = it was on the list.</summary>
    public bool Remove(string token)
    {
        if (!IsIdentityToken(token)) return false;
        lock (gate)
        {
            double t = now();
            double x = entries.TryGetValue(token, out Entry e) ? Expiry(e) : 0;
            entries.Remove(token);
            AddTomb(token, t, CapAt(t), t);
            return x > t;
        }
    }

    /// <summary>How many tokens are on the list now (expired ones dropped first).</summary>
    public int Size()
    {
        lock (gate)
        {
            Purge(now());
            return entries.Count;
        }
    }

    static OrderedDictionary Row(string k1, object v1, string k2, double v2, string k3, double v3)
    {
        var m = new OrderedDictionary { { k1, v1 }, { k2, v2 } };
        if (k3 != null) m.Add(k3, v3);
        return m;
    }

    /// <summary>A LOCAL restart cache of this list, JSON-safe (strings, doubles, lists, ordered maps in the reference key
    /// order): {format, origin, generation, entries: [{token, expires, at}], removed: [{token, at, until}], orderAt, orders:
    /// [{token, expires}]} (ms; orderAt = issuedAt of the last console order applied, null when none). Each call numbers its
    /// snapshot above any this list made or loaded. SnapshotJson writes it as JSON.</summary>
    public OrderedDictionary Snapshot()
    {
        lock (gate)
        {
            double t = now();
            Purge(t);
            var keys = entries.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList();
            var outE = new List<object>();
            var ord = new List<object>();
            var gone = new List<object>();
            foreach (var k in keys) if (entries[k].local > t) outE.Add(Row("token", k, "expires", entries[k].local, "at", entries[k].localAt));
            foreach (var k in keys) if (entries[k].order > t) ord.Add(Row("token", k, "expires", entries[k].order, null, 0));
            foreach (var k in tombs.Keys.OrderBy(k => k, StringComparer.Ordinal)) if (tombs[k].until > t) gone.Add(Row("token", k, "at", tombs[k].at, "until", tombs[k].until));
            generation += 1;
            return new OrderedDictionary
            {
                { "format", Format }, { "origin", origin }, { "generation", (double)generation }, { "entries", outE }, { "removed", gone },
                { "orderAt", double.IsNegativeInfinity(lastOrderAt) ? null : (object)lastOrderAt }, { "orders", ord },
            };
        }
    }

    /// <summary>Snapshot as JSON text (what Load reads back).</summary>
    public string SnapshotJson() => Js.jsonStringify(Js.fromJava(Snapshot(), 0));

    static bool IsTime(object v) => v is double d && !double.IsNaN(d) && !double.IsInfinity(d);

    static bool IsCount(object v) => IsTime(v) && (double)v == Math.Floor((double)v) && (double)v >= 0 && (double)v <= MaxSafeInt;

    static object Field(object o, string k) => o is Js.JsObject j ? j.get(k) : null;

    static List<object> Slice(object v, int n)
    {
        if (!(v is List<object> l)) return new List<object>();
        return l.Count > n ? l.GetRange(0, n) : l;
    }

    /// <summary>
    /// Restore this list's OWN snapshot (the JSON of SnapshotJson; after a restart give the list the same OriginId). Bad
    /// JSON, another origin, a bad format, a missing generation or one not above every generation this list made or loaded
    /// (so each copy is taken at most once) throws ArgumentException, nothing changed. It MERGES: nothing the list holds is
    /// erased; its releases drop only entries caught at or before them; an entry caught at or before a known release is
    /// skipped; the console part is taken only when its orderAt is newer than the last order applied here (and not more
    /// than 300 s ahead), skipping a token released here after that order was issued. A bad entry is skipped; an entry's
    /// at more than 300 s ahead is skipped, and a release dated after now is skipped; expiries are capped at now +
    /// MaxTtlSeconds. Returns how many entries were taken.
    /// </summary>
    public int Load(string json)
    {
        object v;
        try
        {
            v = json == null ? null : Js.jsonParse(json);
        }
        catch (Exception)
        {
            throw new ArgumentException("identity list: load needs a " + Format + " snapshot");
        }
        if (!(v is Js.JsObject snap) || !(Field(v, "format") is string f) || f != Format || !(snap.get("entries") is List<object>))
        {
            throw new ArgumentException("identity list: load needs a " + Format + " snapshot");
        }
        if (!(snap.get("origin") is string org) || !IsOrigin(org)) throw new ArgumentException("identity list: load needs a snapshot with an origin");
        if (org != origin) throw new ArgumentException("identity list: load takes only this list's own snapshot (same OriginId); share across guards with signed console orders");
        if (snap.keys.Contains("removed") && !(snap.get("removed") is List<object>)) throw new ArgumentException("identity list: snapshot removed must be a list");
        if (snap.keys.Contains("orders") && !(snap.get("orders") is List<object>)) throw new ArgumentException("identity list: snapshot orders must be a list");
        object genV = snap.get("generation");
        if (!IsCount(genV)) throw new ArgumentException("identity list: snapshot generation must be a whole number");
        object oa = snap.get("orderAt");
        bool oaNull = !snap.keys.Contains("orderAt") || oa == null || oa == Js.NULL;
        if (!oaNull && !IsCount(oa)) throw new ArgumentException("identity list: snapshot orderAt must be a whole number or null");
        lock (gate)
        {
            double gen = (double)genV;
            if (gen <= generation) throw new ArgumentException("identity list: snapshot is not newer than one this list already made or loaded");
            double t = now();
            var gone = new List<(string token, double at, double until)>();
            var take = new List<(string token, double exp, double at)>();
            var ord = new List<(string token, double exp)>();
            foreach (var r in Slice(snap.get("removed"), maxEntries))
            {
                object tok = Field(r, "token"), at = Field(r, "at"), until = Field(r, "until");
                // a release dated after now (the clock moved back) is skipped, never clamped
                if (!(tok is string ts) || !IsIdentityToken(ts) || !IsTime(at) || !IsTime(until) || (double)until <= t || (double)at > t) continue;
                gone.Add((ts, (double)at, Math.Min((double)until, CapAt(t))));
            }
            double skew = OrderSkewSeconds * 1000.0;
            foreach (var x in Slice(snap.get("entries"), maxEntries))
            {
                object tok = Field(x, "token"), exp = Field(x, "expires"), at = Field(x, "at");
                if (!(tok is string ts) || !IsIdentityToken(ts) || !IsTime(exp) || (double)exp <= t || !IsTime(at) || (double)at > t + skew) continue;
                take.Add((ts, Math.Min((double)exp, CapAt(t)), (double)at));
            }
            double orderAt = oaNull ? double.NaN : (double)oa;
            bool newerOrder = !oaNull && orderAt > lastOrderAt && orderAt <= Math.Floor(t / 1000) + OrderSkewSeconds;
            if (newerOrder)
            {
                foreach (var x in Slice(snap.get("orders"), maxEntries))
                {
                    object tok = Field(x, "token"), exp = Field(x, "expires");
                    if (!(tok is string ts) || !IsIdentityToken(ts) || !IsTime(exp) || (double)exp <= t) continue;
                    if (tombs.TryGetValue(ts, out Tomb d) && orderAt * 1000 <= d.at) continue; // released here after that order was issued (s vs ms): stale
                    ord.Add((ts, Math.Min((double)exp, CapAt(t))));
                }
            }
            // validated: now mutate
            generation = (long)gen;
            foreach (var g in gone)
            {
                AddTomb(g.token, g.at, g.until, t);
                Honour(g.token, g.at);
            }
            int n = 0;
            foreach (var x in take)
            {
                if (tombs.TryGetValue(x.token, out Tomb d) && x.at <= d.at) continue; // caught before a release we know of: stale
                Entry e = Get(x.token, t);
                if (e == null) continue; // full of live console-order entries: a cached local catch never evicts one
                e.local = Math.Max(e.local, x.exp);
                e.localAt = Math.Max(e.localAt, x.at);
                n++;
            }
            if (newerOrder)
            {
                ClearOrder();
                foreach (var x in ord)
                {
                    Entry e = Get(x.token, t);
                    if (e != null) e.order = Math.Max(e.order, x.exp);
                }
                lastOrderAt = orderAt;
            }
            return n;
        }
    }

    // "t=<1-12 ASCII digits>,v1=<64 lower-case hex>" exactly (whole string, already JS-trimmed); null if not
    internal static string[] ParseOrderHeader(string h)
    {
        if (h.Length < 2 || !h.StartsWith("t=", StringComparison.Ordinal)) return null;
        int i = 2;
        while (i < h.Length && h[i] >= '0' && h[i] <= '9') i++;
        string digits = h.Substring(2, i - 2);
        if (digits.Length < 1 || digits.Length > 12 || h.Length < i + 4 || string.CompareOrdinal(h, i, ",v1=", 0, 4) != 0) return null;
        string mac = h.Substring(i + 4);
        return IsIdentityToken(mac) ? new[] { digits, mac } : null;
    }

    static int Utf8Length(string s)
    {
        int n = 0;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (c < 0x80) n += 1;
            else if (c < 0x800) n += 2;
            else if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) { n += 4; i++; }
            else n += 3; // a lone surrogate is written as U+FFFD (3 bytes), as TextEncoder does
        }
        return n;
    }

    static OrderResult Bad(string reason) => new OrderResult(false, 0, reason);

    /// <summary>Apply your console's signed order: {orgId, issuedAt (unix s), identities: [{token, ttlSeconds}]} with the
    /// header "t=&lt;unix s&gt;,v1=&lt;hex HMAC-SHA-256(OrderKey, t + "." + rawBody)&gt;". Never throws; on any failure the
    /// list is unchanged. The signed order is your console's word: it is applied even over a local release (tombstone).</summary>
    public OrderResult ApplySignedOrder(string rawBody, string header)
    {
        try
        {
            if (orderKey == null || orgId == null) return Bad("not_configured");
            if (rawBody == null || rawBody.Length > MaxOrderBytes || Utf8Length(rawBody) > MaxOrderBytes) return Bad("bad_body");
            string[] m = ParseOrderHeader(Js.jsTrim(header ?? ""));
            if (m == null) return Bad("bad_signature");
            double ts = double.Parse(m[0], NumberStyles.None, CultureInfo.InvariantCulture);
            // the skew, HMAC, JSON parse and validation run OUTSIDE the lock: only the replay re-check and the change hold
            // it, so a lookup is never stuck behind an order being checked (a timed-out lookup fails open)
            double nowS = Math.Floor(now() / 1000);
            if (Math.Abs(nowS - ts) > OrderSkewSeconds) return Bad("stale");
            byte[] sum;
            using (var h = new HMACSHA256(Encoding.UTF8.GetBytes(orderKey))) sum = h.ComputeHash(Encoding.UTF8.GetBytes(m[0] + "." + rawBody));
            byte[] want = Encoding.ASCII.GetBytes(Convert.ToHexString(sum).ToLowerInvariant());
            if (!CryptographicOperations.FixedTimeEquals(want, Encoding.ASCII.GetBytes(m[1]))) return Bad("bad_signature");
            object j;
            try
            {
                j = Js.jsonParse(rawBody);
            }
            catch (Exception)
            {
                return Bad("bad_body");
            }
            if (!(j is Js.JsObject) || !(Field(j, "orgId") is string og) || og != orgId) return Bad("wrong_org");
            object issued = Field(j, "issuedAt");
            if (!IsTime(issued) || (double)issued != Math.Floor((double)issued) || (double)issued != ts) return Bad("bad_body");
            if ((double)issued <= Volatile.Read(ref lastOrderAt)) return Bad("replay");
            if (!(Field(j, "identities") is List<object> ids)) return Bad("bad_body");
            var take = new List<(string token, double ttl)>();
            foreach (var x in Slice(ids, maxEntries))
            {
                if (Field(x, "token") is string tok && IsIdentityToken(tok)) take.Add((tok, TtlOf(Field(x, "ttlSeconds"))));
            }
            lock (gate)
            {
                if ((double)issued <= lastOrderAt) return Bad("replay"); // another order landed while this one was checked
                double t = now();
                ClearOrder();
                foreach (var x in take)
                {
                    Entry e = Get(x.token, t);
                    if (e != null) e.order = Math.Max(e.order, t + x.ttl * 1000);
                }
                Volatile.Write(ref lastOrderAt, (double)issued);
                // Applied = the distinct tokens of the order now on the list (a listed-twice token counts once, a token
                // with no room counts none), as identity-list.js, PHP and Ruby
                var seen = new HashSet<string>(StringComparer.Ordinal);
                int applied = 0;
                foreach (var x in take)
                {
                    if (seen.Add(x.token) && entries.TryGetValue(x.token, out Entry e) && e.order > t) applied++;
                }
                return new OrderResult(true, applied, null);
            }
        }
        catch (Exception)
        {
            return Bad("error");
        }
    }
}
