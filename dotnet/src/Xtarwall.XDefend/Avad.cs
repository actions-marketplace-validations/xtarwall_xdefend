#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Xtarwall.XDefend;

/// <summary>
/// An AVAD 0.2 identity (open agent-defence spec section 4.2): what the value was (<see cref="Kind"/>: "user", "session",
/// "api_key"), its keyed hash (<see cref="Hash"/>: HMAC-SHA-256 in lower-case hex, made by YOUR code, for example with
/// <see cref="Identity.AvadIdentity"/>) and your name for the key (<see cref="HashKeyId"/>). Return one from
/// <see cref="Options.EventIdentity"/>; the guard never sees the raw identity and drops any value that is not this shape.
/// </summary>
public sealed record AvadIdentity(string Kind, string Hash, string HashKeyId)
{
    /// <summary>whether this is a well-formed keyed identity: a non-empty kind and key id, and 64 lower-case hex characters</summary>
    internal bool WellFormed() => !string.IsNullOrEmpty(Kind) && !string.IsNullOrEmpty(HashKeyId) && Avad.IsKeyedHash(Hash);
}

/// <summary>
/// One AVAD 0.2 event (or one of its nested blocks): string keys in the avad.js key order, and string, long or nested
/// <see cref="AvadEvent"/> values. Hand it to your JSON library (any encoder that walks an
/// <c>IReadOnlyDictionary&lt;string, object&gt;</c> keeps the order), or call <see cref="ToJson"/>.
/// </summary>
public sealed class AvadEvent : IReadOnlyDictionary<string, object>
{
    private readonly List<string> keys = new List<string>();
    private readonly Dictionary<string, object> vals = new Dictionary<string, object>(StringComparer.Ordinal);

    internal AvadEvent Put(string k, object v)
    {
        if (!vals.ContainsKey(k)) keys.Add(k);
        vals[k] = v;
        return this;
    }

    /// <inheritdoc/>
    public object this[string key] => vals[key];
    /// <inheritdoc/>
    public IEnumerable<string> Keys => keys.AsReadOnly();
    /// <inheritdoc/>
    public IEnumerable<object> Values { get { foreach (string k in keys) yield return vals[k]; } }
    /// <inheritdoc/>
    public int Count => keys.Count;
    /// <inheritdoc/>
    public bool ContainsKey(string key) => vals.ContainsKey(key);
    /// <inheritdoc/>
    public bool TryGetValue(string key, out object value) => vals.TryGetValue(key, out value);
    /// <inheritdoc/>
    public IEnumerator<KeyValuePair<string, object>> GetEnumerator()
    {
        foreach (string k in keys) yield return new KeyValuePair<string, object>(k, vals[k]);
    }
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    internal Js.JsObject ToJs()
    {
        var v = new List<object>(keys.Count);
        foreach (string k in keys)
        {
            object x = vals[k];
            v.Add(x is AvadEvent a ? a.ToJs() : x is long l ? (object)(double)l : x);
        }
        return new Js.JsObject(new List<string>(keys), v);
    }

    /// <summary>this event as compact JSON (JSON.stringify of the avad.js object, byte for byte)</summary>
    public string ToJson() => Js.jsonStringify(ToJs());

    /// <inheritdoc/>
    public override string ToString() => ToJson();
}

/// <summary>
/// XDefend avad: a PURE mapper, ported from avad.js, from one guard <see cref="Event"/> (what the guard hands your
/// <see cref="Options.OnEvent"/> sink) to an AVAD event, the open agent-defence spec's wire format
/// (github.com/xtarwall/agent-defence-spec, DRAFT 0.2, wire identifier "avad/0.2", section 4.1). No dependencies, no
/// network code, no I/O, not used by the guard itself.
/// <para>
/// Every port gives the answers in conformance/avad-cases.json (generated from avad.js): the required fields (spec, id,
/// time as YYYY-MM-DDTHH:MM:SS.mmmZ, signal, class; decoy.kind + decoy.id on decoy signals; identity.kind +
/// identity.hash + identity.hash_key_id when known), the identity ONLY as a keyed hash (64 lower-case hex plus a kind and
/// a key id, else dropped), no query string, fragment or path parameter (the event's <see cref="Event.ReportPath"/>, cut
/// from the RAW target, wins over <see cref="Event.Path"/>; each segment is cut at ';' and '%3B' again here), every copied
/// string made inert (controls, line/paragraph separators, text-direction characters and lone surrogates removed, then
/// capped by code points), and signals outside the closed list prefixed "x-xtarwall." (class "context";
/// x-xtarwall.decoy_touched, a decoy hit of unnamed kind, is near-certain).
/// </para>
/// </summary>
public static class Avad
{
    /// <summary>the wire identifier</summary>
    public const string SPEC = "avad/0.2";

    /// <summary>caps, in Unicode code points, for each copied string (section 4.1 "its length capped")</summary>
    public static readonly IReadOnlyList<KeyValuePair<string, int>> CAPS = new List<KeyValuePair<string, int>>
    {
        new("path", 512), new("user_agent", 256), new("method", 16), new("ip", 64), new("country", 8), new("label", 128),
    }.AsReadOnly();

    private const int LABEL = 128;

    /// <summary>C0 + DEL + C1 controls, the Arabic letter mark, LRM/RLM, the line and paragraph separators, the bidi
    /// embeddings / overrides and isolates: the same set as avad.js (a lone surrogate is dropped by the caller)</summary>
    private static bool notInert(int cp)
    {
        return cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f) || cp == 0x61c || cp == 0x200e || cp == 0x200f || cp == 0x2028
            || cp == 0x2029 || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
    }

    /// <summary>make one copied string inert (section 4.1): drop control, line-break and text-direction characters and
    /// lone surrogates, cap by code points. null becomes "".</summary>
    public static string Inert(string s, int cap)
    {
        if (s == null || cap <= 0) return "";
        var b = new StringBuilder(Math.Min(s.Length, cap * 2));
        int n = 0;
        for (int i = 0; i < s.Length && n < cap;)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                b.Append(c).Append(s[i + 1]);
                i += 2;
                n++;
                continue;
            }
            i++;
            if (char.IsSurrogate(c) || notInert(c)) continue;
            b.Append(c);
            n++;
        }
        return b.ToString();
    }

    /// <summary>exactly 64 lower-case hex characters</summary>
    internal static bool IsKeyedHash(string h)
    {
        if (h == null || h.Length != 64) return false;
        foreach (char c in h) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
        return true;
    }

    /// <summary>the identity block, or null: only a keyed hash (64 lower-case hex) with a non-empty kind and key id is kept</summary>
    internal static AvadEvent IdentityBlock(string kind, string hash, string keyId)
    {
        if (!IsKeyedHash(hash)) return null;
        string k = Inert(kind, LABEL), key = Inert(keyId, LABEL);
        if (k.Length == 0 || key.Length == 0) return null;
        return new AvadEvent().Put("kind", k).Put("hash", hash).Put("hash_key_id", key);
    }

    /// <summary>Where a canary was planted, exported as the spec's optional <c>decoy.placement</c> (§4.1) on a canary
    /// event that names one; any other value is dropped. The same closed list as <see cref="DecoyGuard.CANARY_LOCATIONS"/>
    /// (a test keeps them equal).</summary>
    public static readonly IReadOnlyList<string> PLACEMENTS = Array.AsReadOnly(new[]
    {
        "env_file", "client_bundle", "html_comment", "api_response", "db_row", "log_line", "config_repo", "ci_secret",
    });

    private static AvadEvent decoy(string kind, string id) => new AvadEvent().Put("kind", kind).Put("id", id);

    /// <summary>(signal, class, decoy block or null) for one event, as avad.js avadSignal</summary>
    /// <summary>the closed section 6 response list (AVAD 0.2)</summary>
    public static readonly string[] RESPONSES = { "session_kill", "key_rotate", "component_isolate", "identity_quarantine", "serve_decoys", "path_slam", "request_refuse", "source_refuse" };

    internal static (string signal, string cls, AvadEvent decoy) Signal(string type, string action, string @ref, string decoyKind, bool hasReason)
    {
        string t = type ?? "";
        switch (t)
        {
            case "decoy_hit":
            {
                string id = Inert(@ref ?? "", LABEL);
                if (id.Length == 0) id = "unknown";
                if (decoyKind == "route") return ("decoy.route_touched", "near_certain", decoy("route", id));
                if (decoyKind == "canary") return ("decoy.canary_used", "near_certain", decoy("canary", id));
                if (decoyKind == "honey") return ("decoy.honey_read", "near_certain", decoy("honey", id));
                return ("x-xtarwall.decoy_touched", "near_certain", decoy("unknown", id));
            }
            case "rule_match": return ("rule.signature_match", "context", null);
            case "response_tripwire":
                // a planted marker seen in an outgoing response; a response that could not be scanned is a warning only
                if ((action == "observed" || action == "blocked") && !hasReason)
                    return ("decoy.marker_in_response", "near_certain", decoy("marker", "response-tripwire"));
                return ("x-xtarwall.response_unscanned", "context", null);
            case "slam_blocked": return ("x-xtarwall.slam_blocked", "context", null);
            case "identity_denied": return ("x-xtarwall.identity_denied", "context", null);
            case "response":
            {
                // an action the guard started (AVAD 0.2 section 6, level 2/3): response.<action>, class response; an action
                // outside the closed section 6 list goes out as x-xtarwall.response_<name> (context), never as a spec response
                if (action != null && Array.IndexOf(RESPONSES, action) >= 0) return ("response." + action, "response", null);
                var b = new StringBuilder();
                foreach (char c in Inert(action ?? "", LABEL)) if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') b.Append(c);
                return ("x-xtarwall.response_" + (b.Length == 0 ? "unknown" : b.ToString()), "context", null);
            }
            default:
            {
                string inert = Inert(t, LABEL);
                var b = new StringBuilder();
                foreach (char c in inert) if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') b.Append(c);
                return ("x-xtarwall." + (b.Length == 0 ? "unknown" : b.ToString()), "context", null);
            }
        }
    }

    /// <summary>RFC 3339 UTC with milliseconds (the one shape every port writes); NaN, infinite or out of range = now</summary>
    public static string Time(double ms)
    {
        long t = double.IsFinite(ms) && ms >= -62135596800000d && ms <= 253402300799999d ? (long)ms : DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        return DateTimeOffset.FromUnixTimeMilliseconds(t).UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture);
    }

    /// <summary>the path with no query string, fragment or path parameter (each segment cut at its first ';' or '%3B',
    /// any case), inert and capped; "/" when nothing is left (avad.js avadPath)</summary>
    public static string Path(string p)
    {
        string s = "";
        if (p != null)
        {
            int q = p.Length;
            for (int i = 0; i < p.Length; i++)
            {
                if (p[i] == '?' || p[i] == '#') { q = i; break; }
            }
            var b = new StringBuilder(q);
            bool cut = false;
            for (int i = 0; i < q; i++)
            {
                char c = p[i];
                if (c == '/') { cut = false; b.Append(c); continue; }
                if (cut) continue;
                if (c == ';' || (c == '%' && i + 2 < q && p[i + 1] == '3' && (p[i + 2] == 'b' || p[i + 2] == 'B'))) { cut = true; continue; }
                b.Append(c);
            }
            s = b.ToString();
        }
        string o = Inert(s, 512);
        return o.Length == 0 ? "/" : o;
    }

    private static bool isUuid(string s)
    {
        if (s == null || s.Length != 36) return false;
        for (int i = 0; i < 36; i++)
        {
            char c = s[i];
            bool dash = i == 8 || i == 13 || i == 18 || i == 23;
            if (dash ? c != '-' : !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) return false;
        }
        return true;
    }

    /// <summary>One guard event to one AVAD 0.2 event. <paramref name="id"/>: the event id to use (a UUID; anything else,
    /// or null, gets a random one). The identity is the one <see cref="Options.EventIdentity"/> attached to the event, if
    /// any.</summary>
    public static AvadEvent ToAvad(Event ev, string id = null)
    {
        var m = new Dictionary<string, object>(StringComparer.Ordinal);
        if (ev != null)
        {
            m["type"] = ev.Type;
            m["action"] = ev.Action;
            m["ref"] = ev.rf;
            if (ev.DecoyKind.Length != 0) m["decoyKind"] = ev.DecoyKind;
            m["method"] = ev.Method;
            m["path"] = ev.Path;
            if (ev.ReportPath.Length != 0) m["reportPath"] = ev.ReportPath;
            if (ev.DecoyLocation.Length != 0) m["decoyLocation"] = ev.DecoyLocation;
            if (ev.ipRaw != null) m["ip"] = ev.ipRaw;
            if (ev.hasAsn) m["asn"] = (double)ev.Asn;
            if (ev.Expires is double ex && !double.IsNaN(ex) && !double.IsInfinity(ex)) m["expires"] = ex;
            m["country"] = ev.Country;
            m["userAgent"] = ev.UserAgent;
            m["timestamp"] = ev.Timestamp;
            if (ev.Reason.Length != 0) m["reason"] = ev.Reason;
            if (ev.Identity != null) m["identity"] = ev.Identity;
        }
        return Map(k => m.TryGetValue(k, out object v) ? v : null, id, false, null);
    }

    private static string str(object v) => v as string;

    private static AvadEvent identityOf(object v)
    {
        if (v is AvadIdentity a) return IdentityBlock(a.Kind, a.Hash, a.HashKeyId);
        if (v is Js.JsObject o) return IdentityBlock(str(o.get("kind")), str(o.get("hash")), str(o.get("hash_key_id")));
        if (v is IReadOnlyDictionary<string, object> d)
            return IdentityBlock(d.TryGetValue("kind", out var k) ? str(k) : null, d.TryGetValue("hash", out var h) ? str(h) : null,
                d.TryGetValue("hash_key_id", out var i) ? str(i) : null);
        return null;
    }

    /// <summary>a JS-shaped event read through <paramref name="get"/> (string / double / identity values; null or Js.NULL =
    /// absent), as conformance/avad-cases.json carries it. <paramref name="optsHasIdentity"/>: the caller passed
    /// opts.identity (it then wins over the event's, even when null).</summary>
    internal static AvadEvent Map(Func<string, object> get, string optId, bool optsHasIdentity, object optIdentity)
    {
        object G(string k)
        {
            object v = get(k);
            return v == Js.NULL ? null : v;
        }
        object r = G("ref");
        string refStr = r == null ? "" : r is string rs ? rs : r is double rd ? Js.jsNumber(rd) : Convert.ToString(r, CultureInfo.InvariantCulture);
        var sig = Signal(str(G("type")), str(G("action")), refStr, str(G("decoyKind")), G("reason") != null);
        var o = new AvadEvent();
        o.Put("spec", SPEC);
        o.Put("id", isUuid(optId) ? optId.ToLowerInvariant() : Guid.NewGuid().ToString("D"));
        o.Put("time", Time(G("timestamp") is double ts ? ts : double.NaN));
        o.Put("signal", sig.signal);
        o.Put("class", sig.cls);
        AvadEvent ib = identityOf(optsHasIdentity ? (optIdentity == Js.NULL ? null : optIdentity) : G("identity"));
        if (ib != null) o.Put("identity", ib);
        if (sig.decoy != null)
        {
            // decoy.placement only for a canary whose location is a string on the closed list; absent otherwise (never null)
            if (sig.decoy["kind"] as string == "canary" && str(G("decoyKind")) == "canary" && G("decoyLocation") is string loc)
            {
                foreach (string pl in PLACEMENTS)
                {
                    if (string.Equals(pl, loc, StringComparison.Ordinal)) { sig.decoy.Put("placement", pl); break; }
                }
            }
            o.Put("decoy", sig.decoy);
        }
        if (sig.cls == "response")
        {
            // action.taken + action.mode (section 4.1, required for class response); the guard acts on its own ("auto");
            // action.expires (optional) when the action has a time limit
            var act = new AvadEvent();
            act.Put("taken", G("action") is string taken ? taken : null);
            act.Put("mode", "auto");
            if (G("expires") is double x && !double.IsNaN(x) && !double.IsInfinity(x)) act.Put("expires", Time(x));
            o.Put("action", act);
        }
        string method = Inert(str(G("method")), 16);
        var mb = new StringBuilder(method.Length);
        foreach (char c in method) mb.Append(c >= 'a' && c <= 'z' ? (char)(c - 32) : c); // ASCII only: every port agrees
        var http = new AvadEvent();
        if (mb.Length > 0) http.Put("method", mb.ToString());
        string rp = str(G("reportPath"));
        http.Put("path", Path(rp ?? str(G("path")))); // the raw-cut path wins (no path parameter)
        o.Put("http", http);
        var source = new AvadEvent();
        string ip = Inert(str(G("ip")), 64);
        if (ip.Length != 0) source.Put("ip", ip);
        if (G("asn") is double a && double.IsFinite(a) && a == Math.Floor(a) && a >= 0 && a <= 9007199254740991d) source.Put("asn", (long)a);
        string country = Inert(str(G("country")), 8);
        if (country.Length != 0) source.Put("country", country);
        string ua = Inert(str(G("userAgent")), 256);
        if (ua.Length != 0) source.Put("user_agent", ua);
        if (source.Count != 0) o.Put("source", source);
        return o;
    }
}
