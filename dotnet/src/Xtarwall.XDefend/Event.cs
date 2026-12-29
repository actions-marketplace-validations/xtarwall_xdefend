#nullable disable
using System;
using System.Collections.Generic;
using System.Text;

namespace Xtarwall.XDefend;

/// <summary>
/// One security-relevant event the guard hands an <see cref="Options.OnEvent"/> sink (and the input to every
/// <see cref="Feeds"/> formatter). It carries exactly the PII-light fields the JavaScript, Go, Python and JVM guards
/// expose: never a request body and never a query string. The empty string / 0 stand in for the JavaScript
/// <c>null</c>/<c>undefined</c>.
/// <list type="bullet">
/// <item><see cref="Type"/>: "rule_match", "decoy_hit", "slam_blocked" or "identity_denied" (this guard, like the Go and
/// JVM ones, never emits "slam_blocked" itself; the formatters still shape one, so a shared pipeline reads every kind the
/// same way).</item>
/// <item><see cref="Action"/>: "observed" (observe mode) or "blocked" (block mode).</item>
/// <item><see cref="RuleId"/>: the matched rule id (a rule_match); "" otherwise.</item>
/// <item><see cref="Ref"/>: the decoy id (a decoy_hit) or the slam id (a slam_blocked); "" otherwise.</item>
/// <item><see cref="Method"/>, <see cref="Path"/>: the request method and path; the path carries no query string.</item>
/// <item><see cref="Ip"/>, <see cref="Asn"/>, <see cref="Country"/>, <see cref="UserAgent"/>: the PII-light source
/// fields; "" / 0 when unknown (ASN 0 is read as absent). ASN and country are source enrichment you add to
/// <see cref="Info"/> (<see cref="Info.Asn"/>, <see cref="Info.Country"/>).</item>
/// <item><see cref="Timestamp"/>: milliseconds since the epoch, from the guard's own clock.</item>
/// </list>
/// Every string is well-formed UTF-16 (a lone surrogate becomes U+FFFD), so any JSON encoder can serialise every
/// formatter's output. The event is immutable; an OnEvent sink is called on request threads and may be called
/// concurrently.
/// <para>
/// A null rule id, ref or ip reads as "" here, but the formatters keep the JavaScript <c>null</c> / <c>""</c> distinction
/// (as feeds.js's <c>??</c> does), so a hand-built event formats byte-for-byte like the JS oracle.
/// </para>
/// </summary>
public sealed class Event
{
    // null = absent (JS null/undefined); kept apart from "" for the formatters' ?? semantics
    internal readonly string rid, rf, ipRaw;
    // whether asn is present: feeds.js reads Number.isFinite(asn), so an explicit 0 counts. The public constructor reads
    // 0 as absent (every guard-built event); the internal int? constructor keeps a non-null 0 (replaying a JS event).
    internal readonly bool hasAsn;

    /// <summary>An event (null strings read as ""). Build one yourself to feed the <see cref="Feeds"/> formatters.</summary>
    public Event(string type, string action, string ruleId, string @ref, string method, string path,
                 string ip, int asn, string country, string userAgent, double timestamp)
    {
        Type = WellFormed(type);
        Action = WellFormed(action);
        rid = ruleId == null ? null : WellFormed(ruleId);
        rf = @ref == null ? null : WellFormed(@ref);
        ipRaw = ip == null ? null : WellFormed(ip);
        RuleId = rid ?? "";
        Ref = rf ?? "";
        Method = WellFormed(method);
        Path = WellFormed(path);
        Ip = WellFormed(ip);
        Asn = asn;
        Country = WellFormed(country);
        UserAgent = WellFormed(userAgent);
        Timestamp = timestamp;
        hasAsn = asn != 0;
    }

    /// <summary>An event with JS null semantics for asn too: null is absent, 0 is present (as feeds.js reads it).</summary>
    internal Event(string type, string action, string ruleId, string @ref, string method, string path,
                   string ip, int? asn, string country, string userAgent, double timestamp)
        : this(type, action, ruleId, @ref, method, path, ip, asn ?? 0, country, userAgent, timestamp)
    {
        hasAsn = asn != null;
    }

    /// <summary>why a response_tripwire "not_scannable" event's body was not (fully) scanned: "encoding", "charset",
    /// "partial", "offload" (X-Accel-Redirect / X-Sendfile / X-LiteSpeed-Location / X-Lighttpd-Send-File) or "upgrade";
    /// "" on every other event (as JS leaves <c>reason</c> out)</summary>
    public string Reason { get; private set; } = "";

    /// <summary>sets <see cref="Reason"/> on a guard-built event before it is emitted (null = absent)</summary>
    internal Event Because(string reason)
    {
        Reason = reason == null ? "" : WellFormed(reason);
        return this;
    }

    /// <summary>the decoy kind of a <c>decoy_hit</c>: "route", "canary" or "honey"; "" otherwise (AVAD 0.2 level 1)</summary>
    public string DecoyKind { get; private set; } = "";

    /// <summary>the path cut from the RAW request target (query, fragment and every path parameter such as
    /// <c>;jsessionid=</c> or <c>%3Btoken=</c> removed per raw segment before decoding) when the target carries a path
    /// parameter; "" otherwise. <see cref="Avad.ToAvad"/> exports it instead of <see cref="Path"/>, which keeps the decoded
    /// parameter as before.</summary>
    public string ReportPath { get; private set; } = "";

    /// <summary>the keyed identity <see cref="Options.EventIdentity"/> returned for this request, or null (off, absent, or
    /// not a well-formed keyed hash); never on a <c>response_tripwire</c> event</summary>
    public AvadIdentity Identity { get; private set; }

    /// <summary>a canary <c>decoy_hit</c> configured with a location: where it was planted (one of
    /// <see cref="DecoyGuard.CANARY_LOCATIONS"/>; JSON name decoyLocation); "" otherwise. <see cref="Avad.ToAvad"/> exports
    /// it as <c>decoy.placement</c>.</summary>
    public string DecoyLocation { get; private set; } = "";

    /// <summary>a canary <c>decoy_hit</c>: the header that presented the canary, ASCII lower-case (client.js presented();
    /// <see cref="DecoyGuard.Hit.Header"/>); "" otherwise. The decoy reporter sends it as <c>request.presentedHeader</c>.</summary>
    public string PresentedHeader { get; private set; } = "";

    /// <summary>a canary <c>decoy_hit</c>: how the canary was presented, "bearer" | "token" | "basic" | "plain"; "" otherwise.
    /// The decoy reporter sends it as <c>request.presentedScheme</c>.</summary>
    public string PresentedScheme { get; private set; } = "";

    /// <summary>a <c>decoy_hit</c> (route, canary or honey record): the request's Sec-Fetch-Site, trimmed, ASCII lower-case and
    /// only "cross-site" | "same-site" | "same-origin" | "none" (JVM withRequestMeta); "" otherwise. The decoy reporter sends
    /// it as <c>request.fetchSite</c>; never exported to feeds or AVAD.</summary>
    public string FetchSite { get; private set; } = "";

    /// <summary>a <c>decoy_hit</c>: the request's Sec-Fetch-Mode, trimmed, ASCII lower-case and only "cors" | "navigate" |
    /// "no-cors" | "same-origin" | "websocket"; "" otherwise. The decoy reporter sends it as <c>request.fetchMode</c>.</summary>
    public string FetchMode { get; private set; } = "";

    private static readonly HashSet<string> FETCH_SITES = new HashSet<string>(StringComparer.Ordinal) { "cross-site", "same-site", "same-origin", "none" };
    private static readonly HashSet<string> FETCH_MODES = new HashSet<string>(StringComparer.Ordinal) { "cors", "navigate", "no-cors", "same-origin", "websocket" };

    /// <summary>sets the request's Fetch-Metadata from its raw Sec-Fetch-Site / Sec-Fetch-Mode (allowlisted: only a known
    /// value reaches the event, so an OnEvent sink never sees free text) on a guard-built decoy_hit before it is emitted</summary>
    internal Event WithFetchMeta(string site, string mode)
    {
        string s = site == null ? "" : DecoyGuard.AsciiLower(Js.jsTrim(site)), m = mode == null ? "" : DecoyGuard.AsciiLower(Js.jsTrim(mode));
        FetchSite = FETCH_SITES.Contains(s) ? s : "";
        FetchMode = FETCH_MODES.Contains(m) ? m : "";
        return this;
    }

    /// <summary>sets the canary's presenting header and scheme on a guard-built event before it is emitted</summary>
    internal Event WithPresented(string header, string scheme)
    {
        PresentedHeader = header == null ? "" : WellFormed(header);
        PresentedScheme = scheme == null ? "" : WellFormed(scheme);
        return this;
    }

    /// <summary>sets the canary location on a guard-built event before it is emitted</summary>
    internal Event WithDecoyLocation(string location)
    {
        DecoyLocation = location ?? "";
        return this;
    }

    /// <summary>a <c>response</c> event's expiry (ms since the epoch: when an identity_quarantine comes off the list), or
    /// null when it has none</summary>
    public double? Expires { get; private set; }

    /// <summary>sets a response event's expiry (null = none) and the verified keyed identity it acted on (or null), before it is emitted</summary>
    internal Event WithResponse(double? expires, AvadIdentity identity)
    {
        Expires = expires;
        Identity = identity;
        return this;
    }

    /// <summary>sets the AVAD fields on a guard-built event before it is emitted</summary>
    internal Event WithAvad(string decoyKind, string reportPath, AvadIdentity identity)
    {
        DecoyKind = decoyKind ?? "";
        ReportPath = reportPath == null ? "" : WellFormed(reportPath);
        Identity = identity;
        return this;
    }

    /// <summary>"rule_match", "decoy_hit", "slam_blocked", "identity_denied" or "response_tripwire"</summary>
    public string Type { get; }

    /// <summary>"observed" or "blocked"</summary>
    public string Action { get; }

    /// <summary>the matched rule id (rule_match); "" otherwise</summary>
    public string RuleId { get; }

    /// <summary>the decoy id (decoy_hit) or the slam id (slam_blocked); "" otherwise</summary>
    public string Ref { get; }

    /// <summary>the request method</summary>
    public string Method { get; }

    /// <summary>the request path, no query string</summary>
    public string Path { get; }

    /// <summary>the source IP ("" when unknown)</summary>
    public string Ip { get; }

    /// <summary>the source autonomous-system number (0 = absent)</summary>
    public int Asn { get; }

    /// <summary>the source country code ("" when unknown)</summary>
    public string Country { get; }

    /// <summary>the User-Agent, at most 512 characters ("" when absent)</summary>
    public string UserAgent { get; }

    /// <summary>milliseconds since the epoch, from the guard's own clock</summary>
    public double Timestamp { get; private set; }

    /// <summary>stamps a response event built on the request thread when its contain hook returned, before it is emitted</summary>
    internal Event WithTimestamp(double timestamp)
    {
        Timestamp = timestamp;
        return this;
    }

    /// <inheritdoc/>
    public override string ToString()
    {
        return "Event{" + Type + "/" + Action + (RuleId.Length == 0 ? "" : " rule=" + RuleId)
            + (Ref.Length == 0 ? "" : " ref=" + Ref) + " " + Method + " " + Path + "}";
    }

    /// <summary>s with every lone surrogate replaced by U+FFFD (null = ""), so a JSON encoder never meets invalid UTF-16</summary>
    internal static string WellFormed(string s)
    {
        if (s == null) return "";
        StringBuilder b = null;
        int n = s.Length;
        for (int i = 0; i < n; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < n && char.IsLowSurrogate(s[i + 1]))
            {
                b?.Append(c).Append(s[i + 1]);
                i++;
                continue;
            }
            if (char.IsSurrogate(c))
            {
                b ??= new StringBuilder(n).Append(s, 0, i);
                b.Append('�');
                continue;
            }
            b?.Append(c);
        }
        return b == null ? s : b.ToString();
    }

    /// <summary>the first n UTF-16 units of s, never ending on the high half of a surrogate pair</summary>
    internal static string Cut(string s, int n)
    {
        if (s == null) return "";
        if (s.Length <= n) return s;
        int k = n;
        if (k > 0 && char.IsHighSurrogate(s[k - 1])) k--;
        return s.Substring(0, k);
    }
}
