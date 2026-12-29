#nullable disable
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;

namespace Xtarwall.XDefend;

/// <summary>
/// PURE feed formatters that map one guard <see cref="Event"/> into the shapes a SIEM / SOAR / identity provider reads:
/// OCSF 1.10.0 (Detection Finding), ECS (Elastic Common Schema) and a flat Sentinel-style row. Ported from feeds.js (and
/// the Go, Python and JVM ports), byte-for-byte on the keys, the key order and the severity mapping. No dependencies, NO
/// network code, no I/O: these methods only shape a value. Each result is an insertion-ordered
/// <see cref="Dictionary{TKey, TValue}"/> of strings, numbers, bools, nested dictionaries and lists, ready for
/// <c>System.Text.Json.JsonSerializer.Serialize</c>. Shipping it anywhere is your app's own job, done with your own
/// client, outside the guard.
/// <para>
/// XDefend never calls a finding "proven": an observed rule match is Low, a block is Medium, a decoy or slam hit is High.
/// </para>
/// </summary>
public static class Feeds
{
    /// <summary>Stamps the tool identity on a formatter's output; a null field keeps the default (as feeds.js's <c>??</c>).</summary>
    public sealed class FeedProduct
    {
        /// <summary>the product name (default "XDefend")</summary>
        public string Name { get; set; }

        /// <summary>the vendor name (default "Xtarwall")</summary>
        public string Vendor { get; set; }

        /// <summary>the product URL (default the repo URL)</summary>
        public string Url { get; set; }

        /// <summary>the product version (default none)</summary>
        public string Version { get; set; }
    }

    /// <summary>Tunes a formatter: a product override, a product version and a repo id (OCSF resources / unmapped).</summary>
    public sealed class FeedOptions
    {
        /// <summary>overrides the tool identity</summary>
        public FeedProduct Product { get; set; }

        /// <summary>the product version (its own field, so the common case sets only this)</summary>
        public string ProductVersion { get; set; }

        /// <summary>your app or repo id, carried in OCSF resources[].uid and unmapped.repo</summary>
        public string RepoId { get; set; }

        internal FeedProduct resolved()
        {
            FeedProduct src = Product ?? new FeedProduct();
            return new FeedProduct
            {
                Name = src.Name ?? "XDefend",
                Vendor = src.Vendor ?? "Xtarwall",
                Url = src.Url ?? "https://github.com/xtarwall/xdefend",
                Version = ProductVersion ?? src.Version,
            };
        }
    }

    private static readonly FeedOptions DEFAULT_OPTS = new FeedOptions();

    private static bool nz(string s) => !string.IsNullOrEmpty(s);

    private static int ocsfSevId(string sev) => sev switch { "info" => 1, "low" => 2, "medium" => 3, "high" => 4, _ => 5 };

    private static string ocsfSevName(string sev) =>
        sev switch { "info" => "Informational", "low" => "Low", "medium" => "Medium", "high" => "High", _ => "Critical" };

    // XWatch's Sentinel severity mapping, reused verbatim so the two tools' rows line up.
    private static string sentinelSev(string sev) =>
        sev switch { "critical" => "High", "high" => "High", "medium" => "Medium", "low" => "Low", _ => "Informational" };

    /// <summary>
    /// The severity level for an event ("low", "medium" or "high"): a block is weightier than an observe; a decoy touch or
    /// a slam is highest. Never above Low for an observe-mode rule match.
    /// </summary>
    public static string FeedSeverity(Event ev)
    {
        // a response is an action the guard took after a near-certain trigger (its hook succeeded): High, an alert
        if (ev.Type == "response") return "high";
        if (ev.Type == "decoy_hit" || ev.Type == "slam_blocked") return "high";
        // a response tripwire: a refused leak is high, a recorded one medium, an unscannable body info (feeds.js)
        if (ev.Type == "response_tripwire") return ev.Action == "not_scannable" ? "info" : ev.Action == "blocked" ? "high" : "medium";
        if (ev.Action == "blocked") return "medium";
        return "low";
    }

    /// <summary>A short, body-free sentence describing the event (the OCSF/ECS message and the Sentinel row's Message).</summary>
    public static string DescribeFeedEvent(Event ev)
    {
        string where = (ev.Method.Length == 0 ? "?" : ev.Method) + " " + (ev.Path.Length == 0 ? "/" : ev.Path);
        if (ev.Type == "response")
        {
            string act = ResponseAction(ev);
            double? x = ResponseExpires(ev);
            string text = RESPONSE_TEXT.TryGetValue(act, out string rtext) ? ": " + rtext : "";
            return "Took response action " + act + text + (x != null ? " until " + iso(x.Value) : "") + " (" + where + ").";
        }
        if (ev.Type == "decoy_hit") return "Blocked a request that touched decoy " + (ev.rf ?? "?") + " (" + where + ").";
        if (ev.Type == "slam_blocked")
        {
            string r = ev.RuleId.Length == 0 ? "" : " (rule " + ev.RuleId + ")";
            return "Blocked a request to a path Xtarwall proved for your organisation" + r + " (" + where + ").";
        }
        if (ev.Type == "response_tripwire")
        {
            if (ev.Action == "not_scannable")
            {
                if (ev.Reason == "charset") return "Delivered an outgoing response in a charset the guard cannot decode; only its UTF-8 reading was checked (" + where + ").";
                if (ev.Reason == "partial") return "Delivered a partial (206) outgoing response; only the part sent was checked, a marker split across ranges is not seen (" + where + ").";
                if (ev.Reason == "offload") return "Delivered an outgoing response that hands a file to the front server (X-Accel-Redirect / X-Sendfile); that file was not scanned, only the body the app wrote (" + where + ").";
                if (ev.Reason == "upgrade") return "Delivered an upgraded or hijacked connection; what it carries goes straight to the socket and is not scanned (" + where + ").";
                if (ev.Reason == "encoding") return "Delivered a compressed (Content-Encoding) outgoing response unscanned; mount the compression outside the guard so it compresses after the scan (" + where + ").";
                if (ev.Reason == "unscanned") return "Delivered an outgoing response the tripwire never saw (the guard was called without the response, or the body left before its head); it was not scanned (" + where + ").";
                if (ev.Reason == "async") return "Delivered an asynchronous outgoing response that could not be held to the end, so it could not be refused; it was not fully scanned before it left (" + where + ").";
                if (ev.Reason == "file") return "Delivered an outgoing response the server sent as a file (pathsend / zero-copy send); that file was not scanned (" + where + ").";
                if (ev.Reason == "stream") return "Delivered a streamed outgoing response the guard could not hold or read (a streaming or non-seekable body, or an unreadable file); it was not scanned (" + where + ").";
                if (ev.Reason == "buffer") return "Delivered an outgoing response whose output buffer the app removed, or that ran without output buffering; what it wrote past that point was not scanned (" + where + ").";
                return "Could not scan an outgoing response (it was compressed, or a stream that did not close in time); delivered unscanned \u2014 check the guard's mounting (" + where + ").";
            }
            return (ev.Action == "blocked" ? "Refused an outgoing response carrying" : "Recorded an outgoing response carrying") + " " + (ev.rf ?? "?") + " planted marker(s) (" + where + ").";
        }
        bool blocked = ev.Action == "blocked";
        return (blocked ? "Blocked a request matching" : "Recorded a match for") + " rule " + (ev.rid ?? "?")
            + " (" + where + ", " + (blocked ? "block" : "observe") + " mode).";
    }

    private static double ms(Event ev)
    {
        double t = ev.Timestamp;
        return double.IsNaN(t) || double.IsInfinity(t) ? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() : t;
    }

    // response events (type "response"): the action the guard took, its expiry and the keyed identity hash it acted on
    private static readonly Dictionary<string, string> RESPONSE_TEXT = new Dictionary<string, string>(StringComparer.Ordinal)
    {
        ["session_kill"] = "ended the session", ["key_rotate"] = "rotated the exposed key",
        ["component_isolate"] = "isolated the component", ["identity_quarantine"] = "quarantined the identity",
    };

    internal static string ResponseAction(Event ev)
    {
        var b = new StringBuilder();
        foreach (char c in ev.Action ?? "")
        {
            if (b.Length >= 64) break;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.' || c == ':' || c == '-') b.Append(c);
        }
        return b.Length == 0 ? "?" : b.ToString();
    }

    /// <summary>an expiry in years 1970-9999 (0 .. 253402300799999 ms): the plain ISO form every port writes the same; else null</summary>
    internal static double? ResponseExpires(Event ev)
    {
        if (!(ev.Expires is double x) || double.IsNaN(x) || double.IsInfinity(x) || x < 0 || x > 253402300799999.0) return null;
        return x;
    }

    internal static Dictionary<string, object> ResponseIdentity(Event ev)
    {
        AvadIdentity i = ev.Identity;
        if (i == null || !IdentityList.IsIdentityToken(i.Hash)) return null;
        var m = new Dictionary<string, object>();
        if (i.Kind != null) m["kind"] = i.Kind;
        m["hash"] = i.Hash;
        if (i.HashKeyId != null) m["hash_key_id"] = i.HashKeyId;
        return m;
    }

    private static string iso(double ms)
    {
        long t = (long)ms; // TimeClip: toward zero
        if (t < -62135596800000L || t > 253402300799999L) t = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        return DateTimeOffset.FromUnixTimeMilliseconds(t).UtcDateTime.ToString("yyyy'-'MM'-'dd'T'HH':'mm':'ss'.'fff'Z'", CultureInfo.InvariantCulture);
    }

    /// <summary>a stable id for one event (no crypto): the kind, the rule/decoy reference, the source and the time</summary>
    private static string eventUid(Event ev)
    {
        return ev.Type + ":" + (ev.rid ?? ev.rf ?? "-") + ":" + (ev.ipRaw ?? "-") + ":"
            + ((long)ms(ev)).ToString(CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// OCSF Detection Finding (class_uid 2004, category 2 "Findings", activity 1 "Create"), schema 1.10.0, matched to the
    /// envelope @xtarwall/xwatch writes. The request source and path ride along as an OCSF Evidence Artifact whose url is
    /// always present.
    /// </summary>
    public static Dictionary<string, object> ToOcsf(Event ev, FeedOptions opts = null)
    {
        opts ??= DEFAULT_OPTS;
        string sev = FeedSeverity(ev);
        FeedProduct pr = opts.resolved();
        double t = ms(ev);
        string uid = eventUid(ev);
        string desc = DescribeFeedEvent(ev);

        var productMeta = new Dictionary<string, object> { ["name"] = pr.Name, ["vendor_name"] = pr.Vendor, ["url_string"] = pr.Url };
        if (nz(pr.Version)) productMeta["version"] = pr.Version;

        var types = new List<object> { ev.Type };
        if (ev.RuleId.Length != 0) types.Add(ev.RuleId);

        var evidence = new Dictionary<string, object> { ["url"] = one("path", ev.Path) };
        if (ev.Ip.Length != 0 || ev.hasAsn || ev.Country.Length != 0)
        {
            var src = new Dictionary<string, object>();
            if (ev.Ip.Length != 0) src["ip"] = ev.Ip;
            if (ev.hasAsn) src["autonomous_system"] = one("number", ev.Asn);
            if (ev.Country.Length != 0) src["location"] = one("country", ev.Country);
            evidence["src_endpoint"] = src;
        }
        var httpReq = new Dictionary<string, object> { ["http_method"] = ev.Method, ["url"] = one("path", ev.Path) };
        if (ev.UserAgent.Length != 0) httpReq["user_agent"] = ev.UserAgent;
        evidence["http_request"] = httpReq;

        var metadata = new Dictionary<string, object>
        {
            ["version"] = "1.10.0", ["product"] = productMeta, ["uid"] = uid, ["labels"] = new List<object> { ev.Type, ev.Action },
        };
        var analytic = new Dictionary<string, object>
        {
            ["name"] = ev.rid ?? ev.rf ?? ev.Type, ["type_id"] = 1, ["type"] = "Rule", ["uid"] = ev.Type + "/" + (ev.rid ?? ev.rf ?? "-"),
        };
        var findingInfo = new Dictionary<string, object>
        {
            ["uid"] = uid, ["title"] = desc, ["desc"] = desc, ["types"] = types, ["analytic"] = analytic,
        };
        string resourceName = ev.Path.Length == 0 ? "app" : ev.Path;
        var resource = new Dictionary<string, object>
        {
            ["name"] = resourceName, ["uid"] = (opts.RepoId ?? pr.Name) + ":" + resourceName, ["type"] = "application",
        };
        var unmapped = new Dictionary<string, object> { ["type"] = ev.Type, ["action"] = ev.Action };
        if (ev.Ref.Length != 0) unmapped["ref"] = ev.Ref;
        if (nz(opts.RepoId)) unmapped["repo"] = opts.RepoId;
        if (ev.Type == "response" && ResponseExpires(ev) != null) unmapped["expires"] = ResponseExpires(ev).Value;
        if (ev.Type == "response" && ResponseIdentity(ev) != null) unmapped["identity"] = ResponseIdentity(ev);

        return new Dictionary<string, object>
        {
            ["activity_id"] = 1,
            ["activity_name"] = "Create",
            ["category_uid"] = 2,
            ["category_name"] = "Findings",
            ["class_uid"] = 2004,
            ["class_name"] = "Detection Finding",
            ["type_uid"] = 200401,
            ["type_name"] = "Detection Finding: Create",
            ["time"] = t,
            ["severity_id"] = ocsfSevId(sev),
            ["severity"] = ocsfSevName(sev),
            ["status_id"] = 1,
            ["status"] = "New",
            ["is_alert"] = ev.Action == "blocked" || ev.Type == "response",
            ["message"] = desc,
            ["metadata"] = metadata,
            ["finding_info"] = findingInfo,
            ["evidences"] = new List<object> { evidence },
            ["resources"] = new List<object> { resource },
            ["unmapped"] = unmapped,
        };
    }

    /// <summary>
    /// An Elastic Common Schema document: an observer=waf alert/event with source, http, url and user_agent fields. A
    /// block is event.kind "alert", outcome "success", type "denied"; an observe is "event", "unknown", "allowed".
    /// </summary>
    public static Dictionary<string, object> ToEcs(Event ev, FeedOptions opts = null)
    {
        opts ??= DEFAULT_OPTS;
        string sev = FeedSeverity(ev);
        FeedProduct pr = opts.resolved();
        bool isAlert = ev.Action == "blocked" || ev.Type == "response";
        var @event = new Dictionary<string, object>
        {
            ["kind"] = isAlert ? "alert" : "event",
            ["category"] = new List<object> { "intrusion_detection" },
            ["type"] = new List<object> { isAlert ? "denied" : "allowed" },
            ["action"] = ev.Type,
            ["outcome"] = isAlert ? "success" : "unknown",
            ["provider"] = "xdefend",
            ["module"] = "xdefend",
            ["dataset"] = "xdefend.guard",
            ["severity"] = ocsfSevId(sev),
        };
        var @out = new Dictionary<string, object> { ["@timestamp"] = iso(ms(ev)), ["message"] = DescribeFeedEvent(ev), ["event"] = @event };
        if (ev.RuleId.Length != 0 || ev.Ref.Length != 0)
        {
            var rule = new Dictionary<string, object>();
            if (ev.RuleId.Length != 0) { rule["id"] = ev.RuleId; rule["name"] = ev.RuleId; }
            if (ev.Ref.Length != 0) rule["uuid"] = ev.Ref;
            rule["ruleset"] = "xdefend";
            @out["rule"] = rule;
        }
        var source = new Dictionary<string, object>();
        if (ev.Ip.Length != 0) source["ip"] = ev.Ip;
        if (ev.hasAsn) source["as"] = one("number", ev.Asn);
        if (ev.Country.Length != 0) source["geo"] = one("country_iso_code", ev.Country);
        @out["source"] = source;
        @out["http"] = one("request", one("method", ev.Method));
        @out["url"] = one("path", ev.Path);
        if (ev.UserAgent.Length != 0) @out["user_agent"] = one("original", ev.UserAgent);
        var observer = new Dictionary<string, object> { ["vendor"] = pr.Vendor, ["product"] = pr.Name, ["type"] = "waf" };
        if (nz(pr.Version)) observer["version"] = pr.Version;
        @out["observer"] = observer;
        @out["tags"] = new List<object> { ev.Type, ev.Action };
        // a response's expiry and the keyed identity hash it acted on, in XDefend's own ECS field set
        if (ev.Type == "response")
        {
            var r = new Dictionary<string, object> { ["action"] = ResponseAction(ev) };
            if (ResponseExpires(ev) != null) r["expires"] = iso(ResponseExpires(ev).Value);
            if (ResponseIdentity(ev) != null) r["identity"] = ResponseIdentity(ev);
            @out["xdefend"] = one("response", r);
        }
        return @out;
    }

    /// <summary>The columns a Sentinel-style flat row carries, in a stable order (add, never rename).</summary>
    public static readonly IReadOnlyList<string> SiemColumns = new ReadOnlyCollection<string>(new[]
    {
        "TimeGenerated", "Tool", "ToolVersion", "Type", "Action", "RuleId", "Ref",
        "Severity", "Method", "Path", "SourceIp", "Asn", "Country", "UserAgent", "Message",
    });

    /// <summary>
    /// A flat, generic SIEM / webhook row: the keys are <see cref="SiemColumns"/>; an absent field is "" (an absent ASN
    /// too, so the column is never a stray 0). Reuses XWatch's Sentinel column names.
    /// </summary>
    public static Dictionary<string, object> ToSiemEvent(Event ev, FeedOptions opts = null)
    {
        opts ??= DEFAULT_OPTS;
        FeedProduct pr = opts.resolved();
        return new Dictionary<string, object>
        {
            ["TimeGenerated"] = iso(ms(ev)),
            ["Tool"] = pr.Name,
            ["ToolVersion"] = pr.Version ?? "",
            ["Type"] = ev.Type,
            ["Action"] = ev.Action,
            ["RuleId"] = ev.RuleId,
            ["Ref"] = ev.Ref,
            ["Severity"] = sentinelSev(FeedSeverity(ev)),
            ["Method"] = ev.Method,
            ["Path"] = ev.Path,
            ["SourceIp"] = ev.Ip,
            ["Asn"] = ev.hasAsn ? (object)ev.Asn : "",
            ["Country"] = ev.Country,
            ["UserAgent"] = ev.UserAgent,
            ["Message"] = DescribeFeedEvent(ev),
        };
    }

    private static Dictionary<string, object> one(string k, object v) => new Dictionary<string, object> { [k] = v };
}
