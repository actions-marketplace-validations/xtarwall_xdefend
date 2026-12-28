#nullable disable
using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.RegularExpressions;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>
/// Canary locations (docs/CANARY-LOCATIONS.md): conformance/canary-location-cases.json (generated from client.js,
/// guard.js and avad.js) replayed whole in place (no copy) through the real decoy guard and guard, plus the mint
/// helper's rules.
/// </summary>
public class CanaryLocationTests
{
    /// <summary>the capabilities this port advertises for this file; a file requiring one it does not is not replayed</summary>
    static readonly string[] CAPS = { "canaryLocation" };

    static Js.JsObject Cases() => ConformanceTests.O(ConformanceTests.Load("conformance/canary-location-cases.json"));

    static Js.JsObject O(object v) => ConformanceTests.O(v);

    static List<object> L(object v) => ConformanceTests.L(v);

    static bool IsNull(object v) => v == null || v == Js.NULL;

    /// <summary>a canonical JSON text with object keys sorted at every level (event and AVAD comparisons are
    /// order-insensitive) and every number as the JavaScript number text</summary>
    static string Canon(object v)
    {
        if (IsNull(v)) return "null";
        if (v is string s) return Js.jsonStringify(s);
        if (v is bool b) return b ? "true" : "false";
        if (v is double || v is int || v is long) return Js.jsNumber(Convert.ToDouble(v, System.Globalization.CultureInfo.InvariantCulture));
        IEnumerable<KeyValuePair<string, object>> pairs = null;
        if (v is Js.JsObject o) pairs = o.keys.Select((k, i) => new KeyValuePair<string, object>(k, o.vals[i]));
        else if (v is IReadOnlyDictionary<string, object> d) pairs = d;
        if (pairs != null)
            return "{" + string.Join(",", pairs.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => Js.jsonStringify(p.Key) + ":" + Canon(p.Value))) + "}";
        if (v is List<object> l) return "[" + string.Join(",", l.Select(Canon)) + "]";
        throw new InvalidOperationException("unexpected " + v.GetType());
    }

    /// <summary>the decoy guard from a vector's canaries (+ routes). A location that is not a string or null (the
    /// number-location case) cannot even reach the typed <c>Canary(string, string, string)</c>: that counts as refused,
    /// never skipped.</summary>
    static DecoyGuard Decoys(Js.JsObject c)
    {
        var b = DecoyGuard.Builder();
        foreach (object x in L(c.get("canaries")))
        {
            var k = O(x);
            object loc = k.get("location");
            if (!IsNull(loc) && !(loc is string)) throw new ArgumentException("location " + Canon(loc) + " does not decode into a string");
            b.Canary((string)k.get("decoyId"), (string)k.get("sha256"), IsNull(loc) ? null : (string)loc);
        }
        foreach (object x in L(c.get("routes"))) b.Route((string)O(x).get("decoyId"), (string)O(x).get("path"));
        return b.Build();
    }

    /// <summary>an Event in the JavaScript event's JSON naming (absent = key left out; ruleId stays null, as guard.js
    /// has it)</summary>
    static Dictionary<string, object> EventJson(Event e)
    {
        var o = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["type"] = e.Type, ["action"] = e.Action, ["ruleId"] = e.rid, ["method"] = e.Method, ["path"] = e.Path,
            ["userAgent"] = e.UserAgent, ["timestamp"] = e.Timestamp,
        };
        if (e.rf != null) o["ref"] = e.rf;
        if (e.DecoyKind.Length != 0) o["decoyKind"] = e.DecoyKind;
        if (e.ipRaw != null) o["ip"] = e.ipRaw;
        if (!string.IsNullOrEmpty(e.Country)) o["country"] = e.Country;
        if (e.DecoyLocation.Length != 0) o["decoyLocation"] = e.DecoyLocation;
        return o;
    }

    static Dictionary<string, object> HitJson(DecoyGuard.Hit h)
    {
        var o = new Dictionary<string, object>(StringComparer.Ordinal) { ["decoyId"] = h.DecoyId, ["kind"] = h.Kind };
        if (h.Basic) o["basic"] = true;
        if (h.Location != null) o["location"] = h.Location;
        return o;
    }

    static Info InfoOf(Js.JsObject r)
    {
        var info = Info.Of((string)r.get("method"), (string)r.get("url")).Ip((string)r.get("ip"));
        var hh = O(r.get("headers"));
        for (int i = 0; i < hh.keys.Count; i++) info.Header(hh.keys[i], (string)hh.vals[i]);
        return info;
    }

    [Fact]
    public void Vectors_ReplayWhole()
    {
        var c = Cases();
        foreach (object r in L(c.get("requires"))) Assert.Contains((string)r, CAPS);
        // the three copies of the list (decoy guard, AVAD mapper, vectors) agree
        var locs = L(c.get("locations")).Cast<string>().ToList();
        Assert.Equal(locs, DecoyGuard.CANARY_LOCATIONS.ToList());
        Assert.Equal(locs, Avad.PLACEMENTS.ToList());

        var config = L(c.get("config"));
        Assert.True(config.Count >= 10);
        foreach (object x in config)
        {
            var k = O(x);
            string id = (string)k.get("id");
            if (k.get("refused") is bool refused && refused)
            {
                var e = Assert.Throws<ArgumentException>(() => Decoys(k));
                Assert.True(e.Message.Contains("does not decode", StringComparison.Ordinal) || e.Message.Contains("env_file, client_bundle", StringComparison.Ordinal)
                    || e.Message.Contains("two different locations", StringComparison.Ordinal), id + ": " + e.Message);
            }
            else Decoys(k);
        }

        var hits = L(c.get("hits"));
        Assert.True(hits.Count >= 14);
        foreach (object x in hits)
        {
            var h = O(x);
            string id = (string)h.get("id");
            DecoyGuard.Hit got = Decoys(h).Inspect(InfoOf(O(h.get("request"))));
            if (IsNull(h.get("inspect"))) Assert.True(got == null, id);
            else Assert.True(Canon(h.get("inspect")) == Canon(HitJson(got)), id + ": inspect " + Canon(HitJson(got)));
            var events = new List<Event>();
            var g = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).Decoys(Decoys(h)).Now(() => 1766800000000.0).OnEvent(events.Add));
            Decision d = g.Decide(InfoOf(O(h.get("request"))));
            if (IsNull(h.get("respond"))) Assert.True(d.Respond == null, id + ": respond");
            else
            {
                Assert.Equal((int)(double)O(h.get("respond")).get("status"), d.Respond.Status);
                Assert.Equal((string)O(h.get("respond")).get("text"), d.Respond.Text);
            }
            var decoyEvents = events.Where(e => e.Type == "decoy_hit").ToList();
            if (IsNull(h.get("event")))
            {
                Assert.True(decoyEvents.Count == 0, id);
                Assert.True(IsNull(h.get("avad")), id);
                continue;
            }
            Assert.True(decoyEvents.Count == 1, id);
            Event ev = decoyEvents[0];
            Assert.True(Canon(h.get("event")) == Canon(EventJson(ev)), id + ": event " + Canon(EventJson(ev)));
            var want = O(h.get("avad"));
            AvadEvent a = Avad.ToAvad(ev, (string)want.get("id"));
            Assert.True(Canon(want) == Canon(a), id + ": avad " + a.ToJson());
        }

        var mapper = O(c.get("mapper"));
        Assert.True(mapper.keys.Count >= 6);
        // the JS-shaped mapper takes the event as it is: a non-string decoyLocation (7) reaches it and is dropped
        for (int i = 0; i < mapper.keys.Count; i++)
        {
            var v = O(mapper.vals[i]);
            var opts = v.get("opts");
            string oid = IsNull(opts) ? null : O(opts).get("id") as string;
            AvadEvent a = Avad.Map(O(v.get("ev")).get, oid, false, null);
            Assert.True(Canon(v.get("avad")) == Canon(a), mapper.keys[i] + ": " + a.ToJson());
        }
    }

    static string MintErr(IEnumerable<string> locs, string prefix) =>
        Assert.Throws<ArgumentException>(() => DecoyGuard.MintCanaries(locs, prefix)).Message;

    [Fact]
    public void MintCanaries_Rules()
    {
        var m = DecoyGuard.MintCanaries(new[] { "env_file", "client_bundle", "log_line" }, "acme_svc_", "acme-", 32);
        Assert.Equal(3, m.Plant.Count);
        for (int i = 0; i < 3; i++)
        {
            var p = m.Plant[i];
            var k = m.Canaries[i];
            Assert.Equal("acme-" + p.Location, p.DecoyId);
            Assert.Equal(p.DecoyId, k.DecoyId);
            Assert.Equal(p.Location, k.Location);
            Assert.Equal(DecoyGuard.CanarySha256(p.Value), k.Sha256);
            Assert.Matches(new Regex(@"\Aacme_svc_[0-9A-Za-z]{32}\z"), p.Value);
        }
        Assert.NotEqual(m.Plant[0].Value, m.Plant[1].Value);
        Assert.Equal("canary-db_row", DecoyGuard.MintCanaries(new[] { "db_row" }, "intk_").Canaries[0].DecoyId);
        foreach (int len in new[] { 15, 129, 0, -1 })
            Assert.Contains("length", Assert.Throws<ArgumentException>(() => DecoyGuard.MintCanaries(new[] { "db_row" }, "intk_", null, len)).Message, StringComparison.Ordinal);
        Assert.Equal("intk_".Length + 16, DecoyGuard.MintCanaries(new[] { "db_row" }, "intk_", null, 16).Plant[0].Value.Length);
        Assert.Equal("intk_".Length + 128, DecoyGuard.MintCanaries(new[] { "db_row" }, "intk_", null, 128).Plant[0].Value.Length);
        // the minted canaries build a guard whose hit names the location
        var d = DecoyGuard.Builder().Canaries(m.Canaries).Build();
        Assert.Equal("log_line", d.Inspect(Info.Of("GET", "/").Header("authorization", "Bearer " + m.Plant[2].Value).Ip("198.51.100.9")).Location);

        Assert.Contains("non-empty", MintErr(Array.Empty<string>(), "acme_"), StringComparison.Ordinal);
        Assert.Contains("not one of", MintErr(new[] { "desktop" }, "acme_"), StringComparison.Ordinal);
        Assert.Contains("not one of", MintErr(new[] { "ENV_FILE" }, "acme_"), StringComparison.Ordinal);
        Assert.Contains("listed twice", MintErr(new[] { "env_file", "env_file" }, "acme_"), StringComparison.Ordinal);
        foreach (string bad in new[] { null, "", "a", "1abc", "_abc", "abc\nsk_live_", "abc\n", "abc def", "abcdefghijklmnopq", "ab.c", "abéc" })
            Assert.Contains("prefix is required", MintErr(new[] { "env_file" }, bad), StringComparison.Ordinal);
        foreach (string vendor in new[] { "sk_live_x", "SK_LIVE_x", "AKIAxyz", "ghp_abc", "xoxb-1", "sk-ant-x", "sk-x", "hf_abc", "AIzaSy" })
            Assert.Contains("real vendor key", MintErr(new[] { "env_file" }, vendor), StringComparison.Ordinal);
        DecoyGuard.MintCanaries(new[] { "env_file" }, "ab");
        DecoyGuard.MintCanaries(new[] { "env_file" }, "abcdefghijklmnop");
    }

    [Fact]
    public void NoLocation_And_NoInjection()
    {
        string v = "ck_live_unit_canary_value_1", sha = DecoyGuard.CanarySha256(v);
        // the same sha256 with the same location twice is fine; none vs env_file, or two locations, is refused
        DecoyGuard.Builder().Canary("a", sha, "env_file").Canary("b", sha.ToUpperInvariant(), "env_file").Build();
        Assert.Throws<ArgumentException>(() => DecoyGuard.Builder().Canary("a", sha).Canary("b", sha, "env_file").Build());
        Assert.Throws<ArgumentException>(() => DecoyGuard.Builder().Canary("a", sha, "db_row").Canary("b", sha, "env_file").Build());
        foreach (string bad in new[] { "", "ENV_FILE", "desktop", "env_file‮", " env_file" })
            Assert.Contains("env_file, client_bundle, html_comment", Assert.Throws<ArgumentException>(() => DecoyGuard.Builder().Canary("c", sha, bad).Build()).Message, StringComparison.Ordinal);

        Event Run(string loc, string url)
        {
            var evs = new List<Event>();
            var g = XDefend.Create(new Options().Mode(Mode.Block).Hints(false).Now(() => 1.0).OnEvent(evs.Add)
                .Decoys(DecoyGuard.Builder().Route("r", "/old").Canary("c", sha, loc).Build()));
            g.Decide(Info.Of("GET", url).Header("authorization", "Bearer " + v).Ip("198.51.100.8"));
            return evs[0];
        }
        // no location: no location key anywhere (event, AVAD)
        Event e = Run(null, "/");
        Assert.Equal("", e.DecoyLocation);
        string a = Avad.ToAvad(e).ToJson();
        Assert.DoesNotContain("placement", a, StringComparison.Ordinal);
        Assert.DoesNotContain("ocation", a, StringComparison.Ordinal);
        // a decoy route is never located, even with a located canary in the same request
        e = Run("env_file", "/old");
        Assert.Equal("route", e.DecoyKind);
        Assert.Equal("", e.DecoyLocation);
        Assert.DoesNotContain("placement", Avad.ToAvad(e).ToJson(), StringComparison.Ordinal);
        e = Run("env_file", "/");
        Assert.Equal("env_file", e.DecoyLocation);
        // Options.Decoys takes only the sealed DecoyGuard (no custom decoys object), whose Hit constructors are internal,
        // and the guard checks the location against the list again. A hand-built event with free text: dropped.
        foreach (object bad in new object[] { "env_file‮", "ENV_FILE", "", "desktop\"}", 7.0, true })
        {
            var ev = new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["type"] = "decoy_hit", ["action"] = "blocked", ["ref"] = "c", ["decoyKind"] = "canary", ["decoyLocation"] = bad,
                ["method"] = "GET", ["path"] = "/", ["timestamp"] = 1.0,
            };
            Assert.DoesNotContain("placement", Avad.Map(k => ev.TryGetValue(k, out var x) ? x : null, null, false, null).ToJson(), StringComparison.Ordinal);
        }
    }
    /// <summary>W12A: conformance/decoy-presented-cases.json guard[]: a canary hit names the header that presented it (ASCII
    /// lower-case) and its scheme, and the hit is the strongest match (a header a browser cannot send, then Basic, then a
    /// cookie or a CORS-safelisted header; a tie keeps the first in CredentialHeaders order). Vectors_ReplayWhole compares
    /// Inspect() without Header / Scheme (HitJson leaves them out: its vectors predate them); these vectors pin them.</summary>
    [Fact]
    public void W12A_DecoyPresentedGuardVectorsReplay()
    {
        var dp = O(ConformanceTests.Load("conformance/decoy-presented-cases.json"));
        var guard = L(dp.get("guard"));
        Assert.True(guard.Count >= 10);
        foreach (object x in guard)
        {
            var c = O(x);
            string id = (string)c.get("id");
            var b = DecoyGuard.Builder();
            foreach (object k in L(O(dp.get("defaults")).get("canaries"))) b.Canary((string)O(k).get("decoyId"), (string)O(k).get("sha256"));
            if (!IsNull(c.get("credentialHeaders"))) b.CredentialHeaders(L(c.get("credentialHeaders")).Cast<string>());
            var info = Info.Of("GET", "/app").Ip("203.0.113.9");
            var hh = O(c.get("headers"));
            for (int i = 0; i < hh.keys.Count; i++) info.Header(hh.keys[i], (string)hh.vals[i]);
            DecoyGuard.Hit got = b.Build().Inspect(info);
            if (IsNull(c.get("hit"))) { Assert.True(got == null, id); continue; }
            var want = O(c.get("hit"));
            Assert.True(got != null, id + ": no hit");
            Assert.Equal("canary", got.Kind);
            Assert.Equal(((string)want.get("decoyId"), (string)want.get("header"), (string)want.get("scheme")), (got.DecoyId, got.Header, got.Scheme));
            Assert.Equal(got.Scheme == "basic", got.Basic);
        }
    }
}
