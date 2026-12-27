#nullable disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Xunit;

namespace Xtarwall.XDefend.Tests;

/// <summary>
/// AVAD 0.2 (open agent-defence spec) level 1 in the .NET port: conformance/avad-cases.json (generated from avad.js)
/// replayed whole in place (no copy), and the spec's section 8 L1 buyer test through the real guard. Plus the PR #100 /
/// #102 review findings as requirements: path parameters never reach the wire (cut from the RAW target before decoding),
/// and a throwing, async or wrong-shaped eventIdentity never breaks, blocks or drops the event.
/// </summary>
public class AvadTests
{
    static readonly string[] ORDER = { "spec", "id", "time", "signal", "class", "identity", "decoy", "http", "source" };
    static readonly string HEX = new string('a', 64);

    static Js.JsObject Cases() => ConformanceTests.O(ConformanceTests.Load("conformance/avad-cases.json"));

    static Js.JsObject O(object v) => ConformanceTests.O(v);

    static AvadEvent Map(Js.JsObject ev, Js.JsObject opts)
    {
        string id = opts == null ? null : opts.get("id") as string;
        bool has = opts != null && opts.keys.Contains("identity");
        return Avad.Map(ev.get, id, has, has ? opts.get("identity") : null);
    }

    [Fact]
    public void EveryVector_MapsToTheSameEvent_KeyOrderIncluded()
    {
        var events = O(Cases().get("events"));
        Assert.True(events.size() >= 30);
        for (int i = 0; i < events.size(); i++)
        {
            string name = events.keys[i];
            var c = O(events.vals[i]);
            object opts = c.get("opts");
            AvadEvent got = Map(O(c.get("ev")), opts == null || opts == Js.NULL ? null : O(opts));
            Assert.True(Js.jsonStringify(c.get("avad")) == got.ToJson(), name + ": want " + Js.jsonStringify(c.get("avad")) + " got " + got.ToJson());
            var keys = got.Keys.ToList();
            Assert.Equal(ORDER.Where(keys.Contains).ToList(), keys);
        }
    }

    [Fact]
    public void Inert_IdentityHelper_RandomId_Spec_Caps()
    {
        var c = Cases();
        foreach (object o in ConformanceTests.L(c.get("inert")))
        {
            var v = O(o);
            Assert.Equal((string)v.get("out"), Avad.Inert((string)v.get("input"), (int)(double)v.get("cap")));
        }
        var i = O(c.get("identity"));
        AvadIdentity a = Identity.AvadIdentity((string)i.get("kind"), (string)i.get("value"), (string)i.get("secret"), (string)i.get("keyId"));
        var @out = O(i.get("out"));
        Assert.Equal(new AvadIdentity((string)@out.get("kind"), (string)@out.get("hash"), (string)@out.get("hash_key_id")), a);
        Assert.Throws<ArgumentException>(() => Identity.AvadIdentity("", "v", "s", "k"));
        Assert.Throws<ArgumentException>(() => Identity.AvadIdentity("user", "v", "s", ""));
        var r = O(c.get("randomId"));
        AvadEvent x = Map(O(r.get("ev")), O(r.get("opts"))), y = Map(O(r.get("ev")), O(r.get("opts")));
        Assert.Matches((string)r.get("idPattern"), (string)x["id"]);
        Assert.NotEqual(x["id"], y["id"]);
        Assert.Equal((string)c.get("spec"), Avad.SPEC);
        var caps = O(c.get("caps"));
        Assert.Equal(caps.keys, Avad.CAPS.Select(k => k.Key).ToList());
        Assert.Equal(caps.vals.Select(v => (int)(double)v).ToList(), Avad.CAPS.Select(k => k.Value).ToList());
        Assert.Equal("ab", Avad.Inert("a\ud800b", 8));
        Assert.Equal("ab", Avad.Inert("a\udc00b", 8));
        Assert.Equal("a😀", Avad.Inert("a😀b", 2)); // the cap counts code points, a pair is one
    }

    static (XDefend g, List<Event> evs, List<Exception> errs) Guard(Func<Info, object> hook)
    {
        DecoyGuard decoys = DecoyGuard.Builder().Route("d-route", "/admin/backup.zip")
            .Canary("d-canary", DecoyGuard.CanarySha256("sk_live_CANARYSECRET123456")).Record("d-honey", "row-42").Build();
        return FeedsTests.Guard(o =>
        {
            o.Decoys(decoys).Now(() => 1766800000000.0);
            if (hook != null) o.EventIdentity(hook);
            return o;
        });
    }

    [Fact]
    public void L1BuyerTest_TwoEvents_KeyedHash_NoSecretOnTheWire()
    {
        const string canary = "sk_live_CANARYSECRET123456", secret = "org-hmac-secret", session = "sess_ALICE_RAW_TOKEN";
        var (g, events, errs) = Guard(info => Identity.AvadIdentity("session", info.Headers["x-session"], secret, "k2026-12"));
        Decision d1 = g.Decide(Info.Of("GET", "/admin/backup.zip?token=QSSECRET").Header("User-Agent", "agent/1").Header("X-Session", session)
            .Header("Cookie", "sid=COOKIESECRET").Ip("203.0.113.50"));
        Decision d2 = g.Decide(Info.Of("POST", "/api/charge").Header("User-Agent", "agent/1").Header("X-Session", session)
            .Header("Authorization", "Bearer " + canary).Ip("203.0.113.51").Body("{\"card\":\"BODYSECRET\"}"));
        Assert.Equal(404, d1.Respond.Status);
        Assert.Equal(401, d2.Respond.Status);
        Assert.Equal(2, events.Count);
        Assert.Empty(errs);
        Assert.Equal("route", events[0].DecoyKind);
        Assert.Equal("canary", events[1].DecoyKind);
        string[] signals = { "decoy.route_touched", "decoy.canary_used" }, ids = { "d-route", "d-canary" };
        for (int i = 0; i < 2; i++)
        {
            AvadEvent a = Avad.ToAvad(events[i]);
            Assert.Equal(signals[i], a["signal"]);
            Assert.Equal(ids[i], ((AvadEvent)a["decoy"])["id"]);
            Assert.Equal("avad/0.2", a["spec"]);
            Assert.Equal("near_certain", a["class"]);
            Assert.Equal("2025-12-27T01:46:40.000Z", a["time"]);
            Assert.Equal("{\"kind\":\"session\",\"hash\":\"" + Identity.HashIdentity(secret, session) + "\",\"hash_key_id\":\"k2026-12\"}",
                ((AvadEvent)a["identity"]).ToJson());
            string wire = a.ToJson();
            foreach (string s in new[] { canary, secret, session, "QSSECRET", "COOKIESECRET", "BODYSECRET", "token=", "sid=" })
                Assert.DoesNotContain(s, wire);
        }
        events.Clear();
        Assert.Equal("d-honey", g.HoneyRead("row-42", Info.Of("GET", "/rows").Ip("203.0.113.52")));
        Assert.Equal("honey", Assert.Single(events).DecoyKind);
        Assert.Equal("decoy.honey_read", Avad.ToAvad(events[0])["signal"]);
    }

    [Fact]
    public void PathParameters_NeverReachTheWire_ThroughTheRealGuard()
    {
        var (g, events, _) = Guard(null);
        string[] urls = { "/x/../etc/passwd;jsessionid=SECRET4", "/x/../etc/passwd%3Btoken=SECRET2", "/a;token=x%2FSECRET3/../../etc/passwd",
            "/a%3btoken=SECRET5/../../etc/passwd", "/x/../etc/passwd%253Btoken=SECRET6" };
        for (int i = 0; i < urls.Length; i++) g.Decide(Info.Of("GET", urls[i]).Header("User-Agent", "a").Ip("198.51.100." + (i + 1)));
        Assert.Equal(urls.Length, events.Count);
        Assert.Equal("/x/../etc/passwd", events[0].ReportPath);
        Assert.Equal("/a/../../etc/passwd", events[2].ReportPath); // an encoded slash inside a parameter is cut before decoding
        foreach (Event e in events)
        {
            string wire = Avad.ToAvad(e).ToJson();
            Assert.False(Regex.IsMatch(wire, "(?is)(SECRET|;|%3b|%253b|jsessionid|token)"), wire);
        }
        events.Clear();
        g.Decide(Info.Of("GET", "/.env").Ip("198.51.100.99"));
        Assert.Equal("", events[0].ReportPath); // no reportPath without a path parameter
        Assert.Null(events[0].Identity);
        Assert.Equal("", events[0].DecoyKind);
    }

    static (Event ev, List<Exception> errs, long ms) Run(Func<Info, object> hook)
    {
        var (g, events, errs) = Guard(hook);
        var sw = Stopwatch.StartNew();
        Decision d = g.Decide(Info.Of("GET", "/admin/backup.zip").Ip("192.0.2." + Random.Shared.Next(1, 250)));
        sw.Stop();
        Assert.Equal(404, d.Respond.Status); // the decoy answer never changes
        Assert.Single(events);               // the event is still delivered
        return (events[0], errs, sw.ElapsedMilliseconds);
    }

    static async IAsyncEnumerable<AvadIdentity> Slow()
    {
        await Task.Delay(5000);
        yield return new AvadIdentity("u", HEX, "k");
    }

    [Fact]
    public void EventIdentity_OffByDefault_BadOrAsyncAnswersDropped_OneOnError_NeverAwaited()
    {
        var off = Run(null);
        Assert.Null(off.ev.Identity);
        Assert.Empty(off.errs);
        int slowRan = 0;
        var hooks = new Dictionary<string, Func<Info, object>>
        {
            ["throws"] = info => throw new InvalidOperationException("boom"),
            ["throws non-standard"] = info => throw new NotImplementedException("boom"),
            ["raw id"] = info => new AvadIdentity("user", "alice@example.com", "k"),
            ["upper hex"] = info => new AvadIdentity("u", new string('A', 64), "k"),
            ["no key id"] = info => new AvadIdentity("u", HEX, ""),
            ["null kind"] = info => new AvadIdentity(null, HEX, "k"),
            ["raw string"] = info => "alice@example.com",
            ["dictionary"] = info => new Dictionary<string, object> { ["kind"] = "u", ["hash"] = HEX, ["hash_key_id"] = "k" },
            ["completed Task"] = info => Task.FromResult(new AvadIdentity("u", HEX, "k")),
            ["slow Task"] = info => Task.Run(async () => { await Task.Delay(5000); Interlocked.Increment(ref slowRan); return new AvadIdentity("u", HEX, "k"); }),
            ["faulted Task"] = info => Task.FromException<AvadIdentity>(new InvalidOperationException("async boom")),
            ["ValueTask"] = info => new ValueTask<AvadIdentity>(new AvadIdentity("u", HEX, "k")),
            ["IAsyncEnumerable"] = info => Slow(),
        };
        foreach (var (name, hook) in hooks)
        {
            var x = Run(hook);
            Assert.True(x.ev.Identity == null, name);
            Assert.True(x.errs.Count == 1, name + ": onError told once, got " + x.errs.Count);
            Assert.True(x.ms < 2000, name + ": never awaited or blocked (" + x.ms + " ms)");
            Assert.DoesNotContain("identity", Avad.ToAvad(x.ev).Keys);
        }
        var nul = Run(info => null);
        Assert.Null(nul.ev.Identity);
        Assert.Empty(nul.errs); // null is "no identity", not an error
        var ok = Run(info => new AvadIdentity("u", HEX, "k"));
        Assert.Equal(new AvadIdentity("u", HEX, "k"), ok.ev.Identity);
        Assert.Empty(ok.errs);
        Assert.Equal(0, Volatile.Read(ref slowRan));
    }

    [Fact]
    public void EventIdentity_NeverCalledForResponseTripwire_NorWithoutOnEvent()
    {
        int calls = 0;
        var g = XDefend.Create(new Options().Hints(false).RateLimitOff().EventIdentity(i => { Interlocked.Increment(ref calls); return new AvadIdentity("u", HEX, "k"); }));
        g.Decide(Info.Of("GET", "/.env").Ip("192.0.2.9"));
        Assert.Equal(0, calls); // no OnEvent sink: the hook is never run
        var (g2, evs, _) = FeedsTests.Guard(o => o.EventIdentity(i => { Interlocked.Increment(ref calls); return new AvadIdentity("u", HEX, "k"); }));
        g2.Decide(Info.Of("GET", "/.env").Ip("192.0.2.10"));
        Assert.Equal(1, calls);
        Assert.Equal(new AvadIdentity("u", HEX, "k"), Assert.Single(evs).Identity);
        evs.Clear();
        // a response_tripwire event (built by the same builder) never runs the hook
        Event t = g2.buildEvent("response_tripwire", "observed", null, "1", Info.Of("GET", "/x"));
        Assert.Null(t.Identity);
        Assert.Equal(1, calls);
    }
}
