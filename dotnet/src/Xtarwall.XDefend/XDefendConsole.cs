#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using RulesT = Xtarwall.XDefend.Rules;

namespace Xtarwall.XDefend;

/// <summary>The guard's console side (guard.js applyConsole, slam, trapEvent), ported through the JVM port. Still NO
/// network code: answers reach the guard through the reporter's <see cref="ReporterSink"/>.</summary>
public sealed partial class XDefend
{
    /// <summary>FailClosedUnknownLength (0.1.10 item 21; guard.js unknownLength; W11D-3 order): a Transfer-Encoding header = unknown, even with a Content-Length (RFC 9112); else a Content-Length counts only as ASCII digits 0-9 (space / tab around them allowed), anything else = unknown, with or without a body; else a non-empty body
    /// (text, bytes, a JSON object with a key or a non-empty array, views). Never throws.</summary>
    internal static bool UnknownLength(Info info)
    {
        try
        {
            if (Ows(info.headers.TryGetValue("transfer-encoding", out var te) ? te : null).Length > 0) return true;
            string cl = Ows(info.headers.TryGetValue("content-length", out var c0) ? c0 : null);
            if (cl.Length > 0)
            {
                foreach (char c in cl) if (c < '0' || c > '9') return true;
                return false;
            }
            object b = info.body;
            if (b == null) return false;
            if (b is BodyViews bv) return bv.uninspectable || bv.views.Count > 0;
            if (b is byte[] bytes) return bytes.Length > 0;
            if (b is Info.JsonText jt)
            {
                try { return NonEmptyDoc(Js.jsonParse(jt.text)); }
                catch (Exception) { return jt.text.Length > 0; }
            }
            return NonEmptyDoc(b);
        }
        catch (Exception)
        {
            return true;
        }
    }

    private static bool NonEmptyDoc(object v)
    {
        if (v == null || v == Js.NULL) return false;
        if (v is string s) return s.Length > 0;
        if (v is Js.JsObject o) return o.size() > 0;
        if (v is System.Collections.IDictionary d) return d.Count > 0;
        if (v is System.Collections.ICollection col) return col.Count > 0;
        return true;
    }

    private static string Ows(string s)
    {
        if (s == null) return "";
        int a = 0, z = s.Length;
        while (a < z && (s[a] == ' ' || s[a] == '\t')) a++;
        while (z > a && (s[z - 1] == ' ' || s[z - 1] == '\t')) z--;
        return s.Substring(a, z - a);
    }

    internal static readonly double[] CONSOLE_BLOCK_SECONDS = Spec.clamp(Spec.at("guard"), "consoleBlockSeconds");
    internal static readonly HashSet<string> CONSOLE_TOGGLES = new HashSet<string>(Spec.strings(Spec.at("constants").get("consoleToggles")), StringComparer.Ordinal);

    internal readonly IReporter reporter;    // null = local-only
    internal readonly ITrapReporter trapper; // the reporter's optional trap side; null = none
    internal readonly bool slamOn, slamCase;
    private volatile ConsoleState cstate = ConsoleState.EMPTY;
    private readonly object applyLock = new object(); // serialises answers (each one replaces the state built from the last)
    private readonly HashSet<string> slamSeen = new HashSet<string>(StringComparer.Ordinal);   // under sync
    private readonly HashSet<string> slamWarned = new HashSet<string>(StringComparer.Ordinal); // under sync
    private readonly Linked<double[]> trapSeen = new Linked<double[]>(); // kind|source|ref -> {at, n}, under sync
    private int trapDrops;
    private double trapDropAt = double.NegativeInfinity;

    /// <summary>the path a reporter / trap event sends (see SlamCore.reportPath); onEvent keeps eventPath of the decoded path</summary>
    internal static string reportPath(string target) => SlamCore.reportPath(target);

    /// <summary>
    /// The path a console report carries for a RAW request target (path and query as the server saw them): query and
    /// fragment cut, capped, every <c>;params</c> cut per raw segment (a raw or encoded ';') before decoding, then
    /// decoded. Public for the console plug-in (<c>Xtarwall.XDefend.Console</c>: decoy touch paths); a token inside a
    /// path parameter never leaves the server.
    /// </summary>
    public static string ReportPath(string target) => SlamCore.reportPath(target ?? "/");

    private void applySafely(IReadOnlyDictionary<string, object> answer)
    {
        try
        {
            applyConsole(answer);
        }
        catch (Exception e)
        {
            OnError(new InvalidOperationException("live guard: applying a console answer: " + e.Message, e));
        }
    }

    /// <summary>applies an answer the reporter verified (guard.js applyConsole); the guard still bounds every field</summary>
    internal void applyConsole(object j)
    {
        if (j == null || !SlamCore.isMap(j)) return;
        var fresh = new List<SlamEntry>();
        int refused = 0;
        Exception risingErr = null;
        lock (applyLock)
        {
            ConsoleState old = cstate;
            Mode? mode = old.mode;
            HashSet<string> off = old.off;
            List<SlamEntry> slams = old.slams;
            IReadOnlyList<RisingRule> rising = old.rising;
            SlamCore.get(j, "mode", out object m);
            if (m is string ms0 && ms0 == "observe") mode = global::Xtarwall.XDefend.Mode.Observe;
            else if (m is string ms1 && ms1 == "block") mode = global::Xtarwall.XDefend.Mode.Block;
            SlamCore.get(j, "disable", out object dv);
            IList dl = SlamCore.asList(dv);
            if (dl != null)
            {
                var o = new HashSet<string>(StringComparer.Ordinal);
                foreach (object x in dl) if (x is string xs && CONSOLE_TOGGLES.Contains(xs)) o.Add(xs);
                off = o;
            }
            SlamCore.get(j, "block", out object bv);
            IList bl = SlamCore.asList(bv);
            if (bl != null)
            {
                bool has = SlamCore.get(j, "blockSeconds", out object bs);
                double ms = SlamCore.clamp(bs, has, CONSOLE_BLOCK_SECONDS[0], CONSOLE_BLOCK_SECONDS[1], CONSOLE_BLOCK_SECONDS[2]) * 1000;
                int n = Math.Min(bl.Count, SlamCore.BLOCKS);
                lock (sync)
                {
                    for (int i = 0; i < n; i++)
                    {
                        if (bl[i] is string ip && !addBlock(ip, ms)) refused++;
                    }
                }
            }
            // SLAM: only when the app opted in (Trap.Slam) and blocking is allowed; the list replaces the old one ([] clears)
            SlamCore.get(j, "slam", out object sv);
            IList sl = SlamCore.asList(sv);
            if (sl != null && slamOn && allowBlock)
            {
                List<SlamEntry> lst = SlamCore.parse(sl, stamp(), slamCase);
                lock (sync)
                {
                    foreach (SlamEntry e in lst)
                    {
                        if (slamSeen.Contains(e.Id)) continue;
                        if (slamSeen.Count >= SlamCore.SEEN_MAX) slamSeen.Clear();
                        slamSeen.Add(e.Id);
                        fresh.Add(e);
                    }
                }
                slams = lst;
            }
            // RISING (W13U-x5), last so a bad value never stops the fields above: the list replaces the old one; anything
            // that is not a list, or a throw while reading it, = no rules (never the old list)
            if (SlamCore.get(j, "rising", out object rv))
            {
                try
                {
                    rising = RisingCore.Parse(rv);
                }
                catch (Exception e)
                {
                    rising = ConsoleState.EMPTY.rising;
                    risingErr = e;
                }
            }
            cstate = new ConsoleState(mode, off, slams, rising);
        }
        // reported after the locks: a slow or re-entrant OnError never stalls or deadlocks requests
        if (refused > 0) OnError(new InvalidOperationException("live guard: block table full of longer blocks; " + refused.ToString(CultureInfo.InvariantCulture) + " console blocks not added"));
        if (risingErr != null) OnError(new InvalidOperationException("live guard: reading the rising rules: " + risingErr.Message, risingErr));
        foreach (SlamEntry e in fresh) trapEvent("rule_slammed", null, e.Path, e.Id);
    }

    private List<SlamEntry> activeSlams(ConsoleState st)
    {
        var @out = new List<SlamEntry>();
        if (!slamOn || !allowBlock || st.slams.Count == 0) return @out;
        double t = stamp();
        foreach (SlamEntry e in st.slams) if (e.Until > t) @out.Add(e);
        return @out;
    }

    /// <summary>a PATH-ONLY slam the request reaches (any reading and fold, its one method); an entry with a rule too
    /// denies only through that rule (slamRulesFor)</summary>
    private static SlamEntry slamPathHit(string method, List<SlamEntry> lst, Func<List<string[]>> forms)
    {
        string m = method.ToUpperInvariant();
        foreach (SlamEntry e in lst)
        {
            if (e.Path.Length != 0 && e.RuleId.Length == 0 && SlamCore.methodHit(e, m) && SlamCore.foldHit(forms(), e)) return e;
        }
        return null;
    }

    /// <summary>the rule ids slammed for THIS request: a rule-only entry for its one method; an entry with a path and a
    /// rule only when the path and the method match too</summary>
    private static HashSet<string> slamRulesFor(string method, List<SlamEntry> lst, Func<List<string[]>> forms)
    {
        string m = method.ToUpperInvariant();
        var @out = new HashSet<string>(StringComparer.Ordinal);
        foreach (SlamEntry e in lst)
        {
            if (e.RuleId.Length == 0 || !SlamCore.methodHit(e, m)) continue;
            if (e.Path.Length != 0 && !SlamCore.foldHit(forms(), e)) continue;
            @out.Add(e.RuleId);
        }
        return @out;
    }

    /// <summary>Reports one slam action through the reporter's optional trap side: one per (kind, source, slam) a minute,
    /// repeats ride along as a count; at most 5,000 sources a minute (drops told to OnError at most once a second). Never
    /// throws; the reporter is called outside the guard's lock.</summary>
    internal void trapEvent(string kind, Info info, string path, string @ref)
    {
        ITrapReporter tr = trapper;
        if (tr == null) return;
        try
        {
            string ip = info == null ? "" : info.ip;
            string sk = sourceKey(ip);
            if (sk.Length == 0) sk = "-";
            string rk = string.IsNullOrEmpty(@ref) ? "-" : @ref;
            string k = kind + "|" + sk + "|" + rk;
            int count, dropped = 0;
            lock (sync)
            {
                double t = now();
                trapSeen.tryGet(k, out double[] seen);
                if (seen != null && t - seen[0] < SlamCore.TRAP_COALESCE_MS)
                {
                    seen[1]++;
                    return;
                }
                // rule_slammed is never crowded out by attacker sources (bounded by the slam list, once per id)
                if (seen == null && kind != "rule_slammed" && trapSeen.size() >= SlamCore.TRAP_SOURCES)
                {
                    trapSeen.tryFirst(out string f, out double[] fv);
                    if (t - fv[0] < SlamCore.TRAP_COALESCE_MS)
                    {
                        trapDrops++;
                        if (t - trapDropAt >= 1000 || t < trapDropAt)
                        {
                            dropped = trapDrops;
                            trapDrops = 0;
                            trapDropAt = t;
                        }
                        count = -1;
                    }
                    else
                    {
                        trapSeen.remove(f);
                        count = 1;
                    }
                }
                else count = seen == null ? 1 : (int)seen[1] + 1;
                if (count > 0)
                {
                    trapSeen.remove(k);
                    trapSeen.put(k, new double[] { t, 0 });
                }
            }
            if (count < 0)
            {
                if (dropped > 0) OnError(new InvalidOperationException("live guard: too many trap sources this minute; " + dropped.ToString(CultureInfo.InvariantCulture) + " trap events dropped"));
                return;
            }
            string ua = "";
            if (info != null && info.headers.TryGetValue("user-agent", out string h) && h != null) ua = RulesT.slice(h, 512);
            string r = rk == "-" ? "" : rk;
            TrapInfo ti = info == null ? new TrapInfo("", 0, "", "", "", path, r, count)
                : new TrapInfo(info.ip, info.asn, info.country, ua, string.IsNullOrEmpty(info.method) ? "GET" : info.method.ToUpperInvariant(), path, r, count);
            fire(() => tr.Trap(kind, ti));
        }
        catch (Exception e)
        {
            OnError(e);
        }
    }

    /// <summary>runs one reporter call: a throw never reaches the request (OnError is told)</summary>
    private void fire(Action f)
    {
        try
        {
            f();
        }
        catch (Exception e)
        {
            OnError(new InvalidOperationException("live guard: reporter: " + e.Message, e));
        }
    }

    /// <summary>hands one rule match to the reporter (when one is plugged in)</summary>
    private void report(string ruleId, string action, Info info, RulesT.Ctx ctx)
    {
        IReporter rep = reporter;
        if (rep == null || ctx == null) return;
        var ri = new ReportInfo(info.ip, info.asn, info.country, RulesT.slice(ctx.header("user-agent"), 512), ctx.method, reportPath(info.url));
        fire(() => rep.Event(ruleId, action, ri));
    }

    /// <summary>a response tripwire hit for the reporter (rule "response.tripwire"); never throws</summary>
    internal void reportTrip(string action, Info info)
    {
        if (reporter == null) return;
        try
        {
            report("response.tripwire", action, info, RulesT.context(info, false, maxBody));
        }
        catch (Exception e)
        {
            OnError(e);
        }
    }

    /// <summary>Asks the console for its answer now (with a reporter); nothing in local-only mode.</summary>
    public void Pull()
    {
        IReporter rep = reporter;
        if (rep != null) fire(rep.Pull);
    }

    /// <summary>Waits at most timeoutMs for every report the reporter still has queued or in flight (tests; a graceful
    /// shutdown). true when nothing is left (local-only: always).</summary>
    public bool Drain(long timeoutMs)
    {
        IReporter rep = reporter;
        if (rep == null) return true;
        bool ok = false;
        fire(() => ok = rep.Drain(timeoutMs));
        return ok;
    }

    /// <summary>The rising rules in force (W13U-x5), from the last verified answer carrying "rising"; read-only.</summary>
    public IReadOnlyList<RisingRule> Rising() => cstate.rising;

    /// <summary>Whether slams are switched on (Trap.Slam) and the slams in force now.</summary>
    public SlamState Slam() => new SlamState(slamOn, activeSlams(cstate));

    /// <summary>The rules the org switched off in its console (console toggles only), from the last verified answer.</summary>
    public IReadOnlyList<string> ConsoleDisabled()
    {
        HashSet<string> off = cstate.off;
        var @out = new List<string>();
        foreach (RulesT.Rule r in RulesT.ALL) if (off.Contains(r.id)) @out.Add(r.id);
        return @out.AsReadOnly();
    }

    /// <summary>Whether the guard is local-only (no reporter).</summary>
    public bool Local => reporter == null;

    /// <summary>A slammed body-reading rule covers a request carrying a body (Content-Length &gt; 0 or Transfer-Encoding)
    /// while body inspection is off: ONE OnError warning per slam (by id), never a refusal.</summary>
    private void slamIneffective(RulesT.Ctx ctx, List<SlamEntry> sl, HashSet<string> sr)
    {
        try
        {
            string cl = Js.jsTrim(ctx.header("content-length"));
            bool has = Js.jsTrim(ctx.header("transfer-encoding")).Length != 0;
            if (!has && cl.Length != 0 && cl.Length < 19 && Js.allIn(cl, "0123456789")) has = long.Parse(cl, CultureInfo.InvariantCulture) > 0;
            if (!has) return;
            var names = new List<string>();
            lock (sync)
            {
                foreach (SlamEntry e in sl)
                {
                    if (e.RuleId.Length == 0 || !sr.Contains(e.RuleId) || slamWarned.Contains(e.Id) || Array.IndexOf(SlamCore.BODY_RULES, e.RuleId) < 0) continue;
                    if (slamWarned.Count >= SlamCore.SEEN_MAX) slamWarned.Clear();
                    slamWarned.Add(e.Id);
                    names.Add(e.RuleId);
                }
            }
            if (names.Count == 0) return;
            OnError(new InvalidOperationException("slam_ineffective: body inspection off: a slam on a body-reading rule (" + string.Join(", ", names)
                + ") cannot see request bodies on this guard; only the rest of the rule (path, query) is enforced. Turn body inspection on (InspectBody) to enforce it on bodies"));
        }
        catch (Exception)
        {
            // a warning only: never changes the answer
        }
    }

    private Decision slamRefuse(Info info, string @ref)
    {
        emit(() => buildEvent("slam_blocked", "blocked", null, @ref, info));
        trapEvent("slam_blocked", info, reportPath(info.url), @ref);
        return new Decision(BLOCKED, null);
    }

    /// <summary>the rules over the body as decide reads it: the adapter's views each whole and on their own (the first
    /// that matches decides), else the body handed to decide</summary>
    private RulesT.Rule matchBody(Info info, BodyViews bv, List<RulesT.Rule> rs)
    {
        if (bv == null) return RulesT.match(RulesT.context(info, inspectBody && !(info.body is BodyViews), maxBody), rs);
        RulesT.Ctx c = RulesT.context(info, false, maxBody);
        if (bv.views.Count == 0) return RulesT.match(c, rs);
        foreach (object v in bv.views)
        {
            if (v is string sv)
            {
                c.body = sv;
                c.bodyObj = null;
            }
            else
            {
                c.body = Js.jsonStringify(v);
                c.bodyObj = v;
            }
            RulesT.Rule r = RulesT.match(c, rs);
            if (r != null) return r;
        }
        return null;
    }

    /// <summary>
    /// decide's rule stage with the console side: SLAM (with a reporter and Trap.Slam) is checked after the decoys and the
    /// identity deny, before the rules: a path Xtarwall proved for your org is denied (any mode); a slammed rule blocks
    /// even in observe mode, and a slammed body-reading rule refuses a body the guard did not read whole.
    /// </summary>
    private Decision decideRules(Info info, bool blocking)
    {
        ConsoleState st = cstate;
        List<SlamEntry> sl = activeSlams(st);
        RulesT.Ctx ctx0 = sl.Count != 0 || reporter != null ? RulesT.context(info, false, maxBody) : null;
        string url = info.url ?? "";
        List<string[]> sf = null;
        Func<List<string[]>> slamForms = () => sf ??= SlamCore.requestForms(ctx0.path, info.pathViews, url, slamCase); // once per request, only when needed
        var sr = new HashSet<string>(StringComparer.Ordinal);
        if (sl.Count != 0)
        {
            // a target a slam cannot read whole (a raw '#', a raw path past the path cap) is refused while any slam is
            // active: never matched on a cut path, by a path slam or a forced rule (ref "": no one slam proved it)
            bool cut = SlamCore.unreadable(url);
            if (!cut && SlamCore.absoluteSplit(url))
            {
                // an absolute-form target read two ways is refused while a path slam is active
                foreach (SlamEntry e in sl) if (e.Path.Length != 0) cut = true;
            }
            SlamEntry sp = cut ? null : slamPathHit(ctx0.method, sl, slamForms);
            if (cut || sp != null) return slamRefuse(info, sp == null ? "" : sp.Id);
            sr = slamRulesFor(ctx0.method, sl, slamForms);
            // a slammed rule never reads a cut query (any mode); nor an absolute-form target read two ways
            if (sr.Count != 0 && (SlamCore.queryLong(url) || SlamCore.absoluteSplit(url))) return slamRefuse(info, "");
        }
        bool slamBody = false;
        foreach (string id in SlamCore.BODY_RULES) slamBody |= sr.Contains(id);
        bool forcedBody = !blocking && slamBody;
        // body inspection off: the slammed body rule cannot see a body (warned once per slam, never refused)
        if (slamBody && !inspectBody) slamIneffective(ctx0, sl, sr);
        var forcedRules = new List<RulesT.Rule>();
        foreach (RulesT.Rule x in rules) if (sr.Contains(x.id)) forcedRules.Add(x);
        List<RulesT.Rule> active = rules;
        if (st.off.Count != 0)
        {
            // a rising block rule's ids are exempt from the console's disable list in BOTH modes, as slammed rules are (W13U-x5d)
            HashSet<string> rbAll = RisingCore.BlockIds(st.rising, allowBlock);
            active = new List<RulesT.Rule>();
            foreach (RulesT.Rule x in rules)
                if (!st.off.Contains(x.id) || sr.Contains(x.id) || (rbAll != null && rbAll.Contains(x.id))) active.Add(x);
        }
        bool isViews = info.body is BodyViews && inspectBody;
        BodyViews bvw = isViews ? (BodyViews)info.body : null;
        // a slammed body-reading rule: a body cut at maxBody or not readable as text (a body handed to decide whole, not
        // the adapter's views, which are read whole) is refused in any mode; so is a body the adapter did not read whole
        // when an operator disable toggle dropped its unread mark (info.bodyUnread)
        bool bodyCut = false;
        if (slamBody && inspectBody && !isViews && info.body != null) bodyCut = RulesT.context(info, true, maxBody).truncated;
        if (slamBody && inspectBody && info.bodyUnread) bodyCut = true;
        // FailClosedUnknownLength on (default off): a body of unknown length is unread (guard.js bodyCut)
        if (slamBody && inspectBody && failClosedUnknownLength && UnknownLength(info)) bodyCut = true;
        RulesT.Rule r = null;
        bool forced = false;
        if (!blocking && forcedRules.Count != 0)
        {
            r = matchBody(info, bvw, forcedRules);
            forced = r != null;
        }
        // RISING block rules (W13U-x5): tried first, as a slammed rule is, so an earlier rule's observe-only match never
        // hides them; they block in observe mode too (an org's allow-block choice), never with AllowBlock false
        HashSet<string> risingBlock = r == null && !blocking ? RisingCore.BlockIds(st.rising, allowBlock) : null;
        if (risingBlock != null)
        {
            var rr = new List<RulesT.Rule>();
            foreach (RulesT.Rule x in rules) if (risingBlock.Contains(x.id)) rr.Add(x);
            if (rr.Count != 0)
            {
                r = matchBody(info, bvw, rr);
                forced = r != null;
            }
        }
        if (r == null)
        {
            r = matchBody(info, bvw, active);
            if (r == null && isViews && bvw.uninspectable && uninspectOn)
            {
                r = UNINSPECTABLE_RULE; // after every rule: a body read the wrong way
                forced = forcedBody;    // a slammed body-reading rule refuses it in observe mode too
            }
        }
        if (r == null && bodyCut)
        {
            // the cut body under a slammed body-reading rule: 403, rule body.unscanned (as guard.js answers it)
            emit(() => buildEvent("rule_match", "blocked", UNSCANNED, null, info));
            report(UNSCANNED, "blocked", info, ctx0);
            return new Decision(BLOCKED, UNSCANNED, false, forcedBody);
        }
        if (r == null) return forcedBody ? new Decision(null, null, false, true) : Decision.PASS;
        // an observe-only match of another rule never skips the body refusal a slammed body-reading rule forces
        bool bodyRefused = !blocking && !forced && !ReferenceEquals(r, UNINSPECTABLE_RULE)
            && (forcedBody && isViews && bvw.uninspectable && uninspectOn || bodyCut);
        string action = blocking || forced ? "blocked" : "observed";
        if (reporter == null && hints && System.Threading.Volatile.Read(ref HINTED) == 0) hintOnce(r.id, blocking || forced);
        // OnEvent: a rule match, in both modes. body.uninspectable does NOT emit (as JS/Go/Python/JVM: among the body.*
        // rules only body.unscanned reaches OnEvent). The reporter gets the same matches.
        if (!ReferenceEquals(r, UNINSPECTABLE_RULE))
        {
            string rid = r.id;
            emit(() => buildEvent("rule_match", action, rid, null, info));
            report(rid, action, info, ctx0);
            // RISING tags (W13U-x5): one more event per rising rule that lists the matched rule, ruleId = the rising id
            foreach (string tag in RisingCore.Tags(st.rising, rid))
            {
                emit(() => buildEvent("rule_match", action, tag, null, info));
                report(tag, action, info, ctx0);
            }
        }
        if (forced || bodyRefused) return new Decision(BLOCKED, r.id, false, forcedBody);
        if (!blocking) return new Decision(null, r.id, false, forcedBody);
        lock (sync)
        {
            try
            {
                noteMatch(info.ip);
            }
            catch (Exception e)
            {
                OnError(e); // a failure there never turns the 403 into a pass
            }
        }
        return new Decision(BLOCKED, r.id);
    }
}
