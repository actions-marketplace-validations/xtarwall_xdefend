#nullable disable
using System;
using System.Collections;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using RulesT = Xtarwall.XDefend.Rules;

namespace Xtarwall.XDefend;

/// <summary>One rising rule in force (<see cref="XDefend.Rising"/>; W13U-x5); immutable. Action is "block" or "observe".</summary>
public sealed class RisingRule
{
    /// <summary>The rising rule id, <c>g2.v1.&lt;slug&gt;</c>.</summary>
    public string Id { get; }
    /// <summary>The guard rule ids it tags (and, with action block, blocks).</summary>
    public IReadOnlyList<string> Match { get; }
    /// <summary>"block" or "observe".</summary>
    public string Action { get; }

    internal RisingRule(string id, List<string> match, string action)
    {
        Id = id;
        Match = match.AsReadOnly();
        Action = action;
    }

    /// <inheritdoc/>
    public override string ToString() => Id + " [" + string.Join(", ", Match) + "] " + Action;
}

/// <summary>
/// RISING rules (W13U-x5; guard.js parseRising, shared vectors conformance/rising-cases.json). The console's signed pull
/// carries "rising": [{"id": "g2.v1.&lt;slug&gt;", "match": [rule ids], "action": ...}]. A rule TAGS a match of a listed
/// rule (one more event, ruleId = the rising id, same action); action "block" (exactly) also blocks it in observe mode,
/// never with AllowBlock false. Not a list (or a pull answer without it) = no rules. No network code.
/// </summary>
public static class RisingCore
{
    /// <summary>The most rising rules a guard keeps from one answer.</summary>
    public const int MAX = 64;
    /// <summary>An id longer than this is ignored (the console's column).</summary>
    public const int ID_MAX = 64;
    /// <summary>The most rising tags (extra events) one matched request gets: the first ones, in list order.</summary>
    public const int TAGS_MAX = 8;
    /// <summary>The brain's rising rule id pattern.</summary>
    public const string ID_PATTERN = "^g2\\.v1\\.[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$";
    // the same pattern anchored at the very end (.NET's '$' also matches before a final line feed)
    private static readonly Regex ID_RE = new Regex(ID_PATTERN.Substring(0, ID_PATTERN.Length - 1) + "\\z", RegexOptions.CultureInvariant);

    /// <summary>The rising list of a verified console answer bounded again; empty (no rules) for anything that is not a list.</summary>
    public static IReadOnlyList<RisingRule> Parse(object v)
    {
        var @out = new List<RisingRule>();
        IList list = SlamCore.asList(v);
        if (list == null) return @out.AsReadOnly();
        var known = new HashSet<string>(StringComparer.Ordinal);
        foreach (RulesT.Rule r in RulesT.ALL) known.Add(r.id);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int n = Math.Min(list.Count, MAX);
        for (int i = 0; i < n; i++)
        {
            object x = list[i];
            if (x == null || !SlamCore.isMap(x)) continue;
            SlamCore.get(x, "id", out object idv);
            if (!(idv is string id) || id.Length > ID_MAX || !ID_RE.IsMatch(id) || seen.Contains(id)) continue;
            SlamCore.get(x, "match", out object mv);
            IList ms = SlamCore.asList(mv);
            if (ms == null) continue;
            var match = new List<string>();
            int mn = Math.Min(ms.Count, RulesT.ALL.Count * 2);
            for (int k = 0; k < mn; k++)
            {
                if (ms[k] is string m && known.Contains(m) && !match.Contains(m)) match.Add(m);
            }
            if (match.Count == 0) continue;
            seen.Add(id);
            SlamCore.get(x, "action", out object av);
            @out.Add(new RisingRule(id, match, av is string a && a == "block" ? "block" : "observe"));
        }
        return @out.AsReadOnly();
    }

    /// <summary>the rising rule ids that tag a match of rule id</summary>
    internal static List<string> Tags(IReadOnlyList<RisingRule> rising, string id)
    {
        var @out = new List<string>();
        foreach (RisingRule x in rising)
        {
            foreach (string m in x.Match)
            {
                if (m != id) continue;
                @out.Add(x.Id);
                break;
            }
            if (@out.Count == TAGS_MAX) break;
        }
        return @out;
    }

    /// <summary>the rule ids a rising "block" rule covers; null while allowBlock is false (then rising rules only tag) or none</summary>
    internal static HashSet<string> BlockIds(IReadOnlyList<RisingRule> rising, bool allowBlock)
    {
        if (!allowBlock || rising.Count == 0) return null;
        HashSet<string> s = null;
        foreach (RisingRule x in rising)
        {
            if (x.Action != "block") continue;
            s ??= new HashSet<string>(StringComparer.Ordinal);
            foreach (string m in x.Match) s.Add(m);
        }
        return s;
    }
}
