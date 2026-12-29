package com.xtarwall.xdefend;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * RISING rules (W13U-x5; guard.js parseRising, shared vectors conformance/rising-cases.json). The console's signed pull
 * carries "rising": [{"id": "g2.v1.&lt;slug&gt;", "match": [rule ids], "action": ...}]. A rule TAGS a match of a listed
 * rule (one more event, ruleId = the rising id, same action); action "block" (exactly) also blocks it in observe mode,
 * never with allowBlock false. Not a list (or a pull answer without it) = no rules. No network code.
 */
public final class Rising {
    /** the most rising rules a guard keeps from one answer */
    public static final int MAX = 64;
    /** the most rising tags (extra events) one matched request gets: the first ones, in list order */
    public static final int TAGS_MAX = 8;
    /** an id longer than this is ignored (the console's column) */
    public static final int ID_MAX = 64;
    /** the brain's rising rule id pattern */
    public static final String ID_PATTERN = "^g2\\.v1\\.[a-z0-9](?:[a-z0-9-]{0,78}[a-z0-9])?$";
    static final Pattern ID_RE = Pattern.compile(ID_PATTERN);

    private Rising() {}

    /** one rising rule in force (XDefend.rising()); immutable. action is "block" or "observe". */
    public static final class Rule {
        public final String id;
        public final List<String> match;
        public final String action;

        Rule(String id, List<String> match, String action) {
            this.id = id;
            this.match = Collections.unmodifiableList(match);
            this.action = action;
        }

        @Override public String toString() { return id + " " + match + " " + action; }
    }

    /** the rising list of a verified console answer bounded again; empty (no rules) for anything that is not a list */
    public static List<Rule> parse(Object v) {
        if (!(v instanceof List)) return Collections.emptyList();
        List<?> list = (List<?>) v;
        Set<String> known = new HashSet<>();
        for (Rules.Rule r : Rules.ALL) known.add(r.id);
        List<Rule> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int n = Math.min(list.size(), MAX);
        for (int i = 0; i < n; i++) {
            Object x = list.get(i);
            if (!(x instanceof Map)) continue;
            Map<?, ?> r = (Map<?, ?>) x;
            Object id = r.get("id");
            if (!(id instanceof String)) continue;
            String s = (String) id;
            if (s.length() > ID_MAX || !ID_RE.matcher(s).matches() || seen.contains(s)) continue;
            if (!(r.get("match") instanceof List)) continue;
            List<?> ms = (List<?>) r.get("match");
            List<String> match = new ArrayList<>();
            int mn = Math.min(ms.size(), Rules.ALL.size() * 2);
            for (int k = 0; k < mn; k++) {
                Object m = ms.get(k);
                if (m instanceof String && known.contains(m) && !match.contains(m)) match.add((String) m);
            }
            if (match.isEmpty()) continue;
            seen.add(s);
            out.add(new Rule(s, match, "block".equals(r.get("action")) ? "block" : "observe"));
        }
        return Collections.unmodifiableList(out);
    }

    /** the rising rule ids that tag a match of rule id */
    static List<String> tags(List<Rule> rising, String id) {
        if (rising.isEmpty()) return Collections.emptyList();
        List<String> out = new ArrayList<>();
        for (Rule x : rising) {
            if (!x.match.contains(id)) continue;
            out.add(x.id);
            if (out.size() == TAGS_MAX) break;
        }
        return out;
    }

    /** the rule ids a rising "block" rule covers; null while allowBlock is false (then rising rules only tag) or none */
    static Set<String> blockIds(List<Rule> rising, boolean allowBlock) {
        if (!allowBlock || rising.isEmpty()) return null;
        Set<String> s = null;
        for (Rule x : rising) {
            if (!"block".equals(x.action)) continue;
            if (s == null) s = new HashSet<>();
            s.addAll(x.match);
        }
        return s;
    }
}
