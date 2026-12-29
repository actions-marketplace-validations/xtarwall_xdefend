package com.xtarwall.xdefend;

import java.util.Collections;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The guard's console side, ported from guard.js applyConsole / go/reporter.go (still NO network code): the state a
 * verified console answer sets, swapped whole (copy on write) so decide reads one consistent snapshot without a lock,
 * and JS Number() for the answer's numbers.
 */
final class Console {
    private Console() {}

    static final int BLOCKS = 1000;
    static final int TRAP_COALESCE_MS = 60000;
    static final int TRAP_SOURCES = 5000;

    /** what a verified answer sets that decide reads; immutable */
    static final class State {
        static final State EMPTY = new State(null, Collections.emptySet(), Collections.emptyList(), Collections.emptyList());
        final Mode mode;            // null = none yet (the local mode applies)
        final Set<String> off;      // the console toggles the org switched off
        final List<Slam.Entry> slams; // the last verified slam list
        final List<Rising.Rule> rising; // the rising rules of the last verified answer carrying "rising" (W13U-x5)

        State(Mode mode, Set<String> off, List<Slam.Entry> slams, List<Rising.Rule> rising) {
            this.mode = mode;
            this.off = off;
            this.slams = slams;
            this.rising = rising;
        }
    }

    private static final Pattern DECIMAL = Pattern.compile("^[+-]?(?:[0-9]+\\.?[0-9]*|\\.[0-9]+)(?:[eE][+-]?[0-9]+)?$");
    private static final Pattern RADIX = Pattern.compile("^0(?:[xX][0-9a-fA-F]+|[oO][0-7]+|[bB][01]+)$");

    /** JS Number(v) for a decoded JSON value; present=false is JS undefined (NaN) */
    static double jsNum(Object v, boolean present) {
        if (!present) return Double.NaN;
        if (v == null) return 0;
        if (v instanceof Boolean) return ((Boolean) v) ? 1 : 0;
        if (v instanceof Number) return ((Number) v).doubleValue();
        if (v instanceof String) {
            String s = Js.jsTrim((String) v);
            if (s.isEmpty()) return 0;
            if (s.equals("Infinity") || s.equals("+Infinity")) return Double.POSITIVE_INFINITY;
            if (s.equals("-Infinity")) return Double.NEGATIVE_INFINITY;
            if (RADIX.matcher(s).matches()) {
                int radix = "xX".indexOf(s.charAt(1)) >= 0 ? 16 : "oO".indexOf(s.charAt(1)) >= 0 ? 8 : 2;
                return new java.math.BigInteger(s.substring(2), radix).doubleValue();
            }
            if (!DECIMAL.matcher(s).matches()) return Double.NaN;
            return Double.parseDouble(s);
        }
        if (v instanceof List) {
            List<?> l = (List<?>) v;
            if (l.isEmpty()) return 0;
            if (l.size() == 1) {
                Object e = l.get(0);
                if (e == null) return 0;
                if (e instanceof String || e instanceof Number || e instanceof Boolean) return jsNum(e, true);
            }
            return Double.NaN;
        }
        return Double.NaN;
    }

    /** guard.js clamp: a value that is not a finite number takes the default */
    static double clamp(Object v, boolean present, double def, double min, double max) {
        double n = jsNum(v, present);
        if (Double.isNaN(n) || Double.isInfinite(n)) return def;
        return Math.max(min, Math.min(n, max));
    }
}
