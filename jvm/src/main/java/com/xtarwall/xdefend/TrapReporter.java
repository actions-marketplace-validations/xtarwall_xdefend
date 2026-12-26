package com.xtarwall.xdefend;

/**
 * The optional slam side of a {@link Reporter}: a reporter that implements it gets each slam the guard applies (kind
 * "rule_slammed") and each request a slam blocked (kind "slam_blocked"), coalesced one per (kind, source, slam) a minute
 * with a count. Must return at once (request threads).
 */
public interface TrapReporter {
    void trap(String kind, TrapInfo info);
}
