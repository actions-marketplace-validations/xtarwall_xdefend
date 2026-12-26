#nullable disable
using System;
using System.Collections.Generic;

namespace Xtarwall.XDefend;

/// <summary>
/// The console plug-in a guard reports to (<see cref="Options.Reporter"/>): <c>Xtarwall.XDefend.Console.Console</c> from
/// the separate NuGet package <c>Xtarwall.XDefend.Console</c>, the ONLY code of XDefend for .NET that talks to the
/// network. This core library has no network code: it hands the reporter each rule match and, when the console answers
/// with a VERIFIED answer (signature, time window, org, newest per field: the reporter's job), gets that answer through
/// the <see cref="ReporterSink"/> it attached, and bounds every field again.
/// <para>Every method must return at once: they are called on request threads and may only queue work for the
/// reporter's own threads. One reporter per guard: <see cref="Attach"/> throws <see cref="InvalidOperationException"/>
/// when called a second time (<see cref="XDefend.Create(Options)"/> then throws). A reporter that also implements
/// <see cref="ITrapReporter"/> gets each slam action.</para>
/// </summary>
public interface IReporter
{
    /// <summary>Called once by <see cref="XDefend.Create(Options)"/> with the guard's sink; throws when already attached to a guard.</summary>
    void Attach(ReporterSink sink);

    /// <summary>One rule match; action is "observed" or "blocked".</summary>
    void Event(string ruleId, string action, ReportInfo info);

    /// <summary>Called on every request: a reporter starts a pull when one is due (never waits for it).</summary>
    void Tick();

    /// <summary>Asks the console for its answer now (off the calling thread).</summary>
    void Pull();

    /// <summary>Waits at most timeoutMs for every report still queued or in flight; true when nothing is left.</summary>
    bool Drain(long timeoutMs);
}

/// <summary>
/// The optional slam side of an <see cref="IReporter"/>: a reporter that implements it gets each slam the guard applies
/// (kind "rule_slammed") and each request a slam blocked (kind "slam_blocked"), coalesced one per (kind, source, slam) a
/// minute with a count. Must return at once (request threads).
/// </summary>
public interface ITrapReporter
{
    /// <summary>One slam action.</summary>
    void Trap(string kind, TrapInfo info);
}

/// <summary>
/// What a guard hands its reporter, once: the ONLY way to apply a console answer. <see cref="Apply"/> takes the fields of
/// an answer the reporter has already verified (decoded JSON as .NET values: a dictionary of string keys to string,
/// double, bool, null, a list or a dictionary; only "mode", "disable", "block", "blockSeconds" and "slam" are read) and
/// is safe to call from any thread; <see cref="OnError"/> is the guard's OnError.
/// </summary>
public sealed class ReporterSink
{
    private readonly Action<IReadOnlyDictionary<string, object>> apply;
    private readonly Action<Exception> onError;

    internal ReporterSink(Action<IReadOnlyDictionary<string, object>> apply, Action<Exception> onError)
    {
        this.apply = apply;
        this.onError = onError;
    }

    /// <summary>applies one verified answer (never throws)</summary>
    public void Apply(IReadOnlyDictionary<string, object> answer) { apply(answer); }

    /// <summary>the guard's OnError (never throws)</summary>
    public void OnError(Exception e) { onError(e); }
}

/// <summary>
/// The minimal, PII-light request an <see cref="IReporter"/> gets with each rule match: never a body, a query string, a
/// cookie, a session or any other header. asn 0 / country "" = unknown.
/// </summary>
public sealed class ReportInfo
{
    public ReportInfo(string ip, int asn, string country, string userAgent, string method, string path)
    {
        Ip = ip ?? "";
        Asn = asn;
        Country = country ?? "";
        UserAgent = userAgent ?? "";
        Method = method ?? "";
        Path = path ?? "";
    }

    public string Ip { get; }
    public int Asn { get; }
    public string Country { get; }
    /// <summary>at most 512 characters</summary>
    public string UserAgent { get; }
    public string Method { get; }
    /// <summary>without the query string or any ;params, non-printable bytes dropped, at most 512 characters</summary>
    public string Path { get; }

    public override string ToString() => Method + " " + Path + " from " + Ip;
}

/// <summary>
/// One slam action for an <see cref="ITrapReporter"/>: the same minimal fields as <see cref="ReportInfo"/>, the slam's id
/// as <see cref="Ref"/> ("" when no one slam proved it: an unreadable target) and <see cref="Count"/> = how many times it
/// happened since the last event for that (kind, source, slam).
/// </summary>
public sealed class TrapInfo
{
    public TrapInfo(string ip, int asn, string country, string userAgent, string method, string path, string @ref, int count)
    {
        Ip = ip ?? "";
        Asn = asn;
        Country = country ?? "";
        UserAgent = userAgent ?? "";
        Method = method ?? "";
        Path = path ?? "";
        Ref = @ref ?? "";
        Count = count;
    }

    public string Ip { get; }
    public int Asn { get; }
    public string Country { get; }
    public string UserAgent { get; }
    public string Method { get; }
    public string Path { get; }
    public string Ref { get; }
    public int Count { get; }

    public override string ToString() => Method + " " + Path + " ref=" + Ref + " x" + Count;
}
