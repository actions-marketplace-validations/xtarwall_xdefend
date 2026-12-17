#nullable disable

namespace Xtarwall.XDefend;

/// <summary>The guard's answer for one request: <see cref="Respond"/> is null when the request goes on to your handler.</summary>
public sealed class Decision
{
    internal static readonly Decision PASS = new Decision(null, null);

    private readonly Response respond;
    private readonly string rule;

    internal Decision(Response respond, string rule)
    {
        this.respond = respond;
        this.rule = rule;
    }

    /// <summary>the answer to send instead of your handler (403, 404 / 401 for a decoy, 429), or null to let the request through</summary>
    public Response Respond => respond;

    /// <summary>the id of the rule that matched (also set in observe mode), or null</summary>
    public string Rule => rule;

    /// <summary>true when <see cref="Respond"/> is not null</summary>
    public bool Blocked => respond != null;

    /// <summary>"pass" or the response, then " rule=&lt;id&gt;" when a rule matched (the Java text).</summary>
    public override string ToString() { return (respond == null ? "pass" : respond.ToString()) + (rule == null ? "" : " rule=" + rule); }
}
