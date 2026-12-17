#nullable disable

namespace Xtarwall.XDefend;

/// <summary>Observe (the default: record a match, let the request through) or Block (answer it 403).</summary>
public enum Mode
{
    /// <summary>Record a match and let the request through.</summary>
    Observe,

    /// <summary>Answer a match 403 (429 for a source that keeps matching, 404 / 401 for a decoy).</summary>
    Block,
}
