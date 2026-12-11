namespace SealForge.Web.Ui;

/// <summary>
/// A signing job owner. Jobs are submitted either by an interactive user or by an
/// client, so the owner filters present both in one list instead of two
/// dropdowns that each grow without bound.
/// </summary>
public sealed record JobOwnerOption(Guid Id, string Label, bool IsApiClient, bool IsDeleted = false)
{
    /// <summary>Label shown wherever owners of both kinds appear together.</summary>
    public string DisplayLabel =>
        $"{Label} ({(IsApiClient ? "client" : "user")}{(IsDeleted ? ", deleted" : string.Empty)})";
}
