namespace SealForge.Application.Dtos;

/// <summary>
/// Read-only list of PKCS#11 module candidates found in the worker's vendor
/// module mount plus the bundled OpenSC module paths. Discovery never loads a
/// candidate; only paths selected in the runtime configuration are scanned.
/// </summary>
public sealed record Pkcs11ModuleCandidatesResponse(
    IReadOnlyList<string> Paths,
    DateTimeOffset CheckedAtUtc,
    IReadOnlyList<string>? BundledPaths = null);
