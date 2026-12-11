namespace SealForge.Worker.Jsign;

/// <summary>
/// Configuration for fail-closed artifact signature verification.
///
/// The configured trust bundle is the CA material imported by the worker
/// entrypoint. It is used explicitly by osslsigncode for Authenticode signer
/// and timestamp-authority chain verification. NuGet verification currently
/// uses the .NET SDK's built-in code-signing roots, not this bundle.
/// </summary>
public sealed class AuthenticodeVerificationOptions
{
    /// <summary>
    /// Path to the osslsigncode executable used for EXE, DLL, and MSI verification.
    /// </summary>
    public string? OsslsigncodeExecutablePath { get; set; }

    /// <summary>
    /// Path to the dotnet CLI used for NuGet package signature verification.
    /// </summary>
    public string? DotnetExecutablePath { get; set; }

    /// <summary>
    /// PEM bundle of trusted certificate authorities for Authenticode signer
    /// chains and NuGet code-signing verification. Rebuilt by the
    /// sealforge-worker-ca-init container from built-in .NET SDK roots plus
    /// operator anchors from trust/code-signing. Never contains TLS/LDAP
    /// anchors.
    /// </summary>
    public string? TrustedCertificateBundlePath { get; set; }

    /// <summary>
    /// PEM bundle of trusted timestamp-authority roots. Required and separate
    /// from the signer bundle; a missing timestamp bundle fails verification
    /// instead of reusing the signer trust anchors.
    /// </summary>
    public string? TimestampCertificateBundlePath { get; set; }

    /// <summary>
    /// Hard upper bound for one osslsigncode/dotnet verification process.
    /// </summary>
    public TimeSpan ProcessTimeout { get; set; } = TimeSpan.FromMinutes(2);
}
