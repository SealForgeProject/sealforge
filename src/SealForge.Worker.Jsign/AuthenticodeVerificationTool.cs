using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using SealForge.Application.Interfaces;
using SealForge.Domain.Enums;
using SealForge.Domain.Security;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Fail-closed verification for the artifact formats supported by the signing
/// pipeline. EXE, DLL, and MSI use osslsigncode to validate the Authenticode
/// signature, signer chain, and timestamp-authority chain. NUPKG uses
/// <c>dotnet nuget verify --all</c> for the package signature and certificate
/// chain, then requires an RFC 3161 timestamp unsigned attribute in
/// <c>.signature.p7s</c>. NuGet's CLI accepts untimestamped packages by
/// default, so the explicit check is mandatory for fail-closed behavior.
/// </summary>
public sealed class AuthenticodeVerificationTool : IVerificationTool
{
    private static readonly ArtifactType SupportedArtifactTypes =
        ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

    private readonly AuthenticodeVerificationOptions _options;
    private readonly ILogger<AuthenticodeVerificationTool> _logger;
    private readonly TrustBundleStatusProvider _trustBundleStatusProvider;

    public AuthenticodeVerificationTool(AuthenticodeVerificationOptions options)
        : this(
            options,
            NullLogger<AuthenticodeVerificationTool>.Instance,
            new TrustBundleStatusProvider(options))
    {
    }

    public AuthenticodeVerificationTool(
        AuthenticodeVerificationOptions options,
        ILogger<AuthenticodeVerificationTool> logger,
        TrustBundleStatusProvider? trustBundleStatusProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _logger = logger ?? throw new ArgumentNullException(nameof(logger));
        _trustBundleStatusProvider = trustBundleStatusProvider ?? new TrustBundleStatusProvider(_options);
    }

    public ArtifactType SupportedArtifacts => SupportedArtifactTypes;

    public async Task<VerificationResult> VerifyAsync(
        string filePath,
        ArtifactType artifactType,
        string expectedCertificateFingerprint,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.INPUT_ARTIFACT_NOT_FOUND,
                "Artifact verification input file was not found.",
                "The artifact input path could not be resolved.");
        }

        if ((SupportedArtifacts & artifactType) != artifactType || !IsSingleArtifactType(artifactType))
        {
            return Failure(
                filePath,
                SigningErrorCode.UNSUPPORTED_ARTIFACT_TYPE,
                "Artifact type is not supported for signature verification.",
                $"Artifact type '{artifactType}' is not supported by the verification tool.");
        }

        if (string.IsNullOrWhiteSpace(_options.TrustedCertificateBundlePath) ||
            !File.Exists(_options.TrustedCertificateBundlePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.TRUST_BUNDLE_UNAVAILABLE,
                "Artifact verification trust bundle is unavailable.",
                "The configured verification trust bundle is unavailable.");
        }

        if (expectedCertificateFingerprint is not { Length: 64 } || !expectedCertificateFingerprint.All(char.IsAsciiHexDigit))
            return Failure(filePath, SigningErrorCode.SIGNING_TARGET_MISMATCH,
                "The authorized signer fingerprint is invalid.", "A complete certificate SHA-256 fingerprint is required.");

        try
        {
            return artifactType switch
            {
                ArtifactType.Exe or ArtifactType.Dll or ArtifactType.Msi =>
                    await VerifyAuthenticodeAsync(filePath, expectedCertificateFingerprint, cancellationToken),
                ArtifactType.Nupkg =>
                    await VerifyNuGetPackageAsync(filePath, expectedCertificateFingerprint, cancellationToken),
                _ => Failure(
                    filePath,
                    SigningErrorCode.UNSUPPORTED_ARTIFACT_TYPE,
                    "Artifact type is not supported for signature verification.",
                    $"Artifact type '{artifactType}' is not supported by the verification tool.")
            };
        }
        catch (OperationCanceledException)
        {
            return Failure(
                filePath,
                SigningErrorCode.OPERATION_CANCELLED,
                "Artifact verification was cancelled.",
                "The verification operation was cancelled.");
        }
        catch (Exception ex)
        {
            return Failure(
                filePath,
                SigningErrorCode.TOOL_EXECUTION_FAILED,
                "Artifact verification command could not be executed.",
                ex.Message);
        }
    }

    private async Task<VerificationResult> VerifyAuthenticodeAsync(
        string filePath,
        string expectedCertificateFingerprint,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(_options.OsslsigncodeExecutablePath) ||
            !File.Exists(_options.OsslsigncodeExecutablePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.TOOL_UNAVAILABLE,
                "Authenticode verification tool is unavailable.",
                "The configured osslsigncode executable is unavailable.");
        }

        var timestampBundlePath = _options.TimestampCertificateBundlePath;
        if (string.IsNullOrWhiteSpace(timestampBundlePath) || !File.Exists(timestampBundlePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.TRUST_BUNDLE_UNAVAILABLE,
                "Timestamp verification trust bundle is unavailable.",
                "The configured timestamp trust bundle is unavailable.");
        }

        var startInfo = CreateProcessStartInfo(_options.OsslsigncodeExecutablePath);
        startInfo.ArgumentList.Add("verify");
        startInfo.ArgumentList.Add("-require-leaf-hash");
        startInfo.ArgumentList.Add("sha256:" + expectedCertificateFingerprint);
        startInfo.ArgumentList.Add("-in");
        startInfo.ArgumentList.Add(filePath);
        startInfo.ArgumentList.Add("-CAfile");
        startInfo.ArgumentList.Add(_options.TrustedCertificateBundlePath!);
        startInfo.ArgumentList.Add("-TSA-CAfile");
        startInfo.ArgumentList.Add(timestampBundlePath);

        var result = await BoundedProcessRunner.RunAsync(startInfo, _options.ProcessTimeout, cancellationToken);
        if (result.OutputTruncated)
        {
            _logger.LogWarning(
                "Authenticode verification output exceeded the capture limit for {FilePath}; result is indeterminate.",
                filePath);
            return Failure(
                filePath,
                SigningErrorCode.VERIFICATION_INDETERMINATE,
                "Authenticode verification output was truncated; the result cannot be trusted.",
                "The verifier produced more output than the worker captures.");
        }

        if (!result.Success)
        {
            var errorCode = ClassifyAuthenticodeFailure(result.CombinedOutput);
            _logger.LogWarning(
                "Authenticode verification command failed (exit code non-zero) for {FilePath}: {Detail}",
                filePath,
                SanitizeProcessOutputForLogging(result.CombinedOutput));
            return await FailureAsync(
                filePath,
                errorCode,
                GetAuthenticodeFailureMessage(errorCode),
                result.CombinedOutput,
                cancellationToken);
        }

        if (HasVerificationStatus(result.CombinedOutput, "Signature verification", "failed"))
        {
            var errorCode = ClassifyAuthenticodeFailure(result.CombinedOutput);
            _logger.LogWarning(
                "Authenticode signer certificate-chain verification failed for {FilePath}: {Detail}",
                filePath,
                SanitizeProcessOutputForLogging(result.CombinedOutput));
            return await FailureAsync(
                filePath,
                errorCode,
                GetAuthenticodeFailureMessage(errorCode),
                result.CombinedOutput,
                cancellationToken);
        }

        if (!HasVerificationStatus(result.CombinedOutput, "Signature verification", "ok"))
        {
            _logger.LogWarning(
                "Authenticode signer certificate-chain verification did not succeed for {FilePath}: {Detail}",
                filePath,
                SanitizeProcessOutputForLogging(result.CombinedOutput));
            return Failure(
                filePath,
                SigningErrorCode.VERIFICATION_INDETERMINATE,
                "Authenticode signer certificate-chain verification did not succeed.",
                result.CombinedOutput);
        }

        if (HasVerificationStatus(
                result.CombinedOutput,
                "Timestamp Server Signature verification",
                "failed"))
        {
            _logger.LogWarning(
                "Authenticode timestamp verification failed for {FilePath}: {Detail}",
                filePath,
                SanitizeProcessOutputForLogging(result.CombinedOutput));
            return Failure(
                filePath,
                SigningErrorCode.TIMESTAMP_UNTRUSTED,
                "Authenticode timestamp verification failed.",
                result.CombinedOutput);
        }

        if (!HasVerificationStatus(
                result.CombinedOutput,
                "Timestamp Server Signature verification",
                "ok"))
        {
            _logger.LogWarning(
                "Authenticode timestamp verification did not succeed for {FilePath}: {Detail}",
                filePath,
                SanitizeProcessOutputForLogging(result.CombinedOutput));
            return Failure(
                filePath,
                SigningErrorCode.TIMESTAMP_UNTRUSTED,
                "Authenticode timestamp verification did not succeed.",
                result.CombinedOutput);
        }

        return new VerificationResult(
            filePath,
            true,
            "Authenticode signer certificate-chain and timestamp verification succeeded.");
    }

    private async Task<VerificationResult> VerifyNuGetPackageAsync(
        string filePath,
        string expectedCertificateFingerprint,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(_options.DotnetExecutablePath) ||
            !File.Exists(_options.DotnetExecutablePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.TOOL_UNAVAILABLE,
                "NuGet package verification tool is unavailable.",
                "The configured dotnet executable is unavailable.");
        }

        var timestampBundlePath = _options.TimestampCertificateBundlePath;
        if (string.IsNullOrWhiteSpace(timestampBundlePath) || !File.Exists(timestampBundlePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.TRUST_BUNDLE_UNAVAILABLE,
                "Timestamp verification trust bundle is unavailable.",
                "The configured timestamp trust bundle is unavailable.");
        }

        var startInfo = CreateProcessStartInfo(_options.DotnetExecutablePath);
        startInfo.ArgumentList.Add("nuget");
        startInfo.ArgumentList.Add("verify");
        startInfo.ArgumentList.Add(filePath);
        startInfo.ArgumentList.Add("--all");
        startInfo.ArgumentList.Add("--certificate-fingerprint");
        startInfo.ArgumentList.Add(expectedCertificateFingerprint);

        var result = await BoundedProcessRunner.RunAsync(startInfo, _options.ProcessTimeout, cancellationToken);
        if (result.OutputTruncated)
        {
            _logger.LogWarning(
                "NuGet verification output exceeded the capture limit for {FilePath}; result is indeterminate.",
                filePath);
            return Failure(
                filePath,
                SigningErrorCode.VERIFICATION_INDETERMINATE,
                "NuGet verification output was truncated; the result cannot be trusted.",
                "The verifier produced more output than the worker captures.");
        }

        if (result.Success)
        {
            if (!NuGetTimestampTrustVerifier.TryVerify(filePath, timestampBundlePath, out var timestampError))
            {
                _logger.LogWarning(
                    "NuGet package timestamp is not trusted for {FilePath}: {Detail}",
                    filePath,
                    timestampError);
                return Failure(
                    filePath,
                    SigningErrorCode.TIMESTAMP_UNTRUSTED,
                    "NuGet package signature timestamp could not be verified against the configured trust bundle.",
                    timestampError);
            }

            return new VerificationResult(
                filePath,
                true,
                "NuGet package signature, certificate-chain, and RFC 3161 timestamp verification succeeded.");
        }

        var errorCode = ClassifyNuGetFailure(result.CombinedOutput);
        _logger.LogWarning(
            "NuGet package verification command failed for {FilePath}: {Detail}",
            filePath,
            SanitizeProcessOutputForLogging(result.CombinedOutput));
        return await FailureAsync(
            filePath,
            errorCode,
            "NuGet package signature verification failed.",
            result.CombinedOutput,
            cancellationToken);
    }

    private static ProcessStartInfo CreateProcessStartInfo(string executablePath) => new()
    {
        FileName = executablePath,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
        UseShellExecute = false,
        CreateNoWindow = true
    };

    private static bool IsSingleArtifactType(ArtifactType artifactType) =>
        artifactType is ArtifactType.Exe or ArtifactType.Dll or ArtifactType.Msi or ArtifactType.Nupkg;

    private static bool HasVerificationStatus(string output, string verificationName, string status)
    {
        var expected = $"{verificationName}: {status}";
        return output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)
            .Any(line => line.Trim().Equals(expected, StringComparison.OrdinalIgnoreCase));
    }

    private async Task<VerificationResult> FailureAsync(
        string filePath,
        SigningErrorCode errorCode,
        string message,
        string? detail,
        CancellationToken cancellationToken)
    {
        var sanitizedDetail = SensitiveDataSanitizer.SanitizeDiagnosticOutput(detail);
        if (errorCode == SigningErrorCode.TRUST_ANCHOR_NOT_FOUND)
        {
            var trustBundleSummary = await _trustBundleStatusProvider.GetSummaryAsync(cancellationToken);
            var trustAnchorDetail =
                $"Signer certificate has no trusted anchor in bundle ({trustBundleSummary.CaCount} CAs).";
            sanitizedDetail = $"{trustAnchorDetail}\n{sanitizedDetail}";
        }

        return new VerificationResult(
            filePath,
            false,
            message,
            ErrorCode: errorCode,
            Detail: sanitizedDetail);
    }

    private static VerificationResult Failure(
        string filePath,
        SigningErrorCode errorCode,
        string message,
        string? detail)
    {
        return new VerificationResult(
            filePath,
            false,
            message,
            ErrorCode: errorCode,
            Detail: SensitiveDataSanitizer.SanitizeDiagnosticOutput(detail));
    }

    private static string SanitizeProcessOutputForLogging(string output) =>
        SensitiveDataSanitizer.SanitizeDiagnosticOutput(output);

    private static SigningErrorCode ClassifyAuthenticodeFailure(string output)
    {
        if (HasVerificationStatus(output, "Timestamp Server Signature verification", "failed"))
            return SigningErrorCode.TIMESTAMP_UNTRUSTED;

        if (ContainsTrustAnchorFailure(output))
            return SigningErrorCode.TRUST_ANCHOR_NOT_FOUND;

        if (HasVerificationStatus(output, "Signature verification", "failed") ||
            output.Contains("certificate chain", StringComparison.OrdinalIgnoreCase) ||
            output.Contains("certificate verify", StringComparison.OrdinalIgnoreCase))
        {
            return SigningErrorCode.CHAIN_BROKEN;
        }

        return SigningErrorCode.TOOL_EXECUTION_FAILED;
    }

    private static SigningErrorCode ClassifyNuGetFailure(string output)
    {
        if (output.Contains("timestamp", StringComparison.OrdinalIgnoreCase))
            return SigningErrorCode.TIMESTAMP_UNTRUSTED;

        if (ContainsTrustAnchorFailure(output))
            return SigningErrorCode.TRUST_ANCHOR_NOT_FOUND;

        if (output.Contains("certificate chain", StringComparison.OrdinalIgnoreCase) ||
            output.Contains("certificate", StringComparison.OrdinalIgnoreCase))
        {
            return SigningErrorCode.CHAIN_BROKEN;
        }

        return SigningErrorCode.PACKAGE_SIGNATURE_INVALID;
    }

    private static bool ContainsTrustAnchorFailure(string output)
    {
        return output.Contains("unable to get local issuer certificate", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("unable to get issuer certificate", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("unable to verify the first certificate", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("self-signed certificate", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("untrusted root", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("trust anchor", StringComparison.OrdinalIgnoreCase);
    }

    private static string GetAuthenticodeFailureMessage(SigningErrorCode errorCode) =>
        errorCode switch
        {
            SigningErrorCode.TIMESTAMP_UNTRUSTED => "Authenticode timestamp verification failed.",
            SigningErrorCode.TRUST_ANCHOR_NOT_FOUND or SigningErrorCode.CHAIN_BROKEN =>
                "Authenticode signer certificate-chain verification failed.",
            _ => "Authenticode verification command failed."
        };

}
