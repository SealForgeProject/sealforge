using System.Diagnostics;
using System.Security.Cryptography;
using SealForge.Application;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Domain.Enums;
using SealForge.Domain.Security;

namespace SealForge.Worker.Jsign;

/// <summary>
/// V1 signing tool using Jsign with PKCS#11-backed private key access.
///
/// This tool invokes Jsign as a subprocess. It does NOT bundle, embed,
/// or distribute Jsign — the deployer provides Jsign in the worker image.
///
/// Security:
/// - The authorized SigningTarget is revalidated at this trust boundary through
///   <see cref="IKeyAccessProvider"/> before Jsign is invoked, so a stale,
///   revoked or tampered target cannot reach the token.
/// - The SunPKCS11 configuration is always generated from that validated target;
///   no supplied configuration path or certificate label can reroute the
///   certificate.
/// - Commands never contain a raw PIN value (--storepass file: syntax).
///
/// If Jsign executable is missing or not configured, all operations
/// return failure/unavailable results. This tool does NOT fake success.
/// </summary>
public class JsignSigningTool : ISigningTool
{
    private const string PinSecretName = "token_pin";

    private readonly JsignOptions _options;
    private readonly JsignCommandBuilder _commandBuilder;
    private readonly IKeyAccessProvider? _keyAccessProvider;
    private readonly ISecretFileLeaseProvider? _secretFileLeaseProvider;

    /// <summary>
    /// Tracks whether a successful sign command (with timestamp URL)
    /// was executed in the current process session.
    /// TimestampAsync succeeds ONLY if a sign was previously run
    /// with a configured timestamp URL.
    /// </summary>
    private bool _lastSignSucceededWithTimestampUrl;

    public JsignSigningTool(
        JsignOptions options,
        JsignCommandBuilder commandBuilder,
        IKeyAccessProvider? keyAccessProvider = null,
        ISecretFileLeaseProvider? secretFileLeaseProvider = null)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _commandBuilder = commandBuilder ?? throw new ArgumentNullException(nameof(commandBuilder));
        _keyAccessProvider = keyAccessProvider;
        _secretFileLeaseProvider = secretFileLeaseProvider;
    }

    /// <summary>
    /// V1 supported artifact types: .exe, .dll, .msi, .nupkg (VSTO .vsto.zip
    /// bundles use the separate VSTO signing path, not Jsign).
    /// </summary>
    public ArtifactType SupportedArtifacts =>
        ArtifactType.Exe | ArtifactType.Dll | ArtifactType.Msi | ArtifactType.Nupkg;

    /// <summary>
    /// Sign a file using Jsign for exactly one authorized signing target.
    /// Returns failure if Jsign is unavailable, the target cannot be validated
    /// against the token, or the PIN lease cannot be materialized.
    /// Does NOT fake success.
    /// </summary>
    public async Task<SigningResult> SignAsync(
        string filePath,
        ArtifactType artifactType,
        SigningTarget target,
        CancellationToken cancellationToken = default)
    {
        _lastSignSucceededWithTimestampUrl = false;
        var timestampUrl = target?.TimestampUrl;

        if (string.IsNullOrWhiteSpace(_options.ExecutablePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.SIGNING_CONFIGURATION_INVALID,
                "Jsign signing is not configured.",
                "The Jsign executable path is not configured.");
        }

        if (!File.Exists(_options.ExecutablePath))
        {
            return Failure(
                filePath,
                SigningErrorCode.TOOL_UNAVAILABLE,
                "Jsign signing tool is unavailable.",
                $"The configured Jsign executable is unavailable: {_options.ExecutablePath}.");
        }

        if (target is null)
        {
            return Failure(
                filePath,
                SigningErrorCode.SIGNING_CONFIGURATION_INVALID,
                "Jsign signing configuration is incomplete.",
                "The authorized signing target is missing.");
        }

        if (!TimestampAuthorityUrl.TryNormalize(timestampUrl, out var normalizedTimestampUrl, out _) ||
            string.IsNullOrWhiteSpace(normalizedTimestampUrl))
        {
            return Failure(
                filePath,
                SigningErrorCode.SIGNING_CONFIGURATION_INVALID,
                "Timestamp URL is not configured.",
                "Timestamping is mandatory and requires a configured timestamp URL.");
        }
        timestampUrl = normalizedTimestampUrl;

        if (_keyAccessProvider is null)
        {
            return Failure(
                filePath,
                SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE,
                "Signing credential provider is unavailable.",
                "No PKCS#11 key access provider is registered.");
        }

        if (_secretFileLeaseProvider is null)
        {
            return Failure(
                filePath,
                SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE,
                "Signing credential provider is unavailable.",
                "No secret-file lease provider is registered.");
        }

        string? temporaryConfigPath = null;
        SecretFileLease? pinLease = null;
        try
        {
            var validation = await _keyAccessProvider.SelectKeyAsync(target, cancellationToken);
            if (!validation.Success || string.IsNullOrWhiteSpace(validation.CertificateLabel))
            {
                return Failure(
                    filePath,
                    SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE,
                    "Signing key validation failed.",
                    validation.Message ?? "The token certificate alias could not be resolved.");
            }

            pinLease = await _secretFileLeaseProvider.AcquireLeaseAsync(
                PinSecretName,
                target.RegisteredTokenId,
                cancellationToken);
            if (pinLease is null)
            {
                return Failure(
                    filePath,
                    SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE,
                    "PIN secret provider could not materialize a usable secret-file lease.",
                    "The PIN secret provider did not materialize a usable lease.");
            }

            if (validation.SlotId is not { } resolvedSlotId)
            {
                return Failure(
                    filePath,
                    SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE,
                    "Signing key validation failed.",
                    "The live PKCS#11 slot could not be resolved.");
            }

            temporaryConfigPath = Pkcs11JsignConfigurationResolver
                .CreateTemporaryConfigurationFile(target, resolvedSlotId);
            var commandOptions = _options
                .WithPkcs11ConfigPath(temporaryConfigPath)
                .WithPinSecretFilePath(pinLease.FilePath);
            commandOptions.TimestampUrl = timestampUrl;

            var processInfo = _commandBuilder.BuildSignProcess(
                filePath,
                artifactType,
                target,
                validation.CertificateLabel,
                commandOptions);
            var result = await BoundedProcessRunner.RunAsync(
                processInfo, _options.ProcessTimeout, cancellationToken);

            if (!result.Success)
            {
                var errorCode = ClassifySigningFailure(result.CombinedOutput);
                return Failure(
                    filePath,
                    errorCode,
                    GetSigningFailureMessage(errorCode),
                    result.CombinedOutput);
            }

            _lastSignSucceededWithTimestampUrl = !string.IsNullOrEmpty(timestampUrl);

            // Native target metadata; the output signer is independently verified later.
            return new SigningResult(
                filePath,
                true,
                CertificateThumbprint: target.CertificateThumbprint,
                TimestampUrl: timestampUrl,
                CertificateFingerprint: target.CertificateFingerprint,
                KeyId: validation.KeyId);
        }
        catch (OperationCanceledException)
        {
            return Failure(
                filePath,
                SigningErrorCode.OPERATION_CANCELLED,
                "Jsign signing was cancelled.",
                "The signing operation was cancelled.");
        }
        catch (TimeoutException ex)
        {
            return Failure(
                filePath,
                SigningErrorCode.TOOL_EXECUTION_FAILED,
                "Jsign signing command timed out.",
                ex.Message);
        }
        catch (CryptographicException ex)
        {
            return Failure(
                filePath,
                SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE,
                "Signing credential could not be accessed.",
                ex.Message);
        }
        catch (Exception ex)
        {
            return Failure(
                filePath,
                SigningErrorCode.TOOL_EXECUTION_FAILED,
                "Jsign signing command could not be executed.",
                ex.Message);
        }
        finally
        {
            if (pinLease is not null)
            {
                await pinLease.DisposeAsync();
            }

            if (temporaryConfigPath is not null)
            {
                try
                {
                    File.Delete(temporaryConfigPath);
                }
                catch (IOException)
                {
                    // Best-effort cleanup; the file contains no secret material.
                }
                catch (UnauthorizedAccessException)
                {
                    // Best-effort cleanup; do not replace the signing result.
                }
            }
        }
    }

    /// <summary>
    /// Timestamp a previously signed file.
    /// 
    /// Jsign performs timestamping as part of the signing command
    /// (via --tsaurl flag). This method succeeds ONLY if the prior
    /// SignAsync call completed successfully with a timestamp URL
    /// configured. It does NOT fake success — if no prior sign was
    /// executed, it returns an explicit failure.
    /// </summary>
    public Task<TimestampResult> TimestampAsync(string filePath, CancellationToken cancellationToken = default)
    {
        // TimestampAsync can only succeed if a prior SignAsync succeeded
        // with a timestamp URL. If no sign ran, return explicit failure.
        if (!_lastSignSucceededWithTimestampUrl)
        {
            return Task.FromResult(new TimestampResult(
                filePath,
                false,
                "Timestamping was not performed: no prior successful sign command " +
                "with timestamp URL was executed in this process. " +
                "Jsign embeds the timestamp during signing (--tsaurl), so a " +
                "separate timestamp step is not needed when sign succeeds with --tsaurl."));
        }

        // Jsign embeds the timestamp during signing (--tsaurl flag).
        // If the sign command succeeded with --tsaurl, the timestamp
        // is already embedded in the signature. No separate command needed.
        return Task.FromResult(new TimestampResult(filePath, true));
    }

    private static SigningResult Failure(
        string filePath,
        SigningErrorCode errorCode,
        string message,
        string? detail)
    {
        return new SigningResult(
            filePath,
            false,
            message,
            ErrorCode: errorCode,
            Detail: SensitiveDataSanitizer.SanitizeDiagnosticOutput(detail));
    }

    private static SigningErrorCode ClassifySigningFailure(string output)
    {
        return IsTokenAccessFailure(output)
            ? SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE
            : SigningErrorCode.SIGNING_COMMAND_FAILED;
    }

    private static string GetSigningFailureMessage(SigningErrorCode errorCode) =>
        errorCode == SigningErrorCode.SIGNING_CREDENTIAL_UNAVAILABLE
            ? "Signing credential is unavailable."
            : "Jsign signing command failed.";

    private static bool IsTokenAccessFailure(string output)
    {
        if (string.IsNullOrWhiteSpace(output))
            return false;

        return output.Contains("PKCS#11", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("PKCS11", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("CKR_", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("SunPKCS11", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("ProviderException", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("tokenPin", StringComparison.OrdinalIgnoreCase) ||
               output.Contains("--storepass", StringComparison.OrdinalIgnoreCase) ||
               ContainsStandaloneTerm(output, "PIN") ||
               ContainsStandaloneTerm(output, "password");
    }

    private static bool ContainsStandaloneTerm(string value, string term)
    {
        var startIndex = 0;

        while (true)
        {
            var index = value.IndexOf(term, startIndex, StringComparison.OrdinalIgnoreCase);
            if (index < 0)
                return false;

            var isPrefixedByWordCharacter = index > 0 && char.IsLetterOrDigit(value[index - 1]);
            var nextIndex = index + term.Length;
            var isFollowedByWordCharacter = nextIndex < value.Length && char.IsLetterOrDigit(value[nextIndex]);
            if (!isPrefixedByWordCharacter && !isFollowedByWordCharacter)
                return true;

            startIndex = nextIndex;
        }
    }

}
