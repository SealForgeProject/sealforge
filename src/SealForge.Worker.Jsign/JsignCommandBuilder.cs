using System.Diagnostics;
using SealForge.Application.Dtos;
using SealForge.Domain.Enums;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Builds Jsign command-line arguments for signing.
///
/// Security guarantees:
/// - Commands NEVER contain a raw PIN value (--storepass uses file: syntax).
/// - The keystore is always the per-invocation SunPKCS11 configuration generated
///   from the authorized SigningTarget; a supplied path is refused.
/// - The alias is the token label resolved by the key access provider, never a
///   configured or first-certificate fallback.
///
/// Supported artifact types: .exe, .dll, .msi, .nupkg (VSTO .vsto.zip bundles
/// are handled by the separate VSTO signing path, not Jsign).
/// </summary>
public class JsignCommandBuilder
{
    /// <summary>
    /// Build the ProcessStartInfo for a Jsign signing command. Arguments are
    /// passed through ArgumentList so no shell quoting can reinterpret them.
    /// </summary>
    public virtual ProcessStartInfo BuildSignProcess(
        string filePath,
        ArtifactType artifactType,
        SigningTarget target,
        string certificateAlias,
        JsignOptions options)
    {
        var processInfo = new ProcessStartInfo
        {
            FileName = options.ExecutablePath ?? "jsign",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        foreach (var argument in BuildSignArgs(filePath, artifactType, target, certificateAlias, options))
            processInfo.ArgumentList.Add(argument);

        return processInfo;
    }

    /// <summary>
    /// Build the argument list for a Jsign signing command:
    ///   --keystore {generated config} --storetype PKCS11 --alias {resolved label}
    ///   --tsaurl {tsaUrl} --storepass file:{pinFilePath} {targetFile}
    /// </summary>
    public IReadOnlyList<string> BuildSignArgs(
        string filePath,
        ArtifactType artifactType,
        SigningTarget target,
        string certificateAlias,
        JsignOptions options)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(options);

        var configPath = options.Pkcs11ConfigPath?.Trim();
        if (string.IsNullOrWhiteSpace(configPath))
            throw new InvalidOperationException(
                "The SunPKCS11 configuration generated for the authorized signing target is missing.");
        if (string.IsNullOrWhiteSpace(certificateAlias))
            throw new InvalidOperationException(
                "The validated PKCS#11 certificate alias is required for Jsign.");
        if (string.IsNullOrWhiteSpace(filePath))
            throw new ArgumentException("Artifact path is required.", nameof(filePath));

        var arguments = new List<string>
        {
            "--keystore", configPath,
            "--storetype", "PKCS11",
            "--alias", certificateAlias
        };

        if (!string.IsNullOrEmpty(options.TimestampUrl))
        {
            arguments.Add("--tsaurl");
            arguments.Add(options.TimestampUrl);

            // NuGet package signatures are verified by requiring the RFC 3161
            // timestamp unsigned attribute. Jsign's default Authenticode mode
            // embeds a counterSignature instead, which the NuGet check rejects.
            if (artifactType == ArtifactType.Nupkg)
            {
                arguments.Add("--tsmode");
                arguments.Add("RFC3161");
            }
        }

        // file: syntax keeps the PIN out of process arguments and logs.
        if (!string.IsNullOrEmpty(options.PinSecretFilePath))
        {
            arguments.Add("--storepass");
            arguments.Add($"file:{options.PinSecretFilePath}");
        }

        arguments.Add(filePath);
        return arguments;
    }
}
