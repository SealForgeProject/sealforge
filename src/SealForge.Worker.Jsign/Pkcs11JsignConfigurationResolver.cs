using System.Text;
using SealForge.Application.Dtos;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Builds the short-lived SunPKCS11 configuration file for exactly one
/// authorized signing target.
///
/// Jsign 7.x does not accept a raw PKCS#11 module path as a PKCS11 keystore; it
/// needs a SunPKCS11 configuration. The module path is validated (absolute, no
/// control characters) because a path with embedded newlines could inject extra
/// SunPKCS11 attributes. The slot is the live slot resolved from the token
/// serial and manufacturer; there is no first-slot fallback.
/// </summary>
internal static class Pkcs11JsignConfigurationResolver
{
    private const string ProviderName = "SealForge";

    /// <summary>
    /// Writes the per-invocation configuration file. The file contains no PIN
    /// and no private-key material, and is deleted after Jsign exits.
    /// </summary>
    public static string CreateTemporaryConfigurationFile(SigningTarget target, ulong? resolvedSlotId = null)
    {
        ArgumentNullException.ThrowIfNull(target);
        var slotId = resolvedSlotId ?? target.SlotId;

        var modulePath = ValidateResolvedModulePath(
            Pkcs11ModuleCatalog.ResolveExistingTrustedModulePath(
                ValidateModulePath(target.ModulePath)));
        var path = Path.Combine(
            Path.GetTempPath(),
            $"sealforge-pkcs11-{Guid.NewGuid():N}.cfg");

        try
        {
            File.WriteAllText(
                path,
                $"name = {ProviderName}{Environment.NewLine}" +
                $"library = {modulePath}{Environment.NewLine}" +
                $"slot = {slotId}{Environment.NewLine}",
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

            if (OperatingSystem.IsLinux() || OperatingSystem.IsMacOS())
            {
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }

            return path;
        }
        catch
        {
            try
            {
                File.Delete(path);
            }
            catch
            {
                // Preserve the original configuration-file creation error.
            }

            throw;
        }
    }

    private static string ValidateModulePath(string? modulePath)
    {
        var trimmed = modulePath?.Trim();
        if (string.IsNullOrWhiteSpace(trimmed))
            throw new InvalidOperationException(
                "PKCS#11 module path is required to create the SunPKCS11 configuration file.");
        if (!Path.IsPathFullyQualified(trimmed))
            throw new InvalidOperationException(
                "PKCS#11 module path must be an absolute path.");
        return ValidateResolvedModulePath(trimmed);
    }

    private static string ValidateResolvedModulePath(string modulePath)
    {
        if (modulePath.Any(char.IsControl) || modulePath.Contains('"'))
            throw new InvalidOperationException(
                "PKCS#11 module path contains characters that cannot be represented safely in the SunPKCS11 configuration.");

        return modulePath;
    }
}
