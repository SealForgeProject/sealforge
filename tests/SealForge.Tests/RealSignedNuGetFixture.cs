using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;

namespace SealForge.Tests;

/// <summary>
/// Locates a real NuGet.org repository-signed package from the local NuGet
/// cache and the SDK timestamp bundle, so the verifier can be exercised with
/// the real <c>dotnet nuget verify</c> command and a genuine RFC 3161 token.
/// </summary>
internal static class RealSignedNuGetFixture
{
    public const string TimestampOid = "1.2.840.113549.1.9.16.2.14";

    // bunit is a direct test dependency, so restore always materializes it.
    // The digest keeps the test tied to one real NuGet.org package instead of
    // whichever signed package happens to be newest in the cache.
    private const string PinnedPackageId = "bunit";
    private const string PinnedPackageVersion = "2.15.2";
    private const string PinnedPackageSha256 =
        "516a874c400152b4d5ab0a38a8b892ba8eabab61480f69194a665ffed05b7321";

    public sealed record Fixture(
        string PackagePath,
        string TimestampBundlePath,
        string DotnetPath,
        string SignerFingerprint);

    public static Fixture? Find(out string? unavailableReason)
    {
        try
        {
            return FindCore(out unavailableReason);
        }
        catch (Exception error) when (
            error is IOException or UnauthorizedAccessException or CryptographicException)
        {
            unavailableReason = "The real signed NuGet fixture could not be inspected.";
            return null;
        }
    }

    private static Fixture? FindCore(out string? unavailableReason)
    {
        unavailableReason = null;
        var dotnet = FindDotnet(out var dotnetRoot);
        if (dotnet is null || dotnetRoot is null)
        {
            unavailableReason = "The dotnet CLI or its timestamp trust bundle is unavailable.";
            return null;
        }

        var bundle = FindTimestampBundle(dotnetRoot);
        if (bundle is null)
        {
            unavailableReason = "The SDK timestamp trust bundle is unavailable.";
            return null;
        }

        var package = FindPinnedPackage();
        if (package is null)
        {
            unavailableReason =
                $"The pinned {PinnedPackageId} {PinnedPackageVersion} package is not restored.";
            return null;
        }
        if (!string.Equals(
                Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(package))),
                PinnedPackageSha256,
                StringComparison.OrdinalIgnoreCase))
        {
            unavailableReason = "The pinned NuGet.org package digest does not match.";
            return null;
        }

        var fingerprint = TryReadRepositorySigner(package);
        if (fingerprint is null)
        {
            unavailableReason = "The pinned package is not NuGet.org repository-signed with a timestamp.";
            return null;
        }

        return new Fixture(package, bundle, dotnet, fingerprint);
    }

    private static string? FindPinnedPackage()
    {
        var roots = (Environment.GetEnvironmentVariable("NUGET_PACKAGES") ?? string.Empty)
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Append(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                ".nuget",
                "packages"))
            .Distinct(StringComparer.Ordinal);
        foreach (var root in roots.Where(Directory.Exists))
        {
            var path = Path.Combine(
                root,
                PinnedPackageId,
                PinnedPackageVersion,
                $"{PinnedPackageId}.{PinnedPackageVersion}.nupkg");
            if (File.Exists(path))
                return path;
        }
        return null;
    }

    private static string? FindDotnet(out string? dotnetRoot)
    {
        dotnetRoot = null;
        var candidates = new List<string?>
        {
            Environment.GetEnvironmentVariable("DOTNET_HOST_PATH"),
            Environment.ProcessPath,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".dotnet", "dotnet"),
            "/usr/bin/dotnet",
            "/usr/local/bin/dotnet",
            "/usr/share/dotnet/dotnet"
        };
        foreach (var candidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(candidate) ||
                !string.Equals(Path.GetFileNameWithoutExtension(candidate), "dotnet",
                    StringComparison.OrdinalIgnoreCase) ||
                !File.Exists(candidate))
                continue;

            var resolved = candidate;
            try
            {
                var target = File.ResolveLinkTarget(candidate, returnFinalTarget: true);
                if (target is not null)
                    resolved = target.FullName;
            }
            catch (Exception error) when (
                error is IOException or UnauthorizedAccessException)
            {
                // Keep the unresolved path; the root lookup below will skip it.
            }

            var root = Path.GetDirectoryName(resolved);
            if (root is not null && Directory.Exists(Path.Combine(root, "sdk")))
            {
                dotnetRoot = root;
                return resolved;
            }
        }

        return null;
    }

    private static string? FindTimestampBundle(string dotnetRoot)
    {
        var sdkDirectory = Path.Combine(dotnetRoot, "sdk");
        if (!Directory.Exists(sdkDirectory))
            return null;

        return Directory.EnumerateDirectories(sdkDirectory)
            .OrderByDescending(directory => ParseSdkVersion(Path.GetFileName(directory)))
            .Select(directory => Path.Combine(directory, "trustedroots", "timestampctl.pem"))
            .FirstOrDefault(File.Exists);
    }

    private static Version ParseSdkVersion(string name) =>
        Version.TryParse(name.Split('-')[0], out var version) ? version : new Version(0, 0);

    private static string? TryReadRepositorySigner(string packagePath)
    {
        try
        {
            using var archive = ZipFile.OpenRead(packagePath);
            var entry = archive.GetEntry(".signature.p7s");
            if (entry is null || entry.Length is <= 0 or > 1024 * 1024)
                return null;

            using var stream = entry.Open();
            using var buffer = new MemoryStream((int)entry.Length);
            stream.CopyTo(buffer);
            var cms = new SignedCms();
            cms.Decode(buffer.ToArray());
            if (cms.SignerInfos.Count != 1)
                return null;
            var signer = cms.SignerInfos[0];
            var certificate = signer.Certificate;
            if (certificate is null ||
                !certificate.Subject.Contains(
                    "NuGet.org Repository by Microsoft", StringComparison.OrdinalIgnoreCase) ||
                !signer.UnsignedAttributes.Cast<CryptographicAttributeObject>()
                    .Any(attribute => attribute.Oid.Value == TimestampOid))
                return null;

            return Convert.ToHexString(certificate.GetCertHash(HashAlgorithmName.SHA256));
        }
        catch (Exception error) when (
            error is IOException or InvalidDataException or CryptographicException or
                UnauthorizedAccessException)
        {
            return null;
        }
    }
}

/// <summary>Runs only when a real signed NuGet package and SDK trust bundle exist.</summary>
public sealed class RealSignedNuGetFactAttribute : FactAttribute
{
    public RealSignedNuGetFactAttribute()
    {
        if (RealSignedNuGetFixture.Find(out var reason) is null &&
            Environment.GetEnvironmentVariable("SEALFORGE_REQUIRE_REAL_NUGET_FIXTURE") != "1")
            Skip = reason;
    }
}
