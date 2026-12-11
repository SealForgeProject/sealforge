using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;

namespace SealForge.Tests;

/// <summary>
/// Builds a NuGet package whose CMS signature carries a real RFC 3161 token so
/// the worker-side timestamp trust verifier can be exercised without a TSA.
/// </summary>
internal static class NuGetTestPackageFactory
{
    public const string TimestampOid = "1.2.840.113549.1.9.16.2.14";

    public static async Task<string> CreateTimestampedAsync(string root, string packagePath)
    {
        Directory.CreateDirectory(root);
        var (rootKey, rootCert) = await CreateAuthorityAsync(
            root, "tsa-root", "SealForge Test TSA Root");
        var tsaKey = Path.Combine(root, "tsa.key");
        var tsaRequest = Path.Combine(root, "tsa.csr");
        var tsaCert = Path.Combine(root, "tsa.crt");
        var extensions = Path.Combine(root, "tsa-ext.cnf");
        await File.WriteAllTextAsync(extensions, """
            basicConstraints=critical,CA:FALSE
            keyUsage=critical,digitalSignature
            extendedKeyUsage=critical,timeStamping
            """);
        await RunAsync("openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
            "-keyout", tsaKey, "-out", tsaRequest, "-subj", "/CN=SealForge Test TSA");
        await RunAsync("openssl", "x509", "-req", "-in", tsaRequest,
            "-CA", rootCert, "-CAkey", rootKey, "-CAcreateserial",
            "-out", tsaCert, "-days", "2", "-extfile", extensions);

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest(
            "CN=SealForge Test Signer", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));
        var content = new ContentInfo(new byte[] { 0x01 });

        var unsignedCms = new SignedCms(content);
        unsignedCms.ComputeSignature(new CmsSigner(certificate));
        var signaturePath = Path.Combine(root, "signer.sig");
        await File.WriteAllBytesAsync(signaturePath, unsignedCms.SignerInfos[0].GetSignature());

        var queryPath = Path.Combine(root, "request.tsq");
        var responsePath = Path.Combine(root, "response.tsr");
        await RunAsync("openssl", "ts", "-query", "-data", signaturePath, "-sha256", "-cert",
            "-out", queryPath);
        await RunAsync("openssl", "ts", "-reply", "-queryfile", queryPath,
            "-signer", tsaCert, "-inkey", tsaKey, "-chain", tsaCert,
            "-token_out", "-out", responsePath);

        var cms = new SignedCms(content);
        var signer = new CmsSigner(certificate);
        signer.UnsignedAttributes.Add(new AsnEncodedData(
            new Oid(TimestampOid, "RFC 3161 timestamp"),
            await File.ReadAllBytesAsync(responsePath)));
        cms.ComputeSignature(signer);

        await using var stream = File.Create(packagePath);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Create);
        var entry = archive.CreateEntry(".signature.p7s");
        await using var entryStream = entry.Open();
        await entryStream.WriteAsync(cms.Encode());

        return rootCert;
    }

    public static async Task<string> CreateUnrelatedAuthorityAsync(string root)
    {
        Directory.CreateDirectory(root);
        var (_, certificate) = await CreateAuthorityAsync(
            root, "other-root", "SealForge Unrelated TSA Root");
        return certificate;
    }

    private static async Task<(string Key, string Certificate)> CreateAuthorityAsync(
        string root,
        string prefix,
        string subject)
    {
        var key = Path.Combine(root, prefix + ".key");
        var certificate = Path.Combine(root, prefix + ".crt");
        await RunAsync("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key, "-out", certificate, "-days", "2",
            "-subj", "/CN=" + subject,
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign");
        return (key, certificate);
    }

    private static async Task RunAsync(string fileName, params string[] arguments)
    {
        var startInfo = new ProcessStartInfo(fileName)
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException($"Could not start {fileName}.");
        await process.WaitForExitAsync();
        if (process.ExitCode != 0)
            throw new InvalidOperationException(
                $"{fileName} failed: {await process.StandardError.ReadToEndAsync()}");
    }
}
