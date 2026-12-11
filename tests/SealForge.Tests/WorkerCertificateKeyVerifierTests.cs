using System.Net;
using System.Net.Http.Json;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Web.Services;

namespace SealForge.Tests;

public sealed class WorkerCertificateKeyVerifierTests
{
    [Fact]
    public async Task VerifyWithPin_PostsPreviewRequestAndReturnsWorkerDecision()
    {
        string? path = null;
        string? body = null;
        var handler = new UiHttpMessageHandler(request =>
        {
            path = request.RequestUri?.AbsolutePath;
            body = request.Content?.ReadAsStringAsync().GetAwaiter().GetResult();
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new KeyAccessResult(
                    true,
                    "01",
                    CertificateLabel: "Release"))
            };
        });
        var verifier = new WorkerCertificateKeyVerifier(new HttpClient(handler)
        {
            BaseAddress = new Uri("http://worker.test/")
        });
        var target = new SigningTarget(
            Guid.NewGuid(),
            Guid.NewGuid(),
            "/usr/lib/pkcs11/libeToken.so",
            1,
            "SERIAL",
            "Vendor",
            "AABB",
            new string('A', 64),
            "Release",
            "01");

        var result = await verifier.VerifyWithPinAsync(
            target,
            new EncryptedPinBlob("key", "wrapped", "nonce", "cipher"));

        Assert.True(result.Success);
        Assert.Equal("/api/v1/certificates/validate-preview", path);
        Assert.Contains("\"ciphertext\":\"cipher\"", body, StringComparison.Ordinal);
    }
    [Fact]
    public async Task VerifyMigrationTarget_PostsMigrationRouteAndReturnsWorkerDecision()
    {
        string? path = null;
        var handler = new UiHttpMessageHandler(request =>
        {
            path = request.RequestUri?.AbsolutePath;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = JsonContent.Create(new KeyAccessResult(
                    true,
                    "01",
                    CertificateLabel: "Release"))
            };
        });
        var verifier = new WorkerCertificateKeyVerifier(new HttpClient(handler)
        {
            BaseAddress = new Uri("http://worker.test/")
        });
        var target = new SigningTarget(
            Guid.NewGuid(),
            Guid.NewGuid(),
            "/usr/lib/pkcs11/libeToken.so",
            1,
            "SERIAL",
            "Vendor",
            "AABB",
            new string('A', 64),
            "Release",
            "01");

        var result = await verifier.VerifyMigrationTargetAsync(target);

        Assert.True(result.Success);
        Assert.Equal("/api/v1/certificates/validate-migration", path);
    }

}
