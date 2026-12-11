using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Tests;

public sealed class SigningPermissionDomainTests
{
    [Fact]
    public void Permission_BindsExactlyOnePrincipalAndAnEnrolledCertificate()
    {
        var permission = new SigningAssignment("Release");
        var user = Guid.NewGuid();
        var certificate = Guid.NewGuid();
        permission.Configure("Release", user, null, certificate, true);
        Assert.Equal(certificate, permission.TokenCertificateId);
        Assert.Throws<ArgumentException>(() => permission.Configure("Release", user, Guid.NewGuid(), certificate, true));
        Assert.Throws<ArgumentException>(() => permission.Configure("Release", user, null, Guid.Empty, true));
    }

    [Fact]
    public void Job_KeepsPermissionRevisionAndCertificateIdentityImmutable()
    {
        var token = new RegisteredToken(7, "/usr/lib/pkcs11/vendor.so", "Token", "serial-1", "Vendor");
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=Release", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var x509 = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        var certificate = new TokenCertificate(token.Id, "release", x509.RawData, "01");
        var permission = new SigningAssignment("Release");
        permission.Configure("Release", Guid.NewGuid(), null, certificate.Id, true);
        var job = new SigningJob("app.exe", ArtifactType.Exe);
        job.BindPermission(permission, certificate, token);
        var revision = job.PermissionRevision;
        Assert.Equal(permission.UserId, job.UserId);
        Assert.Null(job.ApiClientId);
        Assert.Equal(certificate.Fingerprint, job.CertificateFingerprint);
        Assert.Throws<InvalidOperationException>(() => job.BindPermission(permission, certificate, token));
        permission.Configure("Release", permission.UserId, null, certificate.Id, false);
        permission.Configure("Release", permission.UserId, null, certificate.Id, true);
        Assert.NotEqual(permission.Revision, revision);
        Assert.Equal(revision, job.PermissionRevision);
    }

    [Fact]
    public void Job_PermissionCannotReplaceAnAlreadyAssignedUser()
    {
        var token = SigningTestInventory.Token();
        var certificate = SigningTestInventory.Certificate(token);
        var permission = SigningTestInventory.Permission(certificate, userId: Guid.NewGuid());
        var job = new SigningJob("app.exe", ArtifactType.Exe);
        var owner = Guid.NewGuid();
        job.AssignToUser(owner);
        Assert.Throws<InvalidOperationException>(() => job.BindPermission(permission, certificate, token));
        Assert.Equal(owner, job.UserId);
        Assert.Null(job.SigningAssignmentId);
    }

    [Fact]
    public void Token_RequiresStableIdentityAndCannotHideModuleConfigurationInjection()
    {
        Assert.Throws<ArgumentException>(() => new RegisteredToken(0, "/module.so", "Token", "", "Vendor"));
        Assert.Throws<ArgumentException>(() => new RegisteredToken(0, "/module.so\nslot=1", "Token", "serial", "Vendor"));
        Assert.Throws<ArgumentException>(() => new RegisteredToken(0, "/module.txt", "Token", "serial", "Vendor"));
        Assert.Throws<ArgumentException>(() => new RegisteredToken(
            0, "/usr/lib/pkcs11/libeToken.so.10.9.6885", "Token", "serial", "Vendor"));
    }
}
