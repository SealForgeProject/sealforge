using System.Security.Cryptography;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Scanners;
using SealForge.Infrastructure.Logging;
using SealForge.Infrastructure.Services;
using SealForge.Infrastructure.Storage;
using SealForge.Worker.Jsign;

// SealForge Worker — background signing service with an internal status API.
// The status API is exposed only on the Docker network; it is not published
// through a host port or the reverse proxy.

internal static class WorkerProgram
{
    public static async Task Main(string[] args)
    {
        if ((args.Length == 1 || args.Length == 2) &&
            string.Equals(args[0], LibPcscReachabilityProbe.ChildArgument, StringComparison.Ordinal))
        {
            Environment.ExitCode = Pkcs11TokenSlotChildProcess.RunPcscReachability(
                args.Length == 2 ? args[1] : null);
            return;
        }

        if (args.Length == 2 &&
            string.Equals(args[0], IsolatedPkcs11TokenSlotChildProcess.ChildArgument, StringComparison.Ordinal))
        {
            Environment.ExitCode = Pkcs11TokenSlotChildProcess.Run(args[1]);
            return;
        }

        if (args.Length >= 2 &&
            string.Equals(args[0], IsolatedPkcs11StatusChildProcess.ChildArgument, StringComparison.Ordinal))
        {
            Environment.ExitCode = Pkcs11StatusChildRunner.Run(args[1..]);
            return;
        }

        var builder = WebApplication.CreateBuilder(args);

// Provisioned secrets (INTERNAL_API_SECRET) are written by the one-shot
// sealforge-secret-init service into the shared app-secrets volume.
// AddKeyPerFile maps Worker__InternalApiSecret -> Worker:InternalApiSecret;
// env vars still win when both are present (local dev overrides).
builder.Configuration.AddKeyPerFile(
    directoryPath: "/run/sealforge-secrets",
    optional: true,
    reloadOnChange: false);

var statusApiPort = builder.Configuration.GetValue("Worker:StatusApiPort", 8081);
builder.WebHost.ConfigureKestrel(options => options.ListenAnyIP(statusApiPort));

// Keep background-service stdout in the same structured JSON format as Web.
builder.Logging.AddSealForgeJsonConsole();

// ── Persistence ──────────────────────────────────────────────
var connectionString = builder.Configuration.GetConnectionString("SealForgeDb");
if (!string.IsNullOrEmpty(connectionString))
{
    builder.Services.AddDbContext<SealForgeDbContext>(options =>
        options.UseNpgsql(connectionString));
}
builder.Services.AddSingleton<IDatabaseLockService, PostgresDatabaseLockService>();
builder.Services.AddSingleton<IRuntimeConfigurationService, RuntimeConfigurationService>();

// ── Queue ────────────────────────────────────────────────────
builder.Services.AddTransient<SigningJobQueueService>();
builder.Services.AddScoped<IAuditService, ScopedAuditService>();
builder.Services.AddScoped(serviceProvider => new StaleProcessingJobRecoveryService(
    serviceProvider.GetRequiredService<SealForgeDbContext>(),
    serviceProvider.GetRequiredService<IArtifactStorage>(),
    serviceProvider.GetRequiredService<IVerificationTool>(),
    serviceProvider.GetRequiredService<ISigningPermissionAuthorizationService>(),
    serviceProvider.GetRequiredService<ILogger<StaleProcessingJobRecoveryService>>(),
    serviceProvider.GetRequiredService<IDatabaseLockService>(),
    serviceProvider.GetRequiredService<IConfiguration>()["Worker:NupkgWorkspacePath"]
        ?? Path.Combine(
            serviceProvider.GetRequiredService<IConfiguration>()["Worker:ProcessingStoragePath"]
                ?? "/var/lib/sealforge/processing",
            "nupkg-work")));

// ── Processor ────────────────────────────────────────────────
// The inner-package workspace lives inside the worker-private processing
// volume, never on the worker's tmpfs /tmp, which is RAM. An explicit factory
// is required because the optional constructor parameters cannot be resolved
// by the container.
var processingStoragePath = builder.Configuration["Worker:ProcessingStoragePath"]
    ?? "/var/lib/sealforge/processing";
var nupkgWorkspacePath = builder.Configuration["Worker:NupkgWorkspacePath"]
    ?? Path.Combine(processingStoragePath, "nupkg-work");
builder.Services.AddTransient(serviceProvider => new SigningJobProcessor(
    serviceProvider.GetRequiredService<IArtifactScanner>(),
    serviceProvider.GetRequiredService<IKeyAccessProvider>(),
    serviceProvider.GetRequiredService<ISigningTool>(),
    serviceProvider.GetRequiredService<IVerificationTool>(),
    serviceProvider.GetRequiredService<IArtifactStorage>(),
    serviceProvider.GetRequiredService<ISigningPermissionAuthorizationService>(),
    serviceProvider.GetRequiredService<IAuditService>(),
    serviceProvider.GetService<ISecretFileLeaseProvider>(),
    new NupkgInnerSigningPreflight(),
    NupkgInnerSigningLimits.Default,
    nupkgWorkspacePath,
    runtimeConfiguration: serviceProvider.GetService<IRuntimeConfigurationService>(),
    progressSink: serviceProvider.GetService<IJobProgressSink>(),
    vstoSigningTool: serviceProvider.GetRequiredService<IVstoSigningTool>(),
    vstoVerificationTool: serviceProvider.GetRequiredService<IVstoVerificationTool>()));

// ── Scanners ─────────────────────────────────────────────────
builder.Services.AddSingleton<IArtifactScanner, NoOpScanner>();

// ── Storage ──────────────────────────────────────────────────
var artifactStoragePath = builder.Configuration["Worker:ArtifactStoragePath"]
    ?? "/var/lib/sealforge/artifacts";
builder.Services.AddSingleton<IArtifactStorage>(
    _ => new LocalArtifactStorage(
        artifactStoragePath,
        builder.Configuration["Worker:ProcessingStoragePath"]
            ?? "/var/lib/sealforge/processing"));

// ── Jsign Configuration ─────────────────────────────────────
// Jsign is bundled in the worker image at a pinned path
// (see deploy/docker/worker/Dockerfile, JSIGN_VERSION + JSIGN_SHA256).
// The executable path is intentionally NOT a configuration source.
var jsignOptions = new JsignOptions
{
    ExecutablePath = "/usr/local/bin/jsign",
    PcscSocketPath = builder.Configuration["Worker:PcscSocketPath"]
        ?? builder.Configuration["PCSCLITE_CSOCK_NAME"]
};
builder.Services.AddSingleton(jsignOptions);
builder.Services.AddSingleton<WorkerTokenConfigurationResolver>();
builder.Services.AddSingleton<JsignCommandBuilder>();

// ── Encrypted PIN store ──────────────────────────────────────
// The private RSA-2048 key is generated inside EncryptedPinStore and remains
// process-local unless the registered token enables persistence. Only encrypted AES-GCM
// blobs and, when explicitly enabled, the owner-read-only PKCS#8 key are written
// to the mounted store. The store is the ONLY secret-file lease provider:
// the legacy plaintext token_pin file flow was removed — the browser-encrypted
// blob (Admin Tokens UI) is the single PIN provisioning path.
var encryptedPinStoreOptions = new EncryptedPinStoreOptions
{
    BlobPath = builder.Configuration["Worker:EncryptedPinStorePath"]
        ?? "/var/lib/sealforge/pin/encrypted-pin.blob",
    ZeroizedMarkerPath = builder.Configuration["Worker:PinZeroizedMarkerPath"]
        ?? "/var/lib/sealforge/pin-state/zeroized",
    FallbackZeroizedMarkerPath = builder.Configuration["Worker:PinFallbackZeroizedMarkerPath"]
        ?? "/var/lib/sealforge/processing/pin-zeroized",
    LeaseDirectory = builder.Configuration["Worker:SecretLeaseDirectory"]
        ?? "/dev/shm/sealforge-leases"
};
builder.Services.AddSingleton(encryptedPinStoreOptions);
builder.Services.AddSingleton<EncryptedPinStore>(sp => new EncryptedPinStore(
    encryptedPinStoreOptions,
    configurationResolver: sp.GetRequiredService<WorkerTokenConfigurationResolver>()));
builder.Services.AddSingleton<IEncryptedPinStore>(sp =>
    sp.GetRequiredService<EncryptedPinStore>());
builder.Services.AddSingleton<ISecretFileLeaseProvider>(sp =>
    sp.GetRequiredService<EncryptedPinStore>());

// HttpClient for TSA reachability probe (short timeout, internal only)
builder.Services.AddHttpClient("TimestampProbe", client =>
{
    client.Timeout = TimeSpan.FromSeconds(5);
    client.DefaultRequestHeaders.UserAgent.ParseAdd("SealForge-Worker-HealthProbe/1.0");
});

builder.Services.AddSingleton<IJobProgressSink, JobProgressSink>();

builder.Services.AddSingleton<HardwareTokenStatusProbe>();
builder.Services.AddSingleton<IPkcs11TokenSlotChildProcess, IsolatedPkcs11TokenSlotChildProcess>();
builder.Services.AddSingleton<IPkcs11StatusChildProcess, IsolatedPkcs11StatusChildProcess>();
builder.Services.AddSingleton<IPcscReachabilityProbe, LibPcscReachabilityProbe>();
builder.Services.AddSingleton<Pkcs11TokenSlotScanner>();

// Both bundles are operator-approved inputs built by the one-shot CA init
// container. There is deliberately no fallback: an unset path must not
// silently widen trust to the system TLS store, and a missing timestamp
// bundle must not reuse the signer bundle.
var verificationTrustStorePath = builder.Configuration["Worker:VerificationTrustStorePath"];
var timestampTrustStorePath = builder.Configuration["Worker:TimestampTrustStorePath"];
if (string.IsNullOrWhiteSpace(verificationTrustStorePath) ||
    string.IsNullOrWhiteSpace(timestampTrustStorePath))
{
    throw new InvalidOperationException(
        "Worker:VerificationTrustStorePath and Worker:TimestampTrustStorePath are required; " +
        "artifact verification fails closed without both bundles.");
}

if (!File.Exists(verificationTrustStorePath) || !File.Exists(timestampTrustStorePath))
{
    throw new InvalidOperationException(
        "The configured artifact verification trust bundle is unavailable; " +
        "start the sealforge-worker-ca-init container first.");
}

var verificationOptions = new AuthenticodeVerificationOptions
{
    OsslsigncodeExecutablePath = builder.Configuration["Worker:OsslsigncodeExecutablePath"]
        ?? "/usr/bin/osslsigncode",
    DotnetExecutablePath = builder.Configuration["Worker:DotnetExecutablePath"]
        ?? "/usr/bin/dotnet",
    TrustedCertificateBundlePath = verificationTrustStorePath,
    TimestampCertificateBundlePath = timestampTrustStorePath
};
builder.Services.AddSingleton(verificationOptions);
builder.Services.AddSingleton<TrustBundleStatusProvider>();

// ── Key Access ───────────────────────────────────────────────
builder.Services.AddSingleton<ISwapDetector, ProcSwapsDetector>();
// One provider instance serves both the IKeyAccessProvider contract and the
// registration-time authenticated inventory endpoint: both share the same
// native-session gate, so a PIN can never be reused across sessions.
builder.Services.AddSingleton<Pkcs11KeyAccessProvider>();
builder.Services.AddSingleton<IKeyAccessProvider>(sp => sp.GetRequiredService<Pkcs11KeyAccessProvider>());
builder.Services.AddScoped<ISigningPermissionAuthorizationService, SigningPermissionAuthorizationService>();

// ── Signing & Verification ───────────────────────────────────
builder.Services.AddSingleton<ISigningTool, JsignSigningTool>();
builder.Services.AddSingleton<IVerificationTool, AuthenticodeVerificationTool>();
builder.Services.AddSingleton<VstoBundlePreflight>();
builder.Services.AddSingleton<VstoTimestampClient>();
builder.Services.AddSingleton<IVstoSigningTool>(serviceProvider => new VstoSigningTool(
    serviceProvider.GetRequiredService<Pkcs11KeyAccessProvider>(),
    serviceProvider.GetRequiredService<VstoTimestampClient>(),
    serviceProvider.GetRequiredService<VstoBundlePreflight>()));
builder.Services.AddSingleton<IVstoVerificationTool>(serviceProvider => new VstoBundleVerifier(
    serviceProvider.GetRequiredService<AuthenticodeVerificationOptions>(),
    serviceProvider.GetRequiredService<VstoBundlePreflight>()));

// ── Hosted Services ───────────────────────────
builder.Services.AddHostedService<Worker>();
builder.Services.AddSingleton<IArtifactRetentionService, ArtifactRetentionService>();
builder.Services.AddHostedService(sp => (ArtifactRetentionService)sp.GetRequiredService<IArtifactRetentionService>());

var app = builder.Build();

// ── Internal API authentication ─────────────────────────────
// The worker status API is bridge-only; every endpoint except /health
// requires the X-Sealforge-Internal shared-secret header.
app.UseMiddleware<InternalApiAuthMiddleware>();

// ── Startup lease sweep ─────────────────────────────────────
// Clean up any stale plaintext lease files left by a previous
// crash or restart before the worker begins processing jobs.
{
var leaseDirectory = builder.Configuration["Worker:SecretLeaseDirectory"]
    ?? "/dev/shm/sealforge-leases";
var materializer = new SecretFileMaterializer(
    leaseDirectory,
    app.Services.GetRequiredService<ILogger<SecretFileMaterializer>>());
await materializer.SweepAsync();
}

app.MapGet("/health", () => Results.Ok(new
{
    status = "Healthy",
    service = "SealForge Worker"
})).WithName("WorkerHealth");

app.MapGet(
    "/api/v1/token-status",
    (HardwareTokenStatusProbe probe, CancellationToken cancellationToken) =>
        probe.GetStatusAsync(cancellationToken))
    .WithName("WorkerTokenStatus");

app.MapGet(
    "/api/v1/token-slots",
    (Pkcs11TokenSlotScanner scanner, CancellationToken cancellationToken) =>
        scanner.ScanAsync(cancellationToken))
    .WithName("WorkerTokenSlots");

// Admin-only module discovery for the bundled OpenSC layouts and the
// read-only vendor mount. The response lists candidate .so files but never
// loads them or grants signing authority; only paths explicitly selected in
// the runtime configuration are scanned.
app.MapGet(
    "/api/v1/pkcs11-module-candidates",
    () => new Pkcs11ModuleCandidatesResponse(
        Pkcs11ModuleCatalog.DiscoverCandidates(),
        DateTimeOffset.UtcNow,
        Pkcs11ModuleCatalog.DiscoverBundledCandidates()))
    .WithName("WorkerPkcs11ModuleCandidates");

// Registration-time authenticated inventory. The selected identity (module,
// slot, serial, manufacturer) must match the current configured-module
// discovery scan — an unconfigured library path, a default or a first-slot
// fallback is never accepted. The inventory itself is read through a fresh
// PIN-authenticated session on the exact token; the request's own status and
// certificate entries are ignored. Failures are reported as an Error-status
// TokenSlotInfo so the admin sees the refusal message.
app.MapPost(
    "/api/v1/token-enrollment-inventory",
    async (TokenSlotInfo? requested, Pkcs11TokenSlotScanner scanner, Pkcs11KeyAccessProvider provider,
        IAuditService audit, SealForgeDbContext db, CancellationToken cancellationToken) =>
{
    if (requested is null)
        return Results.BadRequest(new TokenConfigurationResult(false, "The token enrollment inventory request is invalid."));

    var activeCandidates = await db.RegisteredTokens.AsNoTracking()
        .Where(token => token.Enabled &&
            token.Serial == requested.Serial)
        .Select(token => new { token.Id, token.Manufacturer, token.ModulePath })
        .ToListAsync(cancellationToken);
    var activeTokenId = RegisteredTokenIdentityMatcher.Find(
        activeCandidates.Select(token => new RegisteredTokenIdentity(
            token.Id, token.Manufacturer, token.ModulePath)),
        requested.Manufacturer,
        requested.SourceLib);
    if (activeCandidates.Count > 0 && activeTokenId is null)
    {
        // A registered token matches this slot and serial but its module
        // identity is ambiguous or no longer resolvable. Never fall through
        // to a PIN-authenticated inventory or skip its soft-lock lookup.
        await audit.RecordAuditAsync(new AuditRecord(
            "TokenEnrollment",
            "EnrollmentInventoryRead",
            AuditOutcomes.Denied,
            AuditActorTypes.Worker,
            Metadata: new Dictionary<string, object?>
            {
                ["slotId"] = requested.SlotId,
                ["serial"] = requested.Serial,
                ["manufacturer"] = requested.Manufacturer,
                ["reason"] = "RegisteredTokenIdentityAmbiguous"
            }), cancellationToken);
        return Results.Ok(new TokenSlotInfo(
            requested.SlotId,
            requested.Label,
            requested.Serial,
            requested.Manufacturer,
            requested.SourceLib,
            TokenSlotStatus.Error,
            ErrorCode: "REGISTERED_TOKEN_IDENTITY_AMBIGUOUS",
            Message: "A registered token matches this slot and serial, but its PKCS#11 module identity cannot be established. Repair the token registration before reading its inventory."));
    }
    if (activeTokenId is { } tokenId)
    {
        var keyState = await db.KeyAccessStates.AsNoTracking()
            .SingleOrDefaultAsync(state => state.KeyInstanceId == $"token:{tokenId:N}", cancellationToken);
        if (keyState is { CanSign: false })
        {
            await audit.RecordAuditAsync(new AuditRecord(
                "TokenEnrollment",
                "EnrollmentInventoryRead",
                AuditOutcomes.Denied,
                AuditActorTypes.Worker,
                Metadata: new Dictionary<string, object?>
                {
                    ["registeredTokenId"] = tokenId,
                    ["reason"] = "TokenSoftLocked"
                }), cancellationToken);
            return Results.Ok(new TokenSlotInfo(
                requested.SlotId,
                requested.Label,
                requested.Serial,
                requested.Manufacturer,
                requested.SourceLib,
                TokenSlotStatus.Error,
                ErrorCode: "TOKEN_SOFT_LOCKED",
                Message: "The token is soft-locked; fresh MFA administrator re-enable is required."));
        }
    }

    var discovery = await scanner.ScanAsync(cancellationToken);
    var matches = discovery.Tokens.Count(token =>
        RegisteredTokenIdentityMatcher.SameModulePath(token.SourceLib, requested.SourceLib) &&
        string.Equals(token.Serial, requested.Serial, StringComparison.Ordinal) &&
        string.Equals(token.Manufacturer, requested.Manufacturer, StringComparison.OrdinalIgnoreCase));
    var inventory = matches == 1
        ? await provider.ReadEnrollmentInventoryAsync(requested, activeTokenId, cancellationToken)
        : new TokenSlotInfo(
            requested.SlotId,
            requested.Label,
            requested.Serial,
            requested.Manufacturer,
            requested.SourceLib,
            TokenSlotStatus.Error,
            ErrorCode: "ENROLLMENT_TOKEN_UNAVAILABLE",
            Message: "The selected token is no longer uniquely available in the configured PKCS#11 discovery. Scan again.");

    await audit.RecordAuditAsync(new AuditRecord(
        Category: "TokenEnrollment",
        EventType: "EnrollmentInventoryRead",
        Outcome: inventory.Status == TokenSlotStatus.Operable ? AuditOutcomes.Success : AuditOutcomes.Denied,
        ActorType: AuditActorTypes.Worker,
        Metadata: new Dictionary<string, object?>
        {
            ["slotId"] = requested.SlotId,
            ["serial"] = requested.Serial,
            ["manufacturer"] = requested.Manufacturer,
            ["certificateCount"] = inventory.Certificates?.Count ?? 0,
            ["errorCode"] = inventory.ErrorCode
        }), cancellationToken);

    return Results.Ok(inventory);
}).WithName("WorkerTokenEnrollmentInventory");

// Migration preview: the same exact-token authenticated inventory, but with a
// caller-supplied encrypted PIN. The blob is decrypted into a short-lived lease
// and never read from or written to the active PIN store. This endpoint exists
// only so the admin can map certificates before the source token is replaced.
app.MapPost(
    "/api/v1/token-enrollment-inventory/preview",
    async (TokenEnrollmentInventoryPreviewRequest? request,
        Pkcs11TokenSlotScanner scanner,
        Pkcs11KeyAccessProvider provider,
        IEncryptedPinStore pinStore,
        IAuditService audit,
        CancellationToken cancellationToken) =>
{
    static TokenSlotInfo Failure(TokenSlotInfo requested, string code, string message) =>
        new(
            requested.SlotId,
            requested.Label,
            requested.Serial,
            requested.Manufacturer,
            requested.SourceLib,
            TokenSlotStatus.Error,
            ErrorCode: code,
            Message: message);

    if (request?.Selected is not { } requested || request.EncryptedPin is null)
        return Results.BadRequest(new TokenConfigurationResult(
            false,
            "The token enrollment preview request is invalid."));

    var discovery = await scanner.ScanAsync(cancellationToken);
    var matches = discovery.Tokens.Count(token =>
        RegisteredTokenIdentityMatcher.SameModulePath(token.SourceLib, requested.SourceLib) &&
        string.Equals(token.Serial, requested.Serial, StringComparison.Ordinal) &&
        string.Equals(token.Manufacturer, requested.Manufacturer, StringComparison.OrdinalIgnoreCase));
    if (matches != 1)
    {
        var unavailable = Failure(
            requested,
            "ENROLLMENT_TOKEN_UNAVAILABLE",
            "The selected token is no longer uniquely available in the configured PKCS#11 discovery. Scan again.");
        await audit.RecordAuditAsync(new AuditRecord(
            Category: "TokenEnrollment",
            EventType: "EnrollmentInventoryPreviewed",
            Outcome: AuditOutcomes.Denied,
            ActorType: AuditActorTypes.Worker,
            Metadata: new Dictionary<string, object?>
            {
                ["slotId"] = requested.SlotId,
                ["serial"] = requested.Serial,
                ["manufacturer"] = requested.Manufacturer,
                ["errorCode"] = unavailable.ErrorCode
            }), cancellationToken);
        return Results.Ok(unavailable);
    }

    SecretFileLease? lease = null;
    TokenSlotInfo inventory;
    try
    {
        lease = await pinStore.MaterializeEncryptedBlobAsync(
            request.EncryptedPin,
            "migration-preview",
            cancellationToken);
        inventory = await provider.ReadEnrollmentInventoryWithLeaseAsync(
            requested,
            lease,
            cancellationToken);
    }
    catch (OperationCanceledException)
    {
        throw;
    }
    catch (CryptographicException)
    {
        inventory = Failure(
            requested,
            "PREVIEW_PIN_INVALID",
            "The encrypted token PIN could not be authenticated.");
    }
    catch (Exception error) when (error is ArgumentException or FormatException or InvalidOperationException)
    {
        inventory = Failure(
            requested,
            "PREVIEW_PIN_INVALID",
            "The encrypted token PIN is invalid or unavailable.");
    }
    finally
    {
        if (lease is not null)
            await lease.DisposeAsync();
    }

    await audit.RecordAuditAsync(new AuditRecord(
        Category: "TokenEnrollment",
        EventType: "EnrollmentInventoryPreviewed",
        Outcome: inventory.Status == TokenSlotStatus.Operable
            ? AuditOutcomes.Success
            : AuditOutcomes.Denied,
        ActorType: AuditActorTypes.Worker,
        Metadata: new Dictionary<string, object?>
        {
            ["slotId"] = requested.SlotId,
            ["serial"] = requested.Serial,
            ["manufacturer"] = requested.Manufacturer,
            ["certificateCount"] = inventory.Certificates?.Count ?? 0,
            ["errorCode"] = inventory.ErrorCode
        }), cancellationToken);

    return Results.Ok(inventory);
}).WithName("WorkerTokenEnrollmentInventoryPreview");

app.MapPost(
    "/api/v1/certificates/validate-preview",
    async (CertificateKeyValidationPreviewRequest? request,
        IEncryptedPinStore pinStore,
        Pkcs11KeyAccessProvider provider,
        IAuditService audit,
        CancellationToken cancellationToken) =>
{
    if (request is null)
        return Results.BadRequest(new KeyAccessResult(
            false,
            Message: "The certificate validation preview request is invalid."));

    SecretFileLease? lease = null;
    KeyAccessResult result;
    try
    {
        lease = await pinStore.MaterializeEncryptedBlobAsync(
            request.EncryptedPin,
            "migration-target-validation",
            cancellationToken);
        result = await provider.ValidateWithLeaseAsync(
            request.Target,
            lease,
            cancellationToken);
    }
    catch (OperationCanceledException)
    {
        throw;
    }
    catch (Exception error) when (error is CryptographicException or
        ArgumentException or FormatException or InvalidOperationException)
    {
        result = new KeyAccessResult(
            false,
            Message: "The supplied PIN could not be used for certificate validation.");
    }
    finally
    {
        if (lease is not null)
            await lease.DisposeAsync();
    }

    await audit.RecordAuditAsync(new AuditRecord(
        Category: "TokenMigration",
        EventType: "CertificateKeyValidated",
        Outcome: result.Success ? AuditOutcomes.Success : AuditOutcomes.Denied,
        ActorType: AuditActorTypes.Worker,
        Metadata: new Dictionary<string, object?>
        {
            ["tokenSerial"] = request.Target.TokenSerial,
            ["certificateFingerprint"] = request.Target.CertificateFingerprint,
            ["keyId"] = request.Target.KeyId
        }), cancellationToken);

    return Results.Ok(result);
}).WithName("WorkerCertificateKeyValidatePreview");

app.MapPost("/api/v1/certificates/validate", async (SigningTarget target, SealForgeDbContext db,
    IKeyAccessProvider provider, ISecretFileLeaseProvider pins, IAuditService audit, CancellationToken ct) =>
{
    var certificate = await db.TokenCertificates.AsNoTracking().Include(c => c.RegisteredToken)
        .SingleOrDefaultAsync(c => c.Id == target.TokenCertificateId &&
            c.RegisteredToken.Enabled && c.RetiredAt == null, ct);
    if (certificate is null || SigningPermissionDecision.ToTarget(certificate) != target)
        return Results.Ok(new KeyAccessResult(false, Message: "The enrolled certificate target is invalid."));
    var instanceId = $"token:{target.RegisteredTokenId:N}";
    var state = await db.KeyAccessStates.SingleOrDefaultAsync(s => s.KeyInstanceId == instanceId, ct);
    if (state is { CanSign: false })
    {
        await audit.RecordAuditAsync(new AuditRecord("SigningPermission", "CertificateKeyValidated",
            AuditOutcomes.Denied, AuditActorTypes.Worker,
            Metadata: new Dictionary<string, object?>
            {
                ["registeredTokenId"] = target.RegisteredTokenId,
                ["certificateId"] = target.TokenCertificateId,
                ["reason"] = "ExistingSoftLock"
            }), ct);
        return Results.Ok(new KeyAccessResult(false, Message: "The token is soft-locked; fresh MFA administrator re-enable is required."));
    }
    var pinStatus = await pins.GetStatusAsync("token_pin", ct);
    if (!pinStatus.Available)
    {
        await audit.RecordAuditAsync(new AuditRecord("SigningPermission", "CertificateKeyValidated",
            AuditOutcomes.Denied, AuditActorTypes.Worker,
            Metadata: new Dictionary<string, object?>
            {
                ["registeredTokenId"] = target.RegisteredTokenId,
                ["certificateId"] = target.TokenCertificateId,
                ["reason"] = "PinUnavailable"
            }), ct);
        return Results.Ok(new KeyAccessResult(false, Message: "Provision the encrypted token PIN before activating a permission."));
    }

    KeyAccessResult result;
    try
    {
        result = await provider.SelectKeyAsync(target, ct);
    }
    catch (OperationCanceledException) when (ct.IsCancellationRequested)
    {
        throw;
    }
    catch
    {
        await audit.RecordAuditAsync(new AuditRecord("SigningPermission", "CertificateKeyValidated",
            AuditOutcomes.Failure, AuditActorTypes.Worker,
            Metadata: new Dictionary<string, object?>
            {
                ["registeredTokenId"] = target.RegisteredTokenId,
                ["certificateId"] = target.TokenCertificateId,
                ["reason"] = "ValidationException"
            }), ct);
        return Results.Ok(new KeyAccessResult(false, Message: "Certificate key validation failed."));
    }

    var lockPersisted = true;
    if (!result.Success)
    {
        await pins.ZeroizeAsync("token_pin", CancellationToken.None);
        try
        {
            state = await KeyAccessStateUpsert.GetOrCreateAsync(
                db, instanceId, certificate.RegisteredToken.Label, ct);
            state.SoftLock(result.Message ?? "Certificate key validation failed.");
            await db.SaveChangesAsync(ct);
        }
        catch (DbUpdateConcurrencyException)
        {
            // An admin may have re-enabled the key while validation failed.
            // Reload and force the fail-closed lock once; never leave it open.
            db.ChangeTracker.Clear();
            try
            {
                state = await KeyAccessStateUpsert.GetOrCreateAsync(
                    db, instanceId, certificate.RegisteredToken.Label, CancellationToken.None);
                state.SoftLock(result.Message ?? "Certificate key validation failed.");
                await db.SaveChangesAsync(CancellationToken.None);
            }
            catch
            {
                lockPersisted = false;
            }
        }
        catch
        {
            lockPersisted = false;
        }

        if (!lockPersisted)
        {
            // Last fail-closed write: bypass optimistic concurrency so a
            // failed validation cannot leave a usable key state behind.
            try
            {
                await db.Database.ExecuteSqlInterpolatedAsync(
                    $"""
                    UPDATE key_access_states
                    SET "IsLocked" = TRUE,
                        "SanitizedSummary" = {"Certificate key validation failed"},
                        "LockedAt" = {DateTimeOffset.UtcNow},
                        "ConcurrencyToken" = {Guid.NewGuid()}
                    WHERE "KeyInstanceId" = {instanceId}
                    """,
                    CancellationToken.None);
                lockPersisted = true;
            }
            catch
            {
                lockPersisted = false;
            }
        }
    }

    await audit.RecordAuditAsync(new AuditRecord("SigningPermission", "CertificateKeyValidated",
        result.Success ? AuditOutcomes.Success : AuditOutcomes.Denied, AuditActorTypes.Worker,
        Metadata: new Dictionary<string, object?>
        {
            ["registeredTokenId"] = target.RegisteredTokenId,
            ["certificateId"] = target.TokenCertificateId,
            ["lockPersisted"] = lockPersisted
        }), ct);

    if (!lockPersisted)
    {
        return Results.Ok(new KeyAccessResult(false,
            Message: "Certificate validation failed and the token soft-lock could not be persisted. Token activation is blocked; retry or restart the worker."));
    }

    return Results.Ok(result);
}).WithName("ValidateEnrolledCertificateKey");

// Migration key validation for a certificate that is not persisted yet, or is
// retired and about to be reactivated. The target must belong to the single
// enabled registration; private-key possession is still proven on the token.
app.MapPost(
    "/api/v1/certificates/validate-migration",
    async (SigningTarget target, SealForgeDbContext db, Pkcs11KeyAccessProvider provider,
        ISecretFileLeaseProvider pins, IAuditService audit, CancellationToken ct) =>
{
    var registration = await db.RegisteredTokens.AsNoTracking()
        .SingleOrDefaultAsync(token => token.Id == target.RegisteredTokenId && token.Enabled, ct);
    if (registration is null ||
        !string.Equals(registration.Serial, target.TokenSerial, StringComparison.Ordinal) ||
        !string.Equals(
            registration.Manufacturer,
            target.TokenManufacturer,
            StringComparison.OrdinalIgnoreCase) ||
        !RegisteredTokenIdentityMatcher.SameModulePath(registration.ModulePath, target.ModulePath))
    {
        return Results.Ok(new KeyAccessResult(
            false,
            Message: "The migration certificate target is invalid."));
    }

    SecretFileLease? lease = null;
    KeyAccessResult result;
    try
    {
        lease = await pins.AcquireLeaseAsync(
            "token_pin",
            target.RegisteredTokenId,
            ct);
        result = lease is null
            ? new KeyAccessResult(
                false,
                Message: "Provision the encrypted token PIN before validating the certificate.")
            : await provider.ValidateWithLeaseAsync(target, lease, ct);
    }
    catch (OperationCanceledException)
    {
        throw;
    }
    catch (Exception error) when (error is CryptographicException or
        ArgumentException or FormatException or InvalidOperationException)
    {
        result = new KeyAccessResult(
            false,
            Message: "The migration certificate target could not be validated.");
    }
    finally
    {
        if (lease is not null)
            await lease.DisposeAsync();
    }

    await audit.RecordAuditAsync(new AuditRecord(
        "TokenMigration",
        "CertificateKeyValidated",
        result.Success ? AuditOutcomes.Success : AuditOutcomes.Denied,
        AuditActorTypes.Worker,
        Metadata: new Dictionary<string, object?>
        {
            ["registeredTokenId"] = target.RegisteredTokenId,
            ["certificateFingerprint"] = target.CertificateFingerprint,
            ["keyId"] = target.KeyId
        }), ct);

    return Results.Ok(result);
}).WithName("WorkerCertificateKeyValidateMigration");

// Read-only trust bundle summary (CA count, fingerprint, last reload time).
// Admin-only surface: the worker status API is reachable only on the Docker
// internal network and every endpoint except /health requires the shared
// internal secret. The summary is never exposed through public API scopes.
app.MapGet(
    "/api/v1/trust-bundle",
    (TrustBundleStatusProvider provider, CancellationToken cancellationToken) =>
        provider.GetSummaryAsync(cancellationToken))
    .WithName("WorkerTrustBundle");

// Internal-network PIN envelope API. The worker exposes only its public key and
// accepts encrypted material; plaintext PIN values never cross this boundary.
app.MapGet(
    "/api/v1/pin/public-key",
    (HttpResponse response, IEncryptedPinStore store) =>
    {
        response.Headers.CacheControl = "no-store";
        return Results.Ok(store.PublicKey);
    })
    .WithName("WorkerPinPublicKey");

app.MapPut(
    "/api/v1/pin/blob",
    async (EncryptedPinBlob? blob, IEncryptedPinStore store, CancellationToken cancellationToken) =>
    {
        if (blob is null)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob is required."));
        }

        try
        {
            await store.StoreEncryptedBlobAsync(blob, cancellationToken);
            return Results.Ok(new PinStoreOperationResponse(true));
        }
        catch (System.Security.Cryptography.CryptographicException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob could not be authenticated."));
        }
        catch (ArgumentException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob format is invalid."));
        }
        catch (FormatException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob format is invalid."));
        }
        catch (InvalidOperationException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob is invalid."));
        }
    })
    .WithName("WorkerPinBlob");

app.MapPut(
    "/api/v1/pin/blob/prepare",
    async (EncryptedPinBlob? blob, Guid migrationId, IEncryptedPinStore store, CancellationToken cancellationToken) =>
    {
        if (blob is null || migrationId == Guid.Empty)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob and migration identifier are required."));
        }

        try
        {
            await store.PrepareEncryptedBlobAsync(blob, migrationId, cancellationToken);
            return Results.Ok(new PinStoreOperationResponse(true));
        }
        catch (CryptographicException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob could not be authenticated."));
        }
        catch (Exception error) when (error is ArgumentException or FormatException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob format is invalid."));
        }
        catch (InvalidOperationException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "Encrypted PIN blob could not be staged."));
        }
    })
    .WithName("WorkerPinBlobPrepare");

app.MapPost(
    "/api/v1/pin/blob/activate",
    async (Guid migrationId, IEncryptedPinStore store, CancellationToken cancellationToken) =>
    {
        if (migrationId == Guid.Empty)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "A migration identifier is required."));
        }

        try
        {
            await store.ActivatePreparedBlobAsync(migrationId, cancellationToken);
            return Results.Ok(new PinStoreOperationResponse(true));
        }
        catch (Exception error) when (error is CryptographicException or
            ArgumentException or FormatException or InvalidOperationException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "No prepared PIN blob could be activated."));
        }
    })
    .WithName("WorkerPinBlobActivate");

app.MapDelete(
    "/api/v1/pin/blob/prepare",
    async (Guid migrationId, IEncryptedPinStore store, CancellationToken cancellationToken) =>
    {
        if (migrationId == Guid.Empty)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "A migration identifier is required."));
        }

        try
        {
            await store.DiscardPreparedBlobAsync(migrationId, cancellationToken);
            return Results.Ok(new PinStoreOperationResponse(true));
        }
        catch (InvalidOperationException)
        {
            return Results.BadRequest(new PinStoreOperationResponse(
                false,
                "The prepared PIN blob could not be removed."));
        }
    })
    .WithName("WorkerPinBlobDiscard");

app.MapPost(
    "/api/v1/pin/blob/invalidate",
    async (IEncryptedPinStore store, CancellationToken cancellationToken) =>
    {
        try
        {
            await store.InvalidateActiveBlobAsync(cancellationToken);
            return Results.Ok(new PinStoreOperationResponse(true));
        }
        catch (InvalidOperationException)
        {
            return Results.Json(
                new PinStoreOperationResponse(
                    false,
                    "The active PIN blob could not be removed."),
                statusCode: StatusCodes.Status500InternalServerError);
        }
    })
    .WithName("WorkerPinBlobInvalidate");

app.MapDelete(
    "/api/v1/pin/blob",
    async (IEncryptedPinStore store, CancellationToken cancellationToken) =>
    {
        var zeroized = await store.ZeroizeAsync("token_pin", cancellationToken);
        return zeroized
            ? Results.Ok(new PinStoreOperationResponse(true))
            : Results.Json(
                new PinStoreOperationResponse(false, "PIN material could not be removed from the worker store."),
                statusCode: StatusCodes.Status500InternalServerError);
    })
    .WithName("WorkerPinBlobZeroize");

        // Fail closed before loading any native module from a persisted token
        // row. New writes are validated by Web and the scanner, but an older or
        // directly modified database row must not turn the worker into an
        // arbitrary native-library loader.
        using (var startupScope = app.Services.CreateScope())
        {
            var startupDb = startupScope.ServiceProvider.GetService<SealForgeDbContext>();
            if (startupDb is not null)
            {
                var enabledModulePaths = await startupDb.RegisteredTokens
                    .AsNoTracking()
                    .Where(token => token.Enabled)
                    .Select(token => token.ModulePath)
                    .ToListAsync();
                var untrusted = enabledModulePaths
                    .Where(path => !Pkcs11ModuleCatalog.IsTrustedModulePath(path))
                    .Distinct(StringComparer.Ordinal)
                    .ToArray();
                if (untrusted.Length > 0)
                {
                    app.Logger.LogCritical(
                        "Worker startup refused: {Count} enabled registered token module path(s) are outside the trusted PKCS#11 directories.",
                        untrusted.Length);
                    return;
                }
            }
        }

        await app.RunAsync();
    }
}
