using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Net.Pkcs11Interop.Common;
using Net.Pkcs11Interop.HighLevelAPI;
using ISession = Net.Pkcs11Interop.HighLevelAPI.ISession;
using SealForge.Application.Dtos;
using SealForge.Application.Interfaces;
using SealForge.Application.Services;

namespace SealForge.Worker.Jsign;

/// <summary>
/// Validates one DB-authorized signing target against the live token before any
/// private key may be used. Every check is fail-closed and exact: token serial,
/// token manufacturer, certificate SHA-256 over the actual DER, SHA-1
/// thumbprint, CKA_ID, a unique Jsign alias, a matching private key object and a
/// fresh challenge signature proving the key belongs to the certificate. The
/// live slot is resolved from the serial and manufacturer; the slot stored on
/// the target is only a last-seen hint.
///
/// There is no selector, subject, environment or "first certificate" path: the
/// target is the only input, and the PIN comes only from the short-lived
/// EncryptedPinStore lease.
/// </summary>
public sealed class Pkcs11KeyAccessProvider : IKeyAccessProvider
{
    private const string PinSecretName = "token_pin";

    private readonly ISecretFileLeaseProvider _secretFileLeaseProvider;
    private readonly SemaphoreSlim _sessionGate = new(1, 1);

    public Pkcs11KeyAccessProvider(ISecretFileLeaseProvider secretFileLeaseProvider)
    {
        _secretFileLeaseProvider = secretFileLeaseProvider
            ?? throw new ArgumentNullException(nameof(secretFileLeaseProvider));
    }

    public async Task<KeyAccessResult> SelectKeyAsync(SigningTarget target, CancellationToken cancellationToken = default)
    {
        await _sessionGate.WaitAsync(cancellationToken);
        try
        {
            return await ValidateCoreAsync(
                target,
                providedLease: null,
                ownsStoredSecret: true,
                cancellationToken);
        }
        finally { _sessionGate.Release(); }
    }

    /// <summary>
    /// Verifies one target with a caller-owned transient PIN lease. The active
    /// PIN store is never read, changed, or zeroized. The caller disposes the
    /// lease after this call. Used only for migration preview/commit.
    /// </summary>
    public async Task<KeyAccessResult> ValidateWithLeaseAsync(
        SigningTarget target,
        SecretFileLease pinLease,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pinLease);
        await _sessionGate.WaitAsync(cancellationToken);
        try
        {
            return await ValidateCoreAsync(
                target,
                pinLease,
                ownsStoredSecret: false,
                cancellationToken);
        }
        finally { _sessionGate.Release(); }
    }

    /// <summary>
    /// Registration-time inventory for one exactly-selected token: acquires the
    /// encrypted PIN lease, authenticates once and reads every certificate
    /// object on the token, including PIN-protected (CKA_PRIVATE) objects that
    /// the unauthenticated discovery scan cannot see. Objects whose value cannot
    /// be read or parsed stay in the result as Error entries — registration
    /// refuses them instead of silently dropping them. The slot, serial,
    /// manufacturer and module come from the supplied identity; there is no
    /// fallback to another slot, module or first certificate.
    /// </summary>
    public async Task<TokenSlotInfo> ReadEnrollmentInventoryAsync(
        TokenSlotInfo selected,
        Guid? registeredTokenId = null,
        CancellationToken cancellationToken = default)
    {
        await _sessionGate.WaitAsync(cancellationToken);
        try
        {
            return await ReadEnrollmentInventoryCoreAsync(
                selected,
                registeredTokenId,
                providedLease: null,
                ownsStoredSecret: true,
                cancellationToken);
        }
        finally { _sessionGate.Release(); }
    }

    /// <summary>
    /// Reads the same authenticated inventory using a caller-owned transient
    /// lease. The active PIN store is never read, changed, or zeroized. The
    /// caller must dispose the lease after this call returns.
    /// </summary>
    public async Task<TokenSlotInfo> ReadEnrollmentInventoryWithLeaseAsync(
        TokenSlotInfo selected,
        SecretFileLease pinLease,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(pinLease);
        await _sessionGate.WaitAsync(cancellationToken);
        try
        {
            return await ReadEnrollmentInventoryCoreAsync(
                selected,
                registeredTokenId: null,
                providedLease: pinLease,
                ownsStoredSecret: false,
                cancellationToken);
        }
        finally { _sessionGate.Release(); }
    }

    private async Task<TokenSlotInfo> ReadEnrollmentInventoryCoreAsync(
        TokenSlotInfo selected,
        Guid? registeredTokenId,
        SecretFileLease? providedLease,
        bool ownsStoredSecret,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (selected is null)
            return EnrollmentFailure(selected, "The selected token identity is required.");
        if (string.IsNullOrWhiteSpace(selected.Serial) || string.IsNullOrWhiteSpace(selected.Manufacturer))
            return EnrollmentFailure(selected, "The selected token is missing its serial or manufacturer.");

        if (!Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                selected.SourceLib ?? string.Empty,
                out var modulePath,
                trimInput: false))
            return EnrollmentFailure(selected, "The selected PKCS#11 module is unavailable or outside the trusted directories.");

        var pinLease = providedLease;
        SecretFileLease? ownedLease = null;
        if (pinLease is null)
        {
            ownedLease = await _secretFileLeaseProvider.AcquireLeaseAsync(
                PinSecretName,
                registeredTokenId,
                cancellationToken);
            pinLease = ownedLease;
        }
        if (pinLease is null)
        {
            return EnrollmentFailure(
                selected,
                "Provision the encrypted token PIN before enrolling the token.",
                TokenSlotStatus.PinRequired);
        }

        string? pin = null;
        var succeeded = false;
        try
        {
            pin = (await File.ReadAllTextAsync(pinLease.FilePath, cancellationToken))
                .TrimEnd('\r', '\n');
            if (string.IsNullOrWhiteSpace(pin))
            {
                return EnrollmentFailure(
                    selected,
                    "PKCS#11 PIN secret provider returned an empty lease.",
                    TokenSlotStatus.PinRequired);
            }

            cancellationToken.ThrowIfCancellationRequested();

            var inventory = ReadAuthenticatedInventory(modulePath, selected, pin, cancellationToken);
            if (inventory.Status != TokenSlotStatus.Operable)
                return inventory;

            succeeded = true;
            return inventory;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Pkcs11Exception exception)
        {
            var pinRejected = exception.RV is CKR.CKR_PIN_INCORRECT or CKR.CKR_PIN_LOCKED;
            return EnrollmentFailure(
                selected,
                pinRejected
                    ? "PKCS#11 PIN authentication failed; re-provision the encrypted token PIN."
                    : "PKCS#11 token access or authentication failed.",
                pinRejected ? TokenSlotStatus.PinRequired : TokenSlotStatus.Error);
        }
        catch (UnauthorizedAccessException)
        {
            return EnrollmentFailure(selected, "PKCS#11 PIN secret lease could not be read.");
        }
        catch (IOException)
        {
            return EnrollmentFailure(selected, "PKCS#11 PIN secret lease could not be read.");
        }
        catch (CryptographicException)
        {
            return EnrollmentFailure(selected, "PKCS#11 token certificate inventory is invalid.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return EnrollmentFailure(selected, "PKCS#11 token session could not be established.");
        }
        finally
        {
            // Drop the reference here and clear a failed stored PIN before
            // releasing the native-session gate so a queued enrollment or
            // validation can never retry it. A transient lease is caller-owned
            // and must never zeroize or replace the active PIN store.
            pin = null;
            if (!succeeded && ownsStoredSecret)
                await _secretFileLeaseProvider.ZeroizeAsync(PinSecretName, CancellationToken.None);
            if (ownedLease is not null)
                await ownedLease.DisposeAsync();
        }
    }

    private static TokenSlotInfo ReadAuthenticatedInventory(
        string modulePath,
        TokenSlotInfo selected,
        string pin,
        CancellationToken cancellationToken)
    {
        Pkcs11NativeLibraryResolver.EnsureRegistered();
        var factories = new Pkcs11InteropFactories();
        using var library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(
            factories,
            modulePath,
            AppType.SingleThreaded);

        var slot = FindTokenSlot(
            library,
            selected.Serial!.Trim(),
            selected.Manufacturer!.Trim(),
            out var slotError);
        if (slot is null)
            return EnrollmentFailure(selected, slotError!);

        var tokenInfo = slot.GetTokenInfo();
        var serial = NullIfEmpty(tokenInfo.SerialNumber);
        var manufacturer = NullIfEmpty(tokenInfo.ManufacturerId);
        if (!string.Equals(serial, selected.Serial!.Trim(), StringComparison.Ordinal))
            return EnrollmentFailure(selected, "The PKCS#11 token serial does not match the selected token.");
        if (!string.Equals(manufacturer, selected.Manufacturer!.Trim(), StringComparison.OrdinalIgnoreCase))
            return EnrollmentFailure(selected, "The PKCS#11 token manufacturer does not match the selected token.");

        using var session = slot.OpenSession(SessionType.ReadOnly);
        session.Login(CKU.CKU_USER, pin);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            return new TokenSlotInfo(
                slot.SlotId,
                NullIfEmpty(tokenInfo.Label),
                serial,
                manufacturer,
                selected.SourceLib,
                TokenSlotStatus.Operable,
                Certificates: ReadEnrollmentCertificateObjects(session, factories));
        }
        finally
        {
            try
            {
                session.Logout();
            }
            catch (Pkcs11Exception)
            {
                // Session disposal still closes the token session; never
                // surface raw token details.
            }
        }
    }

    /// <summary>
    /// Reads every certificate object visible to the authenticated session. An
    /// object is never silently skipped: unreadable values and unparsable DER
    /// remain as Error entries so registration refuses an incomplete inventory.
    /// </summary>
    private static IReadOnlyList<TokenCertificateInfo> ReadEnrollmentCertificateObjects(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        Pkcs11InteropFactories factories)
    {
        var handles = FindCertificateObjects(session, factories);
        var certificates = new List<TokenCertificateInfo>(handles.Count);

        foreach (var handle in handles)
        {
            var label = TryReadString(session, handle, CKA.CKA_LABEL);
            var keyId = ToHex(TryReadBytes(session, handle, CKA.CKA_ID));
            var der = TryReadBytes(session, handle, CKA.CKA_VALUE);
            if (der is not { Length: > 0 })
            {
                certificates.Add(new TokenCertificateInfo(
                    Thumbprint: null,
                    label,
                    Der: null,
                    keyId,
                    Error: "CERTIFICATE_VALUE_UNAVAILABLE"));
                continue;
            }

            certificates.Add(new TokenCertificateInfo(
                Convert.ToHexString(SHA1.HashData(der)),
                label,
                der,
                keyId,
                Error: IsReadableCertificate(der) ? null : "CERTIFICATE_MALFORMED"));
        }

        return certificates;
    }

    private static bool IsReadableCertificate(byte[] der)
    {
        try
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            return certificate is not null;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static TokenSlotInfo EnrollmentFailure(
        TokenSlotInfo? selected,
        string message,
        TokenSlotStatus status = TokenSlotStatus.Error)
        => new(
            selected?.SlotId ?? 0,
            selected?.Label,
            selected?.Serial,
            selected?.Manufacturer,
            selected?.SourceLib ?? string.Empty,
            status,
            ErrorCode: status == TokenSlotStatus.PinRequired
                ? "PIN_REQUIRED"
                : "ENROLLMENT_INVENTORY_UNAVAILABLE",
            Message: message);

    private async Task<KeyAccessResult> ValidateCoreAsync(
        SigningTarget target,
        SecretFileLease? providedLease,
        bool ownsStoredSecret,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (target is null)
            return Fail("The signing target is required.");

        var expectedThumbprint = NormalizeHex(target.CertificateThumbprint);
        var expectedFingerprint = NormalizeHex(target.CertificateFingerprint);
        var expectedKeyId = NormalizeHex(target.KeyId);

        if (!Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                target.ModulePath ?? string.Empty,
                out var modulePath))
            return Fail("The PKCS#11 module from the signing permission is unavailable or outside the trusted directories.");
        if (expectedThumbprint.Length != 40)
            return Fail("The signing permission certificate thumbprint (SHA-1) is invalid.");
        if (expectedFingerprint.Length != 64)
            return Fail("The signing permission certificate fingerprint (SHA-256) is invalid.");
        if (expectedKeyId.Length == 0 || expectedKeyId.Length % 2 != 0)
            return Fail("The signing permission key identifier is invalid.");
        if (string.IsNullOrWhiteSpace(target.TokenSerial))
            return Fail("The signing permission token serial is missing.");
        if (string.IsNullOrWhiteSpace(target.TokenManufacturer))
            return Fail("The signing permission token manufacturer is missing.");

        var pinLease = providedLease;
        SecretFileLease? ownedLease = null;
        if (pinLease is null)
        {
            ownedLease = await _secretFileLeaseProvider.AcquireLeaseAsync(
                PinSecretName,
                target.RegisteredTokenId,
                cancellationToken);
            pinLease = ownedLease;
        }
        if (pinLease is null)
            return Fail("PKCS#11 PIN secret provider is unavailable.");

        string? pin = null;
        var validated = false;
        try
        {
            pin = (await File.ReadAllTextAsync(pinLease.FilePath, cancellationToken))
                .TrimEnd('\r', '\n');
            if (string.IsNullOrWhiteSpace(pin))
                return Fail("PKCS#11 PIN secret provider returned an empty lease.");

            cancellationToken.ThrowIfCancellationRequested();

            var validation = ValidateOnToken(
                modulePath,
                target,
                expectedThumbprint,
                expectedFingerprint,
                expectedKeyId,
                pin,
                cancellationToken);
            if (!validation.Success)
                return Fail(validation.Message ?? "PKCS#11 token validation failed.");

            validated = true;
            return new KeyAccessResult(
                true,
                expectedKeyId,
                "PKCS#11 key validated against the authorized signing certificate.",
                validation.Alias,
                validation.SlotId);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Pkcs11Exception)
        {
            return Fail("PKCS#11 token access or authentication failed.");
        }
        catch (UnauthorizedAccessException)
        {
            return Fail("PKCS#11 PIN secret lease could not be read.");
        }
        catch (IOException)
        {
            return Fail("PKCS#11 PIN secret lease could not be read.");
        }
        catch (CryptographicException)
        {
            return Fail("PKCS#11 token certificate could not be validated.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return Fail("PKCS#11 token session could not be established.");
        }
        finally
        {
            // Drop the reference here so the PIN does not outlive the session
            // scope. A transient lease is caller-owned and must never zeroize
            // or replace the active PIN store.
            pin = null;
            // Clear before releasing the native-session gate; queued validation
            // must not retry a failed stored PIN.
            if (!validated && ownsStoredSecret)
                await _secretFileLeaseProvider.ZeroizeAsync(PinSecretName, CancellationToken.None);
            if (ownedLease is not null)
                await ownedLease.DisposeAsync();
        }
    }

    private static TokenValidationResult ValidateOnToken(
        string modulePath,
        SigningTarget target,
        string expectedThumbprint,
        string expectedFingerprint,
        string expectedKeyId,
        string pin,
        CancellationToken cancellationToken)
    {
        using var opened = OpenValidatedTokenSession(
            modulePath,
            target,
            expectedThumbprint,
            expectedFingerprint,
            expectedKeyId,
            pin,
            cancellationToken);
        return opened.Validation;
    }

    /// <summary>
    /// Opens a validated PKCS#11 signing session for the authorized target.
    /// The session is restricted to the exact token, certificate fingerprint,
    /// CKA_ID and private key object, and is returned only after the same
    /// validation used by Jsign preflight succeeds. The caller must dispose it.
    /// </summary>
    internal async Task<Pkcs11SigningSessionOpenResult> OpenSigningSessionAsync(
        SigningTarget target,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (target is null)
            return Pkcs11SigningSessionOpenResult.Fail("The signing target is required.");

        var expectedThumbprint = NormalizeHex(target.CertificateThumbprint);
        var expectedFingerprint = NormalizeHex(target.CertificateFingerprint);
        var expectedKeyId = NormalizeHex(target.KeyId);

        if (!Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                target.ModulePath ?? string.Empty,
                out var modulePath))
            return Pkcs11SigningSessionOpenResult.Fail(
                "The PKCS#11 module from the signing permission is unavailable or outside the trusted directories.");
        if (expectedThumbprint.Length != 40)
            return Pkcs11SigningSessionOpenResult.Fail(
                "The signing permission certificate thumbprint (SHA-1) is invalid.");
        if (expectedFingerprint.Length != 64)
            return Pkcs11SigningSessionOpenResult.Fail(
                "The signing permission certificate fingerprint (SHA-256) is invalid.");
        if (expectedKeyId.Length == 0 || expectedKeyId.Length % 2 != 0)
            return Pkcs11SigningSessionOpenResult.Fail(
                "The signing permission key identifier is invalid.");
        if (string.IsNullOrWhiteSpace(target.TokenSerial))
            return Pkcs11SigningSessionOpenResult.Fail(
                "The signing permission token serial is missing.");
        if (string.IsNullOrWhiteSpace(target.TokenManufacturer))
            return Pkcs11SigningSessionOpenResult.Fail(
                "The signing permission token manufacturer is missing.");

        await _sessionGate.WaitAsync(cancellationToken);
        SecretFileLease? ownedLease = null;
        var releaseGate = true;
        var validated = false;
        string? pin = null;
        try
        {
            ownedLease = await _secretFileLeaseProvider.AcquireLeaseAsync(
                PinSecretName,
                target.RegisteredTokenId,
                cancellationToken);
            if (ownedLease is null)
                return Pkcs11SigningSessionOpenResult.Fail(
                    "PKCS#11 PIN secret provider is unavailable.");

            pin = (await File.ReadAllTextAsync(ownedLease.FilePath, cancellationToken))
                .TrimEnd('\r', '\n');
            if (string.IsNullOrWhiteSpace(pin))
                return Pkcs11SigningSessionOpenResult.Fail(
                    "PKCS#11 PIN secret provider returned an empty lease.");

            cancellationToken.ThrowIfCancellationRequested();

            var opened = OpenValidatedTokenSession(
                modulePath,
                target,
                expectedThumbprint,
                expectedFingerprint,
                expectedKeyId,
                pin,
                cancellationToken);
            if (!opened.Validation.Success)
            {
                opened.Dispose();
                return Pkcs11SigningSessionOpenResult.Fail(
                    opened.Validation.Message ?? "PKCS#11 token validation failed.");
            }

            var resources = opened.Detach();
            var session = new Pkcs11SigningSession(
                resources.Factories,
                resources.Library,
                resources.Session,
                resources.KeyHandle,
                resources.CertificateDer,
                resources.Alias,
                resources.SlotId,
                ownedLease,
                _sessionGate);
            ownedLease = null;
            validated = true;
            releaseGate = false;
            return Pkcs11SigningSessionOpenResult.Ok(session);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Pkcs11Exception)
        {
            return Pkcs11SigningSessionOpenResult.Fail(
                "PKCS#11 token access or authentication failed.");
        }
        catch (UnauthorizedAccessException)
        {
            return Pkcs11SigningSessionOpenResult.Fail(
                "PKCS#11 PIN secret lease could not be read.");
        }
        catch (IOException)
        {
            return Pkcs11SigningSessionOpenResult.Fail(
                "PKCS#11 PIN secret lease could not be read.");
        }
        catch (CryptographicException)
        {
            return Pkcs11SigningSessionOpenResult.Fail(
                "PKCS#11 token certificate could not be validated.");
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            return Pkcs11SigningSessionOpenResult.Fail(
                "PKCS#11 token session could not be established.");
        }
        finally
        {
            pin = null;
            if (!validated)
                await _secretFileLeaseProvider.ZeroizeAsync(PinSecretName, CancellationToken.None);
            if (ownedLease is not null)
                await ownedLease.DisposeAsync();
            if (releaseGate)
                _sessionGate.Release();
        }
    }

    private static OpenedTokenSessionResult OpenValidatedTokenSession(
        string modulePath,
        SigningTarget target,
        string expectedThumbprint,
        string expectedFingerprint,
        string expectedKeyId,
        string pin,
        CancellationToken cancellationToken)
    {
        Pkcs11NativeLibraryResolver.EnsureRegistered();
        var factories = new Pkcs11InteropFactories();
        IPkcs11Library? library = null;
        ISession? session = null;
        try
        {
            library = factories.Pkcs11LibraryFactory.LoadPkcs11Library(
                factories,
                modulePath,
                AppType.SingleThreaded);

            var slot = FindTokenSlot(
                library,
                target.TokenSerial.Trim(),
                target.TokenManufacturer.Trim(),
                out var slotError);
            if (slot is null)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(slotError!), factories, library, null, null, null, 0);

            var tokenInfo = slot.GetTokenInfo();
            if (!string.Equals(
                    NullIfEmpty(tokenInfo.SerialNumber),
                    target.TokenSerial.Trim(),
                    StringComparison.Ordinal))
            {
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The PKCS#11 token serial does not match the signing permission."),
                    factories, library, null, null, null, 0);
            }

            if (!string.Equals(
                    NullIfEmpty(tokenInfo.ManufacturerId),
                    target.TokenManufacturer.Trim(),
                    StringComparison.OrdinalIgnoreCase))
            {
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The PKCS#11 token manufacturer does not match the signing permission."),
                    factories, library, null, null, null, 0);
            }

            session = slot.OpenSession(SessionType.ReadOnly);
            session.Login(CKU.CKU_USER, pin);

            cancellationToken.ThrowIfCancellationRequested();

            var certificates = ReadCertificateObjects(session, factories);
            var privateKeyIds = ReadPrivateKeyIds(session, factories);

            var fingerprintMatches = certificates
                .Where(certificate => certificate.Der is { Length: > 0 } &&
                    string.Equals(Fingerprint(certificate.Der!), expectedFingerprint, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (fingerprintMatches.Count == 0)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The authorized certificate is not present on the PKCS#11 token."),
                    factories, library, session, null, null, 0);
            if (fingerprintMatches.Count > 1)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The authorized certificate is present more than once on the PKCS#11 token."),
                    factories, library, session, null, null, 0);

            var match = fingerprintMatches[0];
            if (!string.Equals(Thumbprint(match.Der!), expectedThumbprint, StringComparison.OrdinalIgnoreCase))
            {
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The certificate SHA-1 thumbprint does not match the signing permission."),
                    factories, library, session, null, null, 0);
            }

            if (!string.Equals(
                    NormalizeHex(match.KeyId),
                    expectedKeyId,
                    StringComparison.OrdinalIgnoreCase))
            {
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The certificate CKA_ID does not match the signing permission key identifier."),
                    factories, library, session, null, null, 0);
            }

            var eligibility = CodeSigningCertificatePolicy.Validate(match.Der!, DateTimeOffset.UtcNow);
            if (eligibility is not null)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        $"The certificate is not code-signing eligible: {eligibility}"),
                    factories, library, session, null, null, 0);

            var alias = NullIfEmpty(match.Label);
            if (alias is null)
            {
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The token certificate has no PKCS#11 label; Jsign alias selection is impossible."),
                    factories, library, session, null, null, 0);
            }

            if (!string.Equals(alias, target.CertificateLabel, StringComparison.Ordinal))
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The token certificate label does not match the enrolled certificate."),
                    factories, library, session, null, null, 0);

            // Jsign addresses keys by CKA_LABEL, so two signing keys sharing the
            // label would make the certificate choice ambiguous.
            var signingKeyIds = privateKeyIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var aliasSigningCertificates = certificates.Count(certificate =>
                string.Equals(NullIfEmpty(certificate.Label), alias, StringComparison.Ordinal) &&
                certificate.KeyId is not null &&
                signingKeyIds.Contains(NormalizeHex(certificate.KeyId)));
            if (aliasSigningCertificates != 1)
            {
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The certificate label is not unique among signing keys on the PKCS#11 token."),
                    factories, library, session, null, null, 0);
            }

            var matchingKeys = privateKeyIds.Count(keyId =>
                string.Equals(keyId, expectedKeyId, StringComparison.OrdinalIgnoreCase));
            if (matchingKeys == 0)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The private key for the authorized certificate is not present on the PKCS#11 token."),
                    factories, library, session, null, null, 0);
            if (matchingKeys > 1)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "Multiple private keys match the signing permission key identifier."),
                    factories, library, session, null, null, 0);

            var keyHandles = session.FindAllObjects(new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY),
                factories.ObjectAttributeFactory.Create(CKA.CKA_ID, Convert.FromHexString(expectedKeyId)),
            });
            if (keyHandles.Count != 1)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(
                        "The private key for the authorized certificate could not be addressed exactly."),
                    factories, library, session, null, null, 0);

            var proof = ProveKeyMatchesCertificate(session, factories, keyHandles[0], match.Der!);
            if (proof is not null)
                return new OpenedTokenSessionResult(
                    TokenValidationResult.Failed(proof),
                    factories, library, session, null, null, 0);

            var keyHandle = keyHandles[0];
            return new OpenedTokenSessionResult(
                TokenValidationResult.Succeeded(alias, slot.SlotId),
                factories,
                library,
                session,
                keyHandle,
                match.Der!,
                slot.SlotId,
                alias);
        }
        catch
        {
            try { session?.Logout(); } catch (Pkcs11Exception) { }
            session?.Dispose();
            library?.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Signs a fresh random challenge with the token private key and verifies it
    /// with the certificate's public key. Merely finding a key/label/CKA_ID is
    /// not proof that it belongs to the authorized certificate.
    /// </summary>
    private static string? ProveKeyMatchesCertificate(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        Pkcs11InteropFactories factories,
        IObjectHandle keyHandle,
        byte[] certificateDer)
    {
        var challenge = RandomNumberGenerator.GetBytes(32);
        using var certificate = X509CertificateLoader.LoadCertificate(certificateDer);

        if (certificate.GetRSAPublicKey() is { } rsa)
        {
            var signature = session.Sign(
                factories.MechanismFactory.Create(CKM.CKM_SHA256_RSA_PKCS),
                keyHandle,
                challenge);
            return rsa.VerifyData(
                challenge,
                signature,
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pkcs1)
                ? null
                : "The token private key does not match the authorized certificate.";
        }

        if (certificate.GetECDsaPublicKey() is { } ecdsa)
        {
            var digest = SHA256.HashData(challenge);
            var signature = session.Sign(
                factories.MechanismFactory.Create(CKM.CKM_ECDSA),
                keyHandle,
                digest);
            return ecdsa.VerifyHash(
                digest,
                signature,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
                ? null
                : "The token private key does not match the authorized certificate.";
        }

        return "The authorized certificate public key type is not supported for validation.";
    }

    private static IReadOnlyList<CertificateObject> ReadCertificateObjects(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        Pkcs11InteropFactories factories)
    {
        var handles = FindCertificateObjects(session, factories);
        var certificates = new List<CertificateObject>(handles.Count);

        foreach (var handle in handles)
        {
            var der = TryReadBytes(session, handle, CKA.CKA_VALUE);
            if (der is not { Length: > 0 })
                continue;

            certificates.Add(new CertificateObject(
                der,
                TryReadString(session, handle, CKA.CKA_LABEL),
                ToHex(TryReadBytes(session, handle, CKA.CKA_ID))));
        }

        return certificates;
    }

    private static IReadOnlyList<string> ReadPrivateKeyIds(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        Pkcs11InteropFactories factories)
    {
        var handles = session.FindAllObjects(new List<IObjectAttribute>
        {
            factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_PRIVATE_KEY),
        });

        var keyIds = new List<string>(handles.Count);
        foreach (var handle in handles)
        {
            var keyId = ToHex(TryReadBytes(session, handle, CKA.CKA_ID));
            if (keyId is not null)
                keyIds.Add(keyId);
        }

        return keyIds;
    }

    private static List<IObjectHandle> FindCertificateObjects(
        Net.Pkcs11Interop.HighLevelAPI.ISession session,
        Pkcs11InteropFactories factories)
    {
        var certificateClass = new List<IObjectAttribute>
        {
            factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE)
        };

        try
        {
            return session.FindAllObjects(new List<IObjectAttribute>
            {
                factories.ObjectAttributeFactory.Create(CKA.CKA_CLASS, CKO.CKO_CERTIFICATE),
                factories.ObjectAttributeFactory.Create(CKA.CKA_CERTIFICATE_TYPE, CKC.CKC_X_509)
            });
        }
        catch (Pkcs11Exception)
        {
            // Some older modules reject CKA_CERTIFICATE_TYPE in a search template.
            return session.FindAllObjects(certificateClass);
        }
    }

    private static byte[]? TryReadBytes(Net.Pkcs11Interop.HighLevelAPI.ISession session, IObjectHandle handle, CKA attribute)
    {
        try
        {
            var value = session.GetAttributeValue(handle, new List<CKA> { attribute })[0];
            return value.GetValueAsByteArray();
        }
        catch (Pkcs11Exception)
        {
            // Attribute absent on this object; treated as unknown, never guessed.
            return null;
        }
    }

    private static string? TryReadString(Net.Pkcs11Interop.HighLevelAPI.ISession session, IObjectHandle handle, CKA attribute)
    {
        var bytes = TryReadBytes(session, handle, attribute);
        return bytes is { Length: > 0 }
            ? NullIfEmpty(Encoding.UTF8.GetString(bytes).TrimEnd('\0', ' '))
            : null;
    }

    private static KeyAccessResult Fail(string message)
        => new(false, null, message);

    private static string Fingerprint(byte[] der)
        => Convert.ToHexString(SHA256.HashData(der));

    private static string Thumbprint(byte[] der)
        => Convert.ToHexString(SHA1.HashData(der));

    private static string? ToHex(byte[]? value)
        => value is { Length: > 0 } ? Convert.ToHexString(value) : null;

    private static string NormalizeHex(string? value)
        => value is not null && value.All(char.IsAsciiHexDigit) ? value.ToUpperInvariant() : string.Empty;

    private static string? NullIfEmpty(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrWhiteSpace(trimmed) ? null : trimmed;
    }

    private sealed record CertificateObject(byte[] Der, string? Label, string? KeyId);

    private static ISlot? FindTokenSlot(
        IPkcs11Library library,
        string serial,
        string manufacturer,
        out string? error)
    {
        ISlot? match = null;
        foreach (var candidate in library.GetSlotList(SlotsType.WithTokenPresent))
        {
            ITokenInfo tokenInfo;
            try
            {
                tokenInfo = candidate.GetTokenInfo();
            }
            catch (Pkcs11Exception)
            {
                continue;
            }

            if (!string.Equals(
                    NullIfEmpty(tokenInfo.SerialNumber),
                    serial,
                    StringComparison.Ordinal) ||
                !string.Equals(
                    NullIfEmpty(tokenInfo.ManufacturerId),
                    manufacturer,
                    StringComparison.OrdinalIgnoreCase))
                continue;

            if (match is not null)
            {
                error = "Multiple PKCS#11 tokens match the registered serial and manufacturer.";
                return null;
            }

            match = candidate;
        }

        error = match is null
            ? "The registered PKCS#11 token is not present in the configured module."
            : null;
        return match;
    }

    internal sealed record TokenValidationResult(bool Success, string? Alias, string? Message, ulong SlotId = 0)
    {
        public static TokenValidationResult Succeeded(string alias, ulong slotId) => new(true, alias, null, slotId);

        public static TokenValidationResult Failed(string message) => new(false, null, message);
    }
}


internal sealed record Pkcs11SigningSessionOpenResult(
    bool Success,
    string? Message,
    Pkcs11SigningSession? Session)
{
    public static Pkcs11SigningSessionOpenResult Ok(Pkcs11SigningSession session) => new(true, null, session);
    public static Pkcs11SigningSessionOpenResult Fail(string message) => new(false, message, null);
}

internal sealed class Pkcs11SigningSession : IAsyncDisposable
{
    private readonly Pkcs11InteropFactories _factories;
    private IPkcs11Library? _library;
    private ISession? _session;
    private readonly IObjectHandle _keyHandle;
    private readonly SecretFileLease _lease;
    private readonly SemaphoreSlim _gate;
    private int _disposed;

    public Pkcs11SigningSession(
        Pkcs11InteropFactories factories,
        IPkcs11Library library,
        ISession session,
        IObjectHandle keyHandle,
        byte[] certificateDer,
        string? alias,
        ulong slotId,
        SecretFileLease lease,
        SemaphoreSlim gate)
    {
        _factories = factories;
        _library = library;
        _session = session;
        _keyHandle = keyHandle;
        CertificateDer = certificateDer;
        CertificateLabel = alias ?? string.Empty;
        SlotId = slotId;
        _lease = lease;
        _gate = gate;
    }

    public byte[] CertificateDer { get; }
    public string CertificateLabel { get; }
    public ulong SlotId { get; }

    public byte[] SignSha256RsaPkcs(ReadOnlySpan<byte> data)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        return _session!.Sign(
            _factories.MechanismFactory.Create(CKM.CKM_SHA256_RSA_PKCS),
            _keyHandle,
            data.ToArray());
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        var session = Interlocked.Exchange(ref _session, null);
        var library = Interlocked.Exchange(ref _library, null);
        try
        {
            try { session?.Logout(); } catch (Pkcs11Exception) { }
            session?.Dispose();
        }
        finally
        {
            library?.Dispose();
            await _lease.DisposeAsync();
            _gate.Release();
        }
    }
}

internal sealed record OpenedTokenSessionResult : IDisposable
{
    private IPkcs11Library? _library;
    private ISession? _session;
    private readonly IObjectHandle? _keyHandle;
    private readonly byte[]? _certificateDer;
    private readonly string? _alias;
    private readonly ulong _slotId;
    private bool _detached;

    public OpenedTokenSessionResult(
        Pkcs11KeyAccessProvider.TokenValidationResult validation,
        Pkcs11InteropFactories factories,
        IPkcs11Library? library,
        ISession? session,
        IObjectHandle? keyHandle,
        byte[]? certificateDer,
        ulong slotId,
        string? alias = null)
    {
        Validation = validation;
        Factories = factories;
        _library = library;
        _session = session;
        _keyHandle = keyHandle;
        _certificateDer = certificateDer;
        _slotId = slotId;
        _alias = alias;
    }

    public Pkcs11KeyAccessProvider.TokenValidationResult Validation { get; }
    public Pkcs11InteropFactories Factories { get; }

    public (Pkcs11InteropFactories Factories, IPkcs11Library Library, ISession Session, IObjectHandle KeyHandle, byte[] CertificateDer, string? Alias, ulong SlotId) Detach()
    {
        if (_library is null || _session is null || _keyHandle is null || _certificateDer is null)
            throw new InvalidOperationException("The opened session is not valid.");
        _detached = true;
        var resources = (Factories, _library, _session, _keyHandle, _certificateDer, _alias, _slotId);
        _library = null;
        _session = null;
        return resources;
    }

    public void Dispose()
    {
        if (_detached)
            return;
        _detached = true;
        var session = Interlocked.Exchange(ref _session, null);
        var library = Interlocked.Exchange(ref _library, null);
        try
        {
            try { session?.Logout(); } catch (Pkcs11Exception) { }
            session?.Dispose();
        }
        finally
        {
            library?.Dispose();
        }
    }
}
