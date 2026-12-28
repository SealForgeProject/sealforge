using Microsoft.EntityFrameworkCore;
using OtpNet;
using SealForge.Application.Interfaces;
using SealForge.Infrastructure.Persistence;
using SealForge.Infrastructure.Security;

namespace SealForge.Web.Auth;

/// <summary>
/// Centralizes SealForge's TOTP policy: SHA-1, six digits, 30-second steps,
/// one previous counter, and no future counter. The accepted current and
/// previous counters cover at most about 60 seconds, with the exact age of an
/// accepted code depending on where in the current step it is presented.
/// </summary>
public sealed class TotpVerificationService : ITotpVerificationService
{
    private static readonly VerificationWindow VerificationWindow = new(previous: 1, future: 0);

    private readonly SealForgeDbContext _db;
    private readonly ISecretProtector _secretProtector;
    private readonly TimeProvider _timeProvider;

    public TotpVerificationService(
        SealForgeDbContext db,
        ISecretProtector secretProtector,
        TimeProvider timeProvider)
    {
        _db = db;
        _secretProtector = secretProtector;
        _timeProvider = timeProvider;
    }

    /// <inheritdoc />
    public TotpVerificationResult VerifyEnrollmentCode(string base32Secret, string totpCode)
        => VerifyCode(base32Secret, totpCode);

    /// <inheritdoc />
    public async Task<TotpVerificationResult> VerifyAndConsumeAsync(
        Guid mfaStateId,
        string totpCode,
        CancellationToken cancellationToken = default)
    {
        if (mfaStateId == Guid.Empty)
        {
            return new TotpVerificationResult(TotpVerificationOutcome.CredentialUnavailable, null);
        }

        var credential = await _db.MfaStates
            .AsNoTracking()
            .Where(state => state.Id == mfaStateId && state.Enrolled)
            .Select(state => new
            {
                state.Id,
                state.MfaProtectedData,
                state.ReplayStateVersion
            })
            .SingleOrDefaultAsync(cancellationToken);

        if (credential is null || string.IsNullOrWhiteSpace(credential.MfaProtectedData))
        {
            return new TotpVerificationResult(TotpVerificationOutcome.CredentialUnavailable, null);
        }

        string plaintextSecret;
        try
        {
            plaintextSecret = _secretProtector.Unprotect(credential.MfaProtectedData);
        }
        catch
        {
            // Fail closed. Do not log a cryptographic exception because provider
            // messages can include the rejected protected value.
            return new TotpVerificationResult(TotpVerificationOutcome.CredentialUnavailable, null);
        }

        var verification = VerifyCode(plaintextSecret, totpCode);
        if (verification.Outcome != TotpVerificationOutcome.Accepted || verification.MatchedTimeStep is null)
        {
            return verification;
        }

        var matchedTimeStep = verification.MatchedTimeStep.Value;
        var now = _timeProvider.GetUtcNow();

        // The guarded update runs as an EF concurrency-token update so both
        // PostgreSQL and the InMemory unit-test provider serialize consumers.
        var state = await _db.MfaStates.SingleOrDefaultAsync(
            candidate => candidate.Id == credential.Id,
            cancellationToken);
        if (state is null ||
            !state.TryConsumeTimeStep(
                credential.ReplayStateVersion,
                credential.MfaProtectedData,
                matchedTimeStep,
                now))
        {
            return new TotpVerificationResult(TotpVerificationOutcome.ReplayDetected, matchedTimeStep);
        }

        try
        {
            await _db.SaveChangesAsync(cancellationToken);
        }
        catch (DbUpdateConcurrencyException)
        {
            _db.Entry(state).State = EntityState.Detached;
            return new TotpVerificationResult(TotpVerificationOutcome.ReplayDetected, matchedTimeStep);
        }

        return verification;
    }

    private TotpVerificationResult VerifyCode(string base32Secret, string totpCode)
    {
        if (string.IsNullOrWhiteSpace(base32Secret) || string.IsNullOrWhiteSpace(totpCode))
        {
            return new TotpVerificationResult(TotpVerificationOutcome.InvalidCode, null);
        }

        try
        {
            var secretBytes = Base32Encoding.ToBytes(base32Secret);
            var totp = new Totp(secretBytes, step: 30, mode: OtpHashMode.Sha1, totpSize: 6);
            var accepted = totp.VerifyTotp(
                _timeProvider.GetUtcNow().UtcDateTime,
                totpCode,
                out var timeStepMatched,
                VerificationWindow);

            return accepted
                ? new TotpVerificationResult(TotpVerificationOutcome.Accepted, timeStepMatched)
                : new TotpVerificationResult(TotpVerificationOutcome.InvalidCode, null);
        }
        catch
        {
            // Inputs are sensitive. Fail closed without logging them or an
            // exception message that could contain them.
            return new TotpVerificationResult(TotpVerificationOutcome.InvalidCode, null);
        }
    }
}
