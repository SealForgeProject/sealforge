namespace SealForge.Application.Interfaces;

/// <summary>
/// Server-authoritative snapshot of a single interactive session's activity state.
/// Time values are UTC from <see cref="TimeProvider"/>.
/// </summary>
public sealed class SessionActivityEntry
{
    /// <summary>Session identifier (from the <c>sealforge:sid</c> claim).</summary>
    public string Sid { get; init; } = string.Empty;

    /// <summary>User identifier.</summary>
    public Guid UserId { get; init; }

    /// <summary>UTC timestamp when the session was created (from the signed claim).</summary>
    public DateTimeOffset CreatedAtUtc { get; init; }

    /// <summary>UTC timestamp of the last validated activity.</summary>
    public DateTimeOffset LastActivityAtUtc { get; set; }

    /// <summary>Non-null if the session has been revoked (sign-out, disable, stamp rotation).</summary>
    public DateTimeOffset? RevokedAtUtc { get; set; }

    /// <summary>Whether the expiry event for this session has already been audited.</summary>
    public bool Audited { get; set; }
}

/// <summary>
/// Deadline information for a session — consumed by the header chip UI (future task).
/// All values are absolute UTC; the client must render countdowns locally
/// but deadlines are always server-authoritative.
/// </summary>
public sealed class SessionDeadlines
{
    /// <summary>When the absolute lifetime expires (creation + 60 min).</summary>
    public DateTimeOffset AbsoluteDeadline { get; init; }

    /// <summary>When the idle timeout expires (lastActivity + 15 min).</summary>
    public DateTimeOffset IdleDeadline { get; init; }

    /// <summary>When MFA freshness expires for high-risk actions.</summary>
    public DateTimeOffset? MfaDeadline { get; init; }

    /// <summary>True if the session has been explicitly revoked.</summary>
    public bool IsRevoked { get; init; }
}

/// <summary>
/// Outcome of a session validation/touch attempt.
/// </summary>
public enum SessionValidationOutcome
{
    /// <summary>Session is valid and activity timestamp was updated.</summary>
    Valid,

    /// <summary>Absolute session lifetime exceeded.</summary>
    AbsoluteExpired,

    /// <summary>Idle timeout exceeded.</summary>
    IdleExpired,

    /// <summary>Session was explicitly revoked (sign-out, disable, stamp rotation).</summary>
    Revoked,

    /// <summary>Session entry not found in the store (cache restart — fail closed, fall back to claims).</summary>
    EntryNotFound,

    /// <summary>Security stamp does not match (user disabled or stamp rotated).</summary>
    SecurityStampInvalid
}

/// <summary>
/// Server-authoritative session activity store.
///
/// V1 is <c>IMemoryCache</c>-backed (single instance / sticky sessions required).
/// The API is shaped so Redis or a distributed cache can replace it later.
/// </summary>
public interface ISessionActivityStore
{
    /// <summary>
    /// Creates or replaces the store entry for a newly issued session.
    /// <paramref name="lastActivityAtUtc"/> is used when rehydrating an entry
    /// from signed cookie claims after a process restart (cache loss):
    /// passing it keeps the real idle deadline instead of restarting it.
    /// </summary>
    void Register(
        string sid,
        Guid userId,
        DateTimeOffset createdAtUtc,
        DateTimeOffset? lastActivityAtUtc = null);

    /// <summary>
    /// Atomically validates session lifecycle and updates the activity timestamp.
    /// An expired or revoked session can NEVER be revived.
    /// </summary>
    /// <param name="sid">Session identifier.</param>
    /// <param name="now">Current server time.</param>
    /// <param name="absoluteLimit">Absolute session lifetime (e.g. 60 min).</param>
    /// <param name="idleLimit">Idle timeout (e.g. 15 min).</param>
    /// <param name="securityStampValid">Whether the security stamp check passed.</param>
    SessionValidationOutcome TryValidateAndTouch(
        string sid,
        DateTimeOffset now,
        TimeSpan absoluteLimit,
        TimeSpan idleLimit,
        bool securityStampValid);

    /// <summary>
    /// Validates the session WITHOUT touching the activity timestamp.
    /// Used by automatic background checks (e.g. the 30s revalidating
    /// auth-state provider) that must NOT extend the idle deadline —
    /// only genuine user activity may do that.
    /// </summary>
    SessionValidationOutcome TryValidate(
        string sid,
        DateTimeOffset now,
        TimeSpan absoluteLimit,
        TimeSpan idleLimit,
        bool securityStampValid);

    /// <summary>
    /// Records a browser activity signal. The server-side coalescing
    /// skips writes if the last touch was within the coalesce window.
    /// </summary>
    /// <returns>True if the store was updated; false if coalesced.</returns>
    bool RecordActivity(string sid, DateTimeOffset now, TimeSpan coalesceWindow);

    /// <summary>
    /// Revokes a session so it cannot continue (sign-out, disable, stamp rotation).
    /// </summary>
    void Revoke(string sid, string reason);

    /// <summary>
    /// Returns deadline information for the header chip UI.
    /// Returns null if the entry is not found.
    /// </summary>
    SessionDeadlines? GetDeadlines(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit);

    /// <summary>
    /// Attempts to continue a session past the warning threshold.
    /// Accepted ONLY if now &lt; idleDeadline AND now &lt; absoluteDeadline AND not revoked AND stamp valid.
    /// Does NOT change absolute creation, MFA freshness, or admin claims.
    /// </summary>
    bool TryContinue(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit, bool securityStampValid);

    /// <summary>
    /// Returns the effective deadline = min(absolute, idle). If absolute expires within 60s,
    /// the idle window cannot open — the returned deadline is capped at the absolute deadline.
    /// </summary>
    DateTimeOffset GetEffectiveDeadline(string sid, DateTimeOffset now, TimeSpan absoluteLimit, TimeSpan idleLimit);

    /// <summary>
    /// Marks the session entry as audited so future expiry checks don't produce duplicate audit rows.
    /// Returns false if the entry was not found (already evicted).
    /// </summary>
    bool MarkAudited(string sid);

    /// <summary>
    /// Retrieves the raw entry for read-only inspection (testing, diagnostics).
    /// Returns null if not found.
    /// </summary>
    SessionActivityEntry? GetEntry(string sid);

    /// <summary>
    /// Revokes all active sessions for a user (disable, stamp rotation).
    /// Returns the number of sessions revoked.
    /// </summary>
    int RevokeAllForUser(Guid userId, string reason);
}
