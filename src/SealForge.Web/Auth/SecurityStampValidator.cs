using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Auth;

/// <summary>
/// Result of a security stamp validation against the database.
/// </summary>
public readonly record struct SecurityStampValidationResult(bool IsValid, bool UserExists, bool UserEnabled);

/// <summary>
/// Validates that the security stamp embedded in a session cookie's claims
/// matches the current value stored in the database. If the stamp has been
/// rotated (e.g. after MFA reset, disable, or role change), the session is
/// considered invalid and should be rejected.
///
/// This service is scoped so it can use <see cref="SealForgeDbContext"/>.
/// </summary>
public class SecurityStampValidator
{
    private readonly SealForgeDbContext _db;

    public SecurityStampValidator(SealForgeDbContext db)
    {
        _db = db;
    }

    /// <summary>
    /// Validates the user's security stamp from the cookie principal against
    /// the database record.
    /// </summary>
    /// <param name="principal">The authenticated principal from the cookie.</param>
    /// <returns>
    /// A <see cref="SecurityStampValidationResult"/> indicating whether the
    /// session is valid, and whether the user exists/is enabled.
    /// </returns>
    public async Task<SecurityStampValidationResult> ValidateAsync(ClaimsPrincipal principal)
    {
        var userIdStr = principal.FindFirst(AuthConstants.AdminUserIdClaim)?.Value;
        if (string.IsNullOrEmpty(userIdStr) || !Guid.TryParse(userIdStr, out var userId))
        {
            return new SecurityStampValidationResult(false, false, false);
        }

        var claimStamp = principal.FindFirst(AuthConstants.SecurityStampClaim)?.Value;

        var user = await _db.Users.AsNoTracking()
            .FirstOrDefaultAsync(u => u.Id == userId);

        if (user == null)
        {
            return new SecurityStampValidationResult(false, false, false);
        }

        if (!user.Enabled)
        {
            return new SecurityStampValidationResult(false, true, false);
        }

        // If the stamp doesn't match, the session was issued before a stamp
        // rotation — reject it.
        if (string.IsNullOrEmpty(claimStamp) || claimStamp != user.SecurityStamp)
        {
            return new SecurityStampValidationResult(false, true, true);
        }

        return new SecurityStampValidationResult(true, true, true);
    }
}
