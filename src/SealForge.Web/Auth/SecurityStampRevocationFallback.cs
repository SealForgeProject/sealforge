using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using SealForge.Infrastructure.Persistence;

namespace SealForge.Web.Auth;

/// <summary>
/// Durable fallback when a per-session revocation cannot be written. A fresh
/// scope avoids reusing a DbContext that still tracks the failed revocation row.
/// </summary>
public sealed class SecurityStampRevocationFallback(IServiceScopeFactory scopeFactory)
{
    public async Task<bool> TryRotateAsync(
        ClaimsPrincipal? principal,
        CancellationToken cancellationToken = default)
    {
        var rawUserId = principal?.FindFirst(AuthConstants.AdminUserIdClaim)?.Value
            ?? principal?.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (!Guid.TryParse(rawUserId, out var userId))
            return false;

        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<SealForgeDbContext>();
        var user = await db.Users.SingleOrDefaultAsync(
            candidate => candidate.Id == userId,
            cancellationToken);
        if (user is null)
            return false;

        user.RotateSecurityStamp();
        await db.SaveChangesAsync(cancellationToken);
        return true;
    }
}
