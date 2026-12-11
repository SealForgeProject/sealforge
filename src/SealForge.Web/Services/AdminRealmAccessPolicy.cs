using System.Linq.Expressions;
using SealForge.Domain.Entities;
using SealForge.Domain.Enums;

namespace SealForge.Web.Services;

/// <summary>
/// One definition of a usable administrator identity. An identity is usable
/// only when it is live in a live, enabled local or LDAP realm.
/// </summary>
internal static class AdminRealmAccessPolicy
{
    public static Expression<Func<UserIdentity, bool>> UsableIdentity { get; } =
        identity => identity.DeletedAt == null &&
            identity.Enabled &&
            identity.AuthRealm != null &&
            identity.AuthRealm.Enabled &&
            identity.AuthRealm.DeletedAt == null &&
            (identity.AuthRealm.ProviderType == AuthRealmProviderType.Local ||
             identity.AuthRealm.ProviderType == AuthRealmProviderType.Ldap);
}
