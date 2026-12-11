namespace SealForge.Worker.Jsign;

internal readonly record struct RegisteredTokenIdentity(
    Guid Id,
    string Manufacturer,
    string ModulePath);

internal static class RegisteredTokenIdentityMatcher
{
    public static Guid? Find(
        IEnumerable<RegisteredTokenIdentity> candidates,
        string? manufacturer,
        string? modulePath)
    {
        var matches = candidates
            .Where(candidate =>
                string.Equals(candidate.Manufacturer, manufacturer, StringComparison.OrdinalIgnoreCase) &&
                SameModulePath(candidate.ModulePath, modulePath))
            .ToArray();
        return matches.Length == 1 ? matches[0].Id : null;
    }

    internal static bool SameModulePath(string left, string? right)
    {
        if (string.IsNullOrWhiteSpace(right))
            return false;

        // An unresolved path is not an identity. Falling back to the textual
        // path would let two different legacy spellings of the same missing
        // module select a registered token and skip its physical binding.
        return Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                left, out var leftPhysical, trimInput: false) &&
            Pkcs11ModuleCatalog.TryResolveTrustedModulePath(
                right, out var rightPhysical, trimInput: false) &&
            string.Equals(leftPhysical, rightPhysical, StringComparison.Ordinal);
    }
}
