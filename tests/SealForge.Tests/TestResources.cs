using System.Globalization;
using System.Resources;

namespace SealForge.Tests;

/// <summary>
/// Resolves expected UI text through the SharedResource key instead of a
/// hardcoded English literal, so resx wording changes do not break tests.
/// </summary>
internal static class TestResources
{
    private static readonly ResourceManager Manager =
        new("SealForge.Web.Resources.SharedResource", typeof(SealForge.Web.SharedResource).Assembly);

    public static string Text(string key) =>
        Manager.GetString(key, CultureInfo.InvariantCulture)
        ?? throw new InvalidOperationException($"Missing SharedResource key '{key}'.");
}
