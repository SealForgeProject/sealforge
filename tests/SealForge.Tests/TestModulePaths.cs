namespace SealForge.Tests;

internal static class TestModulePaths
{
    public static readonly string Existing = Create();

    private static string Create()
    {
        var path = Path.Combine(Path.GetTempPath(), "sealforge-test-pkcs11.so");
        File.WriteAllText(path, "fixture");
        return path;
    }
}
