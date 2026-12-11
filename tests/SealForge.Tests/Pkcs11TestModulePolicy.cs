using SealForge.Worker.Jsign;

namespace SealForge.Tests;

internal static class Pkcs11TestModulePolicy
{
    [System.Runtime.CompilerServices.ModuleInitializer]
    internal static void Initialize()
    {
        Pkcs11ModuleCatalog.AddTrustedRootForTests(Path.GetTempPath());
        Pkcs11ModuleCatalog.AddTrustedRootForTests("/usr/lib/softhsm");
        AddPhysicalModuleDirectory("/usr/lib/softhsm/libsofthsm2.so");
    }

    private static void AddPhysicalModuleDirectory(string candidate)
    {
        if (!File.Exists(candidate))
            return;

        var physical = new FileInfo(candidate).ResolveLinkTarget(returnFinalTarget: true)?.FullName
            ?? Path.GetFullPath(candidate);
        var directory = Path.GetDirectoryName(physical);
        if (!string.IsNullOrWhiteSpace(directory))
            Pkcs11ModuleCatalog.AddTrustedRootForTests(directory);
    }
}
