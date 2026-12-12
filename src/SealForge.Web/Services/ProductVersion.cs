using System.Reflection;

namespace SealForge.Web.Services;

/// <summary>
/// Single source for the running product version used by the footer and the
/// release checker. The build version comes from Directory.Build.props.
/// </summary>
public static class ProductVersion
{
    public static string Value { get; } = Resolve();

    private static string Resolve()
    {
        var assembly = typeof(ProductVersion).Assembly;
        var informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(informational))
        {
            return informational.Split('+')[0];
        }

        return assembly.GetName().Version?.ToString(3) ?? "dev";
    }
}
