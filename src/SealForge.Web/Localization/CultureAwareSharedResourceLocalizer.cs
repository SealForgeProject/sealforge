using Microsoft.Extensions.Localization;

namespace SealForge.Web.Localization;

/// <summary>
/// Wraps the shared resource localizer so every lookup runs under the circuit's
/// selected UI culture, including background refreshes outside HTTP requests.
/// </summary>
public sealed class CultureAwareSharedResourceLocalizer : IStringLocalizer<SharedResource>
{
    private readonly IStringLocalizer _inner;
    private readonly UiCultureState _culture;

    public CultureAwareSharedResourceLocalizer(
        IStringLocalizerFactory factory,
        UiCultureState culture)
    {
        _inner = factory.Create(typeof(SharedResource));
        _culture = culture;
    }

    public LocalizedString this[string name]
    {
        get
        {
            using var scope = _culture.Apply();
            return _inner[name];
        }
    }

    public LocalizedString this[string name, params object[] arguments]
    {
        get
        {
            using var scope = _culture.Apply();
            return _inner[name, arguments];
        }
    }

    public IEnumerable<LocalizedString> GetAllStrings(bool includeParentCultures)
    {
        using var scope = _culture.Apply();
        return _inner.GetAllStrings(includeParentCultures).ToArray();
    }
}
