using System.Globalization;
using Microsoft.AspNetCore.Http;

namespace SealForge.Web.Localization;

/// <summary>
/// Circuit-scoped UI culture. Background renders and timers do not run inside
/// the original HTTP request, so the localizer must restore this culture for
/// every lookup instead of relying on the ambient request culture.
/// </summary>
public sealed class UiCultureState
{
    private readonly IHttpContextAccessor _httpContextAccessor;
    private CultureInfo _culture = CultureInfo.CurrentUICulture;

    public UiCultureState(IHttpContextAccessor httpContextAccessor)
    {
        _httpContextAccessor = httpContextAccessor;
    }

    public CultureInfo Culture => _culture;

    public void CaptureFromHttpContext()
    {
        var context = _httpContextAccessor.HttpContext;
        if (context is not null)
            _culture = UiCultureMiddleware.ResolveCulture(context.Request);
    }

    public IDisposable Apply()
    {
        var previousUi = CultureInfo.CurrentUICulture;
        var previous = CultureInfo.CurrentCulture;
        CultureInfo.CurrentUICulture = _culture;
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        return new Restore(previousUi, previous);
    }

    private sealed class Restore(CultureInfo ui, CultureInfo culture) : IDisposable
    {
        public void Dispose()
        {
            CultureInfo.CurrentUICulture = ui;
            CultureInfo.CurrentCulture = culture;
        }
    }
}
