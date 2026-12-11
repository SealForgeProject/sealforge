using System.Globalization;
using Microsoft.AspNetCore.Http;
using SealForge.Web.Localization;

namespace SealForge.Tests;

public sealed class UiCultureMiddlewareTests
{
    [Theory]
    [InlineData(null, null, "en")]
    [InlineData("tr", "en", "tr")]
    [InlineData("en", "tr", "en")]
    [InlineData("invalid", "tr", "tr")]
    [InlineData(null, "tr-TR,tr;q=0.9,en;q=0.8", "tr")]
    [InlineData(null, "en;q=0.4,tr;q=0.8", "tr")]
    [InlineData(null, "de-DE,de;q=0.9", "en")]
    public async Task InvokeAsync_ResolvesCookieThenAcceptLanguageThenEnglish(
        string? cookieCulture,
        string? acceptLanguage,
        string expectedUiCulture)
    {
        var context = new DefaultHttpContext();
        if (cookieCulture is not null)
        {
            context.Request.Headers.Cookie =
                $"{UiCultureMiddleware.CookieName}={cookieCulture}";
        }

        if (acceptLanguage is not null)
        {
            context.Request.Headers.AcceptLanguage = acceptLanguage;
        }

        string? observedUiCulture = null;
        var observedDataCulture = CultureInfo.InvariantCulture;
        var middleware = new UiCultureMiddleware(_ =>
        {
            observedUiCulture = CultureInfo.CurrentUICulture.Name;
            observedDataCulture = CultureInfo.CurrentCulture;
            return Task.CompletedTask;
        });

        var previousUiCulture = CultureInfo.CurrentUICulture;
        var previousCulture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo("de-DE");
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("de-DE");

            await middleware.InvokeAsync(context);
        }
        finally
        {
            CultureInfo.CurrentUICulture = previousUiCulture;
            CultureInfo.CurrentCulture = previousCulture;
        }

        Assert.Equal(expectedUiCulture, observedUiCulture);
        Assert.Equal(CultureInfo.InvariantCulture, observedDataCulture);
    }
}
