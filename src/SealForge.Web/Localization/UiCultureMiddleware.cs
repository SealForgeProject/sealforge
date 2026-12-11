using System.Globalization;
using Microsoft.Extensions.Primitives;

namespace SealForge.Web.Localization;

/// <summary>
/// Selects the UI culture from the language cookie, then Accept-Language, then
/// English. The data culture stays invariant so number and date parsing do not
/// change with the UI language.
/// </summary>
public sealed class UiCultureMiddleware
{
    public const string CookieName = "SealForge.Language";
    public const string DefaultCulture = "en";
    public const string TurkishCulture = "tr";

    private static readonly CultureInfo English = CultureInfo.GetCultureInfo(DefaultCulture);
    private static readonly CultureInfo Turkish = CultureInfo.GetCultureInfo(TurkishCulture);

    private readonly RequestDelegate _next;

    public UiCultureMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        CultureInfo.CurrentCulture = CultureInfo.InvariantCulture;
        CultureInfo.CurrentUICulture = ResolveCulture(context.Request);
        await _next(context);
    }

    public static CultureInfo ResolveCulture(HttpRequest request)
    {
        if (TryNormalize(request.Cookies[CookieName], out var culture))
            return culture;

        if (TryResolveAcceptLanguage(request.Headers.AcceptLanguage, out culture))
            return culture;

        return English;
    }

    public static bool TryNormalize(string? value, out CultureInfo culture)
    {
        var language = PrimaryLanguage(value);
        switch (language)
        {
            case "en":
                culture = English;
                return true;
            case "tr":
                culture = Turkish;
                return true;
            default:
                culture = English;
                return false;
        }
    }

    public static string NormalizeOrDefault(string? value) =>
        TryNormalize(value, out var culture) ? culture.Name : DefaultCulture;

    private static string? PrimaryLanguage(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;

        var language = value.Trim();
        var separator = language.IndexOfAny(['-', '_']);
        if (separator >= 0)
            language = language[..separator];

        return language.ToLowerInvariant();
    }

    private static bool TryResolveAcceptLanguage(StringValues values, out CultureInfo culture)
    {
        var candidates = new List<(string Language, double Quality, int Order)>();
        var order = 0;

        foreach (var header in values)
        {
            if (string.IsNullOrWhiteSpace(header))
                continue;

            foreach (var entry in header.Split(','))
            {
                var parts = entry.Split(';');
                var language = parts[0].Trim();
                if (language.Length == 0)
                    continue;

                double quality = 1.0;
                for (var index = 1; index < parts.Length; index++)
                {
                    var parameter = parts[index].Trim();
                    if (!parameter.StartsWith("q=", StringComparison.OrdinalIgnoreCase))
                        continue;

                    if (!double.TryParse(
                            parameter[2..],
                            NumberStyles.Float,
                            CultureInfo.InvariantCulture,
                            out quality))
                    {
                        quality = 0;
                    }
                }

                if (quality <= 0)
                    continue;

                candidates.Add((language, quality, order++));
            }
        }

        foreach (var candidate in candidates.OrderByDescending(item => item.Quality).ThenBy(item => item.Order))
        {
            if (TryNormalize(candidate.Language, out culture))
                return true;
        }

        culture = English;
        return false;
    }
}
