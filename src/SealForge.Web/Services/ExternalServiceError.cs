using System.Net.Http;
using System.Text.Json;

namespace SealForge.Web.Services;

/// <summary>
/// Produces administrator-facing diagnostics for external service calls.
/// Messages must stay actionable without copying response bodies or secrets.
/// </summary>
internal static class ExternalServiceError
{
    public static string FromResponse(string operation, HttpResponseMessage response) =>
        $"{operation}: HTTP {(int)response.StatusCode} {response.ReasonPhrase ?? response.StatusCode.ToString()}.";

    public static string FromException(string operation, Exception exception) => exception switch
    {
        HttpRequestException http => $"{operation}: {OneLine(http.Message)}" +
            (http.StatusCode is { } status
                ? $" (HTTP {(int)status} {status})"
                : string.Empty),
        OperationCanceledException => $"{operation}: timed out.",
        JsonException json => $"{operation}: invalid response: {OneLine(json.Message)}",
        _ => $"{operation}: {exception.GetType().Name}: {OneLine(exception.Message)}"
    };

    private static string OneLine(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return "no detail";

        var single = string.Join(
            ' ',
            text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
        return single.Length <= 300 ? single : string.Concat(single.AsSpan(0, 300), "…");
    }
}
