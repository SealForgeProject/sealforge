using System.Text.Json;

namespace SealForge.Web.Services;

public static class AuditDataFormatter
{
    public static string PrettifyJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json))
            return json ?? string.Empty;

        try
        {
            using var parsed = JsonDocument.Parse(json);
            return JsonSerializer.Serialize(
                parsed.RootElement,
                new JsonSerializerOptions { WriteIndented = true });
        }
        catch
        {
            return json;
        }
    }
}
