using System.Net.Http.Json;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace SealForge.Web.Services;

/// <summary>Cached result of the latest stable release lookup.</summary>
public sealed record ReleaseUpdateStatus(
    string CurrentVersion,
    string? LatestVersion,
    string? ReleaseUrl,
    DateTimeOffset? CheckedAtUtc)
{
    public bool IsUpdateAvailable =>
        !string.IsNullOrWhiteSpace(LatestVersion) &&
        !string.IsNullOrWhiteSpace(ReleaseUrl);
}

/// <summary>Read side used by the UI; refreshed by the hosted monitor.</summary>
public interface IReleaseUpdateService
{
    ReleaseUpdateStatus Current { get; }

    event Action? Changed;

    Task RefreshAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Looks up the latest stable GitHub release and keeps a small in-memory
/// snapshot. Network failures leave the previous snapshot untouched.
/// </summary>
public sealed class ReleaseUpdateService : IReleaseUpdateService
{
    public const string HttpClientName = "ReleaseUpdate";
    private const string LatestReleasePath = "repos/SealForgeProject/sealforge/releases/latest";

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<ReleaseUpdateService> _logger;
    private ReleaseUpdateStatus _current = new(ProductVersion.Value, null, null, null);

    public ReleaseUpdateService(
        IHttpClientFactory httpClientFactory,
        ILogger<ReleaseUpdateService> logger)
    {
        _httpClientFactory = httpClientFactory;
        _logger = logger;
    }

    public event Action? Changed;

    public ReleaseUpdateStatus Current => Volatile.Read(ref _current);

    public async Task RefreshAsync(CancellationToken cancellationToken)
    {
        try
        {
            var client = _httpClientFactory.CreateClient(HttpClientName);
            using var response = await client.GetAsync(LatestReleasePath, cancellationToken);
            if (!response.IsSuccessStatusCode)
            {
                return;
            }

            var release = await response.Content.ReadFromJsonAsync<GitHubRelease>(
                cancellationToken: cancellationToken);
            if (release is null ||
                !TryParseStableTag(release.TagName, out var latest) ||
                !TryParseCurrentVersion(ProductVersion.Value, out var current) ||
                !IsReleaseUrl(release.HtmlUrl))
            {
                return;
            }

            var update = latest > current
                ? new ReleaseUpdateStatus(
                    ProductVersion.Value,
                    release.TagName,
                    release.HtmlUrl,
                    DateTimeOffset.UtcNow)
                : new ReleaseUpdateStatus(
                    ProductVersion.Value,
                    null,
                    null,
                    DateTimeOffset.UtcNow);

            Volatile.Write(ref _current, update);
            try
            {
                Changed?.Invoke();
            }
            catch (Exception ex)
            {
                _logger.LogDebug(ex, "A release update subscriber failed.");
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            // Update checks are advisory; never surface a network failure.
            _logger.LogDebug(ex, "Release update check failed.");
        }
    }

    private static bool TryParseStableTag(string? tag, out Version version)
    {
        version = null!;
        if (string.IsNullOrWhiteSpace(tag) ||
            !tag.StartsWith('v') ||
            tag.Contains('-', StringComparison.Ordinal))
        {
            return false;
        }

        return Version.TryParse(tag[1..], out version!) && version.Build >= 0;
    }

    private static bool TryParseCurrentVersion(string current, out Version version)
    {
        version = null!;
        var core = current.Split('+')[0].Split('-')[0];
        return Version.TryParse(core, out version!) && version.Build >= 0;
    }

    private static bool IsReleaseUrl(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
        uri.Scheme == Uri.UriSchemeHttps &&
        string.Equals(uri.Host, "github.com", StringComparison.OrdinalIgnoreCase) &&
        uri.AbsolutePath.StartsWith(
            "/SealForgeProject/sealforge/releases/",
            StringComparison.Ordinal);

    private sealed record GitHubRelease(
        [property: JsonPropertyName("tag_name")] string? TagName,
        [property: JsonPropertyName("html_url")] string? HtmlUrl);
}
