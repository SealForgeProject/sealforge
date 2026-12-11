using Microsoft.Extensions.Configuration;

namespace SealForge.Web.Infrastructure;

/// <summary>
/// Adds the X-Sealforge-Internal shared-secret header to every outgoing
/// request. Used by typed and named HttpClient instances that call the
/// worker's internal bridge-only API.
/// </summary>
public sealed class WorkerInternalAuthHandler : DelegatingHandler
{
    private readonly string _secret;

    public WorkerInternalAuthHandler(IConfiguration configuration)
    {
        _secret = configuration["Worker:InternalApiSecret"]
            ?? string.Empty;
    }

    protected override async Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        if (!string.IsNullOrEmpty(_secret))
        {
            request.Headers.TryAddWithoutValidation(
                "X-Sealforge-Internal",
                _secret);
        }

        return await base.SendAsync(request, cancellationToken);
    }
}
