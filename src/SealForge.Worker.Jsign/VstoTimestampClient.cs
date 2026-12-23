using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using SealForge.Application;
using SealForge.Application.Dtos;

namespace SealForge.Worker.Jsign;

public sealed class VstoTimestampException : Exception
{
    public VstoTimestampException(string message) : base(message) { }
}

/// <summary>
/// Requests an RFC 3161 SHA-256 timestamp token over the exact inner manifest
/// signature bytes. Mage writes this token into the inner Signature's
/// ds:Object/as:Timestamp element. Only RFC 3161 is accepted; there is no
/// legacy SHA-1 counter-signature fallback.
/// </summary>
public sealed class VstoTimestampClient
{
    public const int MaxResponseBytes = 1024 * 1024;
    private static readonly TimeSpan RequestTimeout = TimeSpan.FromSeconds(30);

    private readonly HttpClient _httpClient;

    public VstoTimestampClient(HttpClient? httpClient = null)
    {
        _httpClient = httpClient ?? new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false
        });
    }

    public async Task<(byte[] EncodedToken, DateTimeOffset TimestampedAt)> RequestTimestampAsync(
        byte[] signatureValue,
        SigningTarget target,
        CancellationToken cancellationToken = default)
    {
        if (!TimestampAuthorityUrl.TryNormalize(target.TimestampUrl, out var timestampUrl, out _) ||
            string.IsNullOrWhiteSpace(timestampUrl))
            throw new VstoTimestampException("Timestamp URL is not configured.");

        var nonce = RandomNumberGenerator.GetBytes(16);
        Rfc3161TimestampRequest request;
        try
        {
            request = Rfc3161TimestampRequest.CreateFromData(
                signatureValue,
                HashAlgorithmName.SHA256,
                requestedPolicyId: null,
                nonce: nonce,
                requestSignerCertificates: true,
                extensions: null);
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            throw new VstoTimestampException("The RFC 3161 timestamp request could not be created.");
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(RequestTimeout);
        byte[] responseBytes;
        try
        {
            using var content = new ByteArrayContent(request.Encode());
            content.Headers.ContentType = new MediaTypeHeaderValue("application/timestamp-query");
            using var requestMessage = new HttpRequestMessage(HttpMethod.Post, timestampUrl)
            {
                Content = content
            };
            using var response = await _httpClient.SendAsync(
                requestMessage, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token);
            if (!response.IsSuccessStatusCode)
                throw new VstoTimestampException("The timestamp authority returned an unsuccessful HTTP response.");
            if (response.Content.Headers.ContentLength is > MaxResponseBytes)
                throw new VstoTimestampException("The timestamp authority response exceeds the size limit.");

            await using var responseStream = await response.Content.ReadAsStreamAsync(timeoutCts.Token);
            using var buffer = new MemoryStream();
            var chunk = new byte[81920];
            while (true)
            {
                var read = await responseStream.ReadAsync(chunk, timeoutCts.Token);
                if (read == 0)
                    break;
                if (buffer.Length + read > MaxResponseBytes)
                    throw new VstoTimestampException("The timestamp authority response exceeds the size limit.");
                buffer.Write(chunk, 0, read);
            }

            responseBytes = buffer.ToArray();
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            throw new VstoTimestampException("The timestamp authority request timed out.");
        }
        catch (HttpRequestException)
        {
            throw new VstoTimestampException("The timestamp authority request failed.");
        }

        Rfc3161TimestampToken? token;
        try
        {
            token = request.ProcessResponse(responseBytes, out var consumed);
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            throw new VstoTimestampException("The timestamp authority returned an invalid RFC 3161 response.");
        }

        if (token is null)
            throw new VstoTimestampException("The timestamp authority returned no RFC 3161 timestamp token.");
        if (!string.Equals(
                token.TokenInfo.HashAlgorithmId.Value,
                "2.16.840.1.101.3.4.2.1",
                StringComparison.OrdinalIgnoreCase))
            throw new VstoTimestampException("The timestamp authority did not use SHA-256.");
        if (!token.TokenInfo.GetMessageHash().Span.SequenceEqual(SHA256.HashData(signatureValue)))
            throw new VstoTimestampException("The timestamp token message imprint does not match the signature.");
        var extraCertificates = new X509Certificate2Collection();
        if (!token.VerifySignatureForData(signatureValue, out var tsaCertificate, extraCertificates) ||
            tsaCertificate is null)
            throw new VstoTimestampException("The timestamp token signature is invalid.");

        var encoded = token.AsSignedCms().Encode();
        if (encoded.Length == 0 || encoded.Length > VstoTrust.MaxTimestampTokenBytes)
            throw new VstoTimestampException("The encoded timestamp token exceeds the size limit.");
        return (encoded, token.TokenInfo.Timestamp);
    }
}
