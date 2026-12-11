namespace SealForge.Web.Auth;

/// <summary>
/// Generates TOTP QR codes with a consistent account label: Username@RealmName.
///
/// SealForge issuer, SHA-1, 6 digits, 30-second period.
/// </summary>
public static class TotpQrGenerator
{
    private const string Issuer = "SealForge";
    private const string Algorithm = "SHA1";
    private const int Digits = 6;
    private const int Period = 30;

    /// <summary>
    /// Generates a base64-encoded PNG QR code for TOTP enrollment.
    /// The realm in the account label is trimmed, lower-cased, and has spaces
    /// replaced with underscores: <c>username@realm_name</c>.
    /// </summary>
    public static string GenerateQrCodeBase64(string username, string realmName, string secretBase32)
    {
        var issuer = Uri.EscapeDataString(Issuer);
        var normalizedRealm = realmName.Trim().ToLowerInvariant().Replace(' ', '_');
        var account = Uri.EscapeDataString($"{username}@{normalizedRealm}");
        var otpauthUri = $"otpauth://totp/{issuer}:{account}?secret={secretBase32}&issuer={issuer}&algorithm={Algorithm}&digits={Digits}&period={Period}";

        using var qrGenerator = new QRCoder.QRCodeGenerator();
        using var qrData = qrGenerator.CreateQrCode(otpauthUri, QRCoder.QRCodeGenerator.ECCLevel.M);
        using var qrCode = new QRCoder.PngByteQRCode(qrData);
        return Convert.ToBase64String(qrCode.GetGraphic(4));
    }
}
