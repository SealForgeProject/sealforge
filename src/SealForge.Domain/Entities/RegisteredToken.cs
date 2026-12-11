namespace SealForge.Domain.Entities;

/// <summary>An enrolled physical token. Retirement never transfers its permissions.</summary>
public sealed class RegisteredToken
{
    public Guid Id { get; private set; }
    public ulong SlotId { get; private set; }
    public string ModulePath { get; private set; } = null!;
    public string Label { get; private set; } = null!;
    public string Serial { get; private set; } = null!;
    public string Manufacturer { get; private set; } = null!;
    public string TimestampUrl { get; private set; } = string.Empty;
    public bool PinPersist { get; private set; }
    public bool PinSingleUse { get; private set; }
    public bool Enabled { get; private set; } = true;
    public DateTimeOffset CreatedAt { get; private set; }
    public List<TokenCertificate> Certificates { get; private set; } = [];

    private RegisteredToken() { }

    public RegisteredToken(ulong slotId, string modulePath, string label, string serial, string manufacturer)
    {
        if (string.IsNullOrWhiteSpace(modulePath) || !Path.IsPathFullyQualified(modulePath) ||
            !modulePath.EndsWith(".so", StringComparison.Ordinal) || modulePath.Any(c => char.IsControl(c) || c is '"' or '\''))
            throw new ArgumentException("An absolute Linux PKCS#11 module path is required.", nameof(modulePath));
        if (string.IsNullOrWhiteSpace(serial) || string.IsNullOrWhiteSpace(manufacturer))
            throw new ArgumentException("A token serial and manufacturer are required for stable identity.");
        Id = Guid.NewGuid();
        SlotId = slotId;
        ModulePath = modulePath;
        Label = label.Trim();
        Serial = serial.Trim();
        Manufacturer = manufacturer.Trim();
        CreatedAt = DateTimeOffset.UtcNow;
    }

    /// <summary>
    /// Stores the signing policy owned by this token. The caller normalizes and
    /// validates the URL; a blank value is valid to store and blocks signing.
    /// </summary>
    public void SetOperationalSettings(string timestampUrl, bool pinPersist, bool pinSingleUse = false)
    {
        if (pinPersist && pinSingleUse)
            throw new ArgumentException(
                "PIN persistence and single-job use are mutually exclusive.");
        TimestampUrl = timestampUrl ?? throw new ArgumentNullException(nameof(timestampUrl));
        PinPersist = pinPersist;
        PinSingleUse = pinSingleUse;
    }

    public void Retire() => Enabled = false;

    /// <summary>
    /// Records the token's current PKCS#11 slot. This is diagnostic metadata;
    /// signing and status resolve the slot live from serial and manufacturer.
    /// </summary>
    public void UpdateLastSeenSlot(ulong slotId) => SlotId = slotId;
}
