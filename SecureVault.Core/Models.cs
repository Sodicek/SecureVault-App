using System.Text.Json.Serialization;

namespace SecureVault.Core;

public sealed class Vault
{
    public int Version { get; set; } = VaultMigrationService.CurrentVersion;
    public List<CredentialEntry> Credentials { get; set; } = [];
    public List<SecureNote> SecureNotes { get; set; } = [];
    public VaultSettings Settings { get; set; } = new();
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class CredentialEntry
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Title { get; set; } = "";
    public string Username { get; set; } = "";
    public string Password { get; set; } = "";
    public string Url { get; set; } = "";
    public string Notes { get; set; } = "";
    public string TotpSecret { get; set; } = "";
    public List<string> Tags { get; set; } = [];
    public bool Favorite { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastUsedAt { get; set; }
    public List<PasswordHistoryItem> PasswordHistory { get; set; } = [];
}

public sealed class PasswordHistoryItem
{
    public string Password { get; set; } = "";
    public DateTimeOffset ChangedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class SecureNote
{
    public Guid Id { get; set; } = Guid.NewGuid();
    public string Title { get; set; } = "";
    public string Body { get; set; } = "";
    public bool Favorite { get; set; }
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class VaultSettings
{
    public ThemeMode Theme { get; set; } = ThemeMode.Dark;
    public int AutoLockMinutes { get; set; } = 5;
    public int ClipboardClearSeconds { get; set; } = 30;
    public int OldPasswordDays { get; set; } = 180;
    public int Pbkdf2Iterations { get; set; } = CryptoService.DefaultIterations;
    public bool BreachCheckEnabled { get; set; }
    public bool LockOnMinimize { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
}

[JsonConverter(typeof(JsonStringEnumConverter<ThemeMode>))]
public enum ThemeMode
{
    Dark,
    Light
}

public sealed class GeneratorOptions
{
    public int Length { get; set; } = 24;
    public bool IncludeUppercase { get; set; } = true;
    public bool IncludeLowercase { get; set; } = true;
    public bool IncludeDigits { get; set; } = true;
    public bool IncludeSymbols { get; set; } = true;
    public bool ExcludeSimilar { get; set; } = true;
}

public sealed record GeneratorPreset(string Name, GeneratorOptions Options)
{
    public static IReadOnlyList<GeneratorPreset> Defaults { get; } =
    [
        new("Balanced", new GeneratorOptions { Length = 24, IncludeSymbols = true }),
        new("Maximum", new GeneratorOptions { Length = 32, IncludeSymbols = true, ExcludeSimilar = false }),
        new("Memorable", new GeneratorOptions { Length = 18, IncludeSymbols = false, ExcludeSimilar = true })
    ];
}

public sealed record GeneratedPassword(string Value, double EntropyBits, PasswordStrength Strength);

public sealed record PasswordStrength(int Score, string Label, IReadOnlyList<string> Warnings)
{
    public static PasswordStrength VeryWeak(IReadOnlyList<string> warnings) => new(0, "Very weak", warnings);
}

public sealed record VaultHealthReport(
    int TotalCredentials,
    IReadOnlyList<CredentialEntry> Weak,
    IReadOnlyList<IReadOnlyList<CredentialEntry>> ReusedGroups,
    IReadOnlyList<CredentialEntry> Old,
    IReadOnlyList<CredentialEntry> DuplicateTitles);

public sealed record BreachCheckResult(bool IsPwned, int Count, string HashPrefix)
{
    public string DisplayText => IsPwned
        ? $"Found in known breach data {Count:N0} times."
        : "Not found in the checked breach corpus.";
}

public sealed record ValidationResult(bool IsValid, IReadOnlyList<string> Errors)
{
    public static ValidationResult Success { get; } = new(true, []);
}

public sealed class VaultFileEnvelope
{
    public int Version { get; set; } = 1;
    public int VaultSchemaVersion { get; set; } = VaultMigrationService.CurrentVersion;
    public string AppVersion { get; set; } = "1.0.0";
    public string BackupId { get; set; } = Guid.NewGuid().ToString("N");
    public string Kdf { get; set; } = "PBKDF2-HMAC-SHA256";
    public int Iterations { get; set; }
    public string Salt { get; set; } = "";
    public string Cipher { get; set; } = "AES-256-GCM";
    public string Nonce { get; set; } = "";
    public string Tag { get; set; } = "";
    public string Ciphertext { get; set; } = "";
    public string CiphertextSha256 { get; set; } = "";
    public DateTimeOffset CreatedAt { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedAt { get; set; } = DateTimeOffset.UtcNow;
}

public sealed class AppPreferences
{
    public ThemeMode LastTheme { get; set; } = ThemeMode.Dark;
    public int LastSelectedTab { get; set; }
    public double WindowWidth { get; set; } = 1180;
    public double WindowHeight { get; set; } = 820;
}

public sealed record ImportedCredentialBatch(IReadOnlyList<CredentialEntry> Credentials, IReadOnlyList<string> Warnings);

public sealed record KdfCalibrationResult(int Iterations, TimeSpan Elapsed);
