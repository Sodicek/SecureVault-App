using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace SecureVault.Core;

public interface IClock
{
    DateTimeOffset UtcNow { get; }
}

public sealed class SystemClock : IClock
{
    public DateTimeOffset UtcNow => DateTimeOffset.UtcNow;
}

public interface IVaultStorage
{
    string VaultPath { get; }
    bool Exists { get; }
    Task<VaultFileEnvelope> ReadAsync(CancellationToken cancellationToken = default);
    Task WriteAsync(VaultFileEnvelope envelope, CancellationToken cancellationToken = default);
}

public sealed class FileVaultStorage : IVaultStorage
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    public FileVaultStorage(string? vaultPath = null)
    {
        VaultPath = vaultPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "SecureVault",
            "vault.svlt");
    }

    public string VaultPath { get; }

    public bool Exists => File.Exists(VaultPath);

    public async Task<VaultFileEnvelope> ReadAsync(CancellationToken cancellationToken = default)
    {
        await using var stream = File.OpenRead(VaultPath);
        return await JsonSerializer.DeserializeAsync<VaultFileEnvelope>(stream, JsonOptions, cancellationToken)
            ?? throw new InvalidDataException("Vault file is not readable.");
    }

    public async Task WriteAsync(VaultFileEnvelope envelope, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(VaultPath)!);
        var tempPath = VaultPath + ".tmp";
        await using (var stream = File.Create(tempPath))
        {
            await JsonSerializer.SerializeAsync(stream, envelope, JsonOptions, cancellationToken);
        }

        File.Move(tempPath, VaultPath, true);
    }
}

public sealed class VaultMigrationService
{
    public const int CurrentVersion = 2;

    public Vault Migrate(Vault vault)
    {
        if (vault.Version <= 0)
        {
            vault.Version = 1;
        }

        if (vault.Version < 2)
        {
            vault.Settings.Pbkdf2Iterations = Math.Max(vault.Settings.Pbkdf2Iterations, CryptoService.DefaultIterations);
            vault.Settings.LockOnMinimize = true;
            vault.Settings.MinimizeToTray = true;
            vault.Version = 2;
        }

        vault.Version = CurrentVersion;
        return vault;
    }
}

public sealed class AppPreferencesService
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    public string PreferencesPath { get; }

    public AppPreferencesService(string? preferencesPath = null)
    {
        PreferencesPath = preferencesPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "SecureVault",
            "preferences.json");
    }

    public async Task<AppPreferences> LoadAsync(CancellationToken cancellationToken = default)
    {
        if (!File.Exists(PreferencesPath))
        {
            return new AppPreferences();
        }

        await using var stream = File.OpenRead(PreferencesPath);
        return await JsonSerializer.DeserializeAsync<AppPreferences>(stream, JsonOptions, cancellationToken)
            ?? new AppPreferences();
    }

    public async Task SaveAsync(AppPreferences preferences, CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(PreferencesPath)!);
        var tempPath = PreferencesPath + ".tmp";
        await using (var stream = File.Create(tempPath))
        {
            await JsonSerializer.SerializeAsync(stream, preferences, JsonOptions, cancellationToken);
        }

        File.Move(tempPath, PreferencesPath, true);
    }
}

public sealed class KdfCalibrationService
{
    public KdfCalibrationResult CalibratePbkdf2(string samplePassword, TimeSpan targetDuration)
    {
        CryptoService.ValidateMasterPassword(samplePassword);
        var iterations = CryptoService.DefaultIterations;
        var salt = RandomNumberGenerator.GetBytes(CryptoService.SaltSize);
        var elapsed = TimeSpan.Zero;

        for (var attempt = 0; attempt < 6; attempt++)
        {
            var sw = Stopwatch.StartNew();
            var key = CryptoService.DeriveKey(samplePassword, salt, iterations);
            sw.Stop();
            CryptographicOperations.ZeroMemory(key);
            elapsed = sw.Elapsed;

            if (elapsed >= targetDuration || elapsed.TotalMilliseconds <= 0)
            {
                break;
            }

            var factor = Math.Clamp(targetDuration.TotalMilliseconds / elapsed.TotalMilliseconds, 1.1, 3.0);
            iterations = Math.Clamp((int)(iterations * factor), CryptoService.DefaultIterations, 2_000_000);
        }

        return new KdfCalibrationResult(iterations, elapsed);
    }
}
