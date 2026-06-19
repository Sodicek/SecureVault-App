namespace SecureVault.Core;

public sealed class VaultService
{
    private readonly CryptoService _cryptoService;
    private readonly IVaultStorage _storage;
    private readonly VaultMigrationService _migrationService;

    public VaultService(CryptoService cryptoService, IVaultStorage? storage = null, VaultMigrationService? migrationService = null)
    {
        _cryptoService = cryptoService;
        _storage = storage ?? new FileVaultStorage();
        _migrationService = migrationService ?? new VaultMigrationService();
    }

    public string VaultPath => _storage.VaultPath;

    public bool VaultExists => _storage.Exists;

    public async Task CreateAsync(Vault vault, string masterPassword, CancellationToken cancellationToken = default)
    {
        await SaveAsync(vault, masterPassword, cancellationToken);
    }

    public async Task<Vault> UnlockAsync(string masterPassword, CancellationToken cancellationToken = default)
    {
        if (!VaultExists)
        {
            throw new FileNotFoundException("No local vault exists yet.");
        }

        var envelope = await _storage.ReadAsync(cancellationToken);
        var vault = _cryptoService.DecryptVault(envelope, masterPassword);
        return _migrationService.Migrate(vault);
    }

    public async Task SaveAsync(Vault vault, string masterPassword, CancellationToken cancellationToken = default)
    {
        vault = _migrationService.Migrate(vault);
        vault.UpdatedAt = DateTimeOffset.UtcNow;
        var iterations = Math.Max(vault.Settings.Pbkdf2Iterations, CryptoService.DefaultIterations);
        var envelope = _cryptoService.EncryptVault(vault, masterPassword, iterations);
        await _storage.WriteAsync(envelope, cancellationToken);
    }

    public async Task ExportEncryptedAsync(Vault vault, string masterPassword, string destinationPath, CancellationToken cancellationToken = default)
    {
        vault = _migrationService.Migrate(vault);
        var iterations = Math.Max(vault.Settings.Pbkdf2Iterations, CryptoService.DefaultIterations);
        var envelope = _cryptoService.EncryptVault(vault, masterPassword, iterations);
        await new FileVaultStorage(destinationPath).WriteAsync(envelope, cancellationToken);
    }

    public async Task<Vault> ImportEncryptedAsync(string sourcePath, string masterPassword, CancellationToken cancellationToken = default)
    {
        var envelope = await new FileVaultStorage(sourcePath).ReadAsync(cancellationToken);
        var vault = _cryptoService.DecryptVault(envelope, masterPassword);
        return _migrationService.Migrate(vault);
    }
}
