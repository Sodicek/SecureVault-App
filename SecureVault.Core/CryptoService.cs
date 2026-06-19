using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecureVault.Core;

public sealed class CryptoService
{
    public const int SaltSize = 32;
    public const int NonceSize = 12;
    public const int TagSize = 16;
    public const int KeySize = 32;
    public const int DefaultIterations = 310_000;

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };

    public VaultFileEnvelope EncryptVault(Vault vault, string masterPassword, int iterations = DefaultIterations)
    {
        ValidateMasterPassword(masterPassword);
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var nonce = RandomNumberGenerator.GetBytes(NonceSize);
        var key = DeriveKey(masterPassword, salt, iterations);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(vault, JsonOptions);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagSize];

        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Encrypt(nonce, plaintext, ciphertext, tag, Encoding.UTF8.GetBytes("SecureVault:v1"));
            return new VaultFileEnvelope
            {
                VaultSchemaVersion = vault.Version,
                Iterations = iterations,
                Salt = Convert.ToBase64String(salt),
                Nonce = Convert.ToBase64String(nonce),
                Tag = Convert.ToBase64String(tag),
                Ciphertext = Convert.ToBase64String(ciphertext),
                CiphertextSha256 = Convert.ToHexString(SHA256.HashData(ciphertext)),
                CreatedAt = vault.CreatedAt,
                UpdatedAt = DateTimeOffset.UtcNow
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public Vault DecryptVault(VaultFileEnvelope envelope, string masterPassword)
    {
        ValidateMasterPassword(masterPassword);
        var salt = Convert.FromBase64String(envelope.Salt);
        var nonce = Convert.FromBase64String(envelope.Nonce);
        var tag = Convert.FromBase64String(envelope.Tag);
        var ciphertext = Convert.FromBase64String(envelope.Ciphertext);
        if (!string.IsNullOrWhiteSpace(envelope.CiphertextSha256))
        {
            var actualHash = Convert.ToHexString(SHA256.HashData(ciphertext));
            if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(actualHash),
                Encoding.ASCII.GetBytes(envelope.CiphertextSha256.ToUpperInvariant())))
            {
                throw new InvalidDataException("Vault ciphertext integrity metadata does not match.");
            }
        }

        var key = DeriveKey(masterPassword, salt, envelope.Iterations);
        var plaintext = new byte[ciphertext.Length];

        try
        {
            using var aes = new AesGcm(key, TagSize);
            aes.Decrypt(nonce, ciphertext, tag, plaintext, Encoding.UTF8.GetBytes("SecureVault:v1"));
            return JsonSerializer.Deserialize<Vault>(plaintext, JsonOptions) ?? throw new InvalidDataException("Vault data is empty.");
        }
        catch (CryptographicException ex)
        {
            throw new AuthenticationException("The master password is incorrect or the vault file was modified.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public static byte[] DeriveKey(string masterPassword, byte[] salt, int iterations)
    {
        if (iterations < 210_000)
        {
            throw new InvalidOperationException("PBKDF2 iteration count is below the application minimum.");
        }

        return Rfc2898DeriveBytes.Pbkdf2(masterPassword, salt, iterations, HashAlgorithmName.SHA256, KeySize);
    }

    public static void ValidateMasterPassword(string masterPassword)
    {
        if (string.IsNullOrWhiteSpace(masterPassword) || masterPassword.Length < 12)
        {
            throw new ArgumentException("Master password must be at least 12 characters.", nameof(masterPassword));
        }
    }
}
