namespace SecureVault.Core;

public interface IKeyDerivationProvider
{
    string Name { get; }
    bool IsAvailable { get; }
    byte[] DeriveKey(string masterPassword, byte[] salt, int outputBytes);
}

public sealed class Pbkdf2KeyDerivationProvider : IKeyDerivationProvider
{
    public string Name => "PBKDF2-HMAC-SHA256";
    public bool IsAvailable => true;

    public byte[] DeriveKey(string masterPassword, byte[] salt, int outputBytes)
    {
        if (outputBytes != CryptoService.KeySize)
        {
            throw new ArgumentOutOfRangeException(nameof(outputBytes), "SecureVault currently derives 256-bit vault keys.");
        }

        return CryptoService.DeriveKey(masterPassword, salt, CryptoService.DefaultIterations);
    }
}

public sealed class Argon2idKeyDerivationProvider : IKeyDerivationProvider
{
    public string Name => "Argon2id";
    public bool IsAvailable => false;

    public byte[] DeriveKey(string masterPassword, byte[] salt, int outputBytes)
    {
        throw new NotSupportedException("Argon2id requires adding and reviewing an audited third-party implementation; the .NET base class library does not include Argon2id.");
    }
}
