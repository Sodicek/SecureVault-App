using System.Security.Cryptography;

namespace SecureVault.Core;

public static class TotpService
{
    private const int TimeStep = 30;
    private const int OtpDigits = 6;

    public static string GenerateTotp(string base32Secret, DateTimeOffset? at = null)
    {
        var key = DecodeBase32(Normalize(base32Secret));
        try
        {
            var counter = (long)((at ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds() / TimeStep);
            var counterBytes = BitConverter.GetBytes(counter);
            if (BitConverter.IsLittleEndian) Array.Reverse(counterBytes);
            using var hmac = new HMACSHA1(key);
            var hash = hmac.ComputeHash(counterBytes);
            var offset = hash[^1] & 0x0F;
            var binary = ((hash[offset] & 0x7F) << 24)
                       | ((hash[offset + 1] & 0xFF) << 16)
                       | ((hash[offset + 2] & 0xFF) << 8)
                       |  (hash[offset + 3] & 0xFF);
            return (binary % 1_000_000).ToString("D6");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    public static int SecondsRemaining(DateTimeOffset? at = null)
    {
        var unix = (at ?? DateTimeOffset.UtcNow).ToUnixTimeSeconds();
        return TimeStep - (int)(unix % TimeStep);
    }

    public static bool IsValidBase32(string secret)
    {
        if (string.IsNullOrWhiteSpace(secret)) return false;
        try
        {
            return DecodeBase32(Normalize(secret)).Length >= 10;
        }
        catch
        {
            return false;
        }
    }

    private static string Normalize(string s) =>
        s.Trim().ToUpperInvariant().Replace(" ", "").Replace("-", "");

    private static byte[] DecodeBase32(string s)
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        s = s.TrimEnd('=');
        var result = new byte[s.Length * 5 / 8];
        int buffer = 0, bitsLeft = 0, index = 0;
        foreach (var c in s)
        {
            var value = alphabet.IndexOf(c, StringComparison.Ordinal);
            if (value < 0) throw new FormatException($"Invalid base32 character: '{c}'");
            buffer = (buffer << 5) | value;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                result[index++] = (byte)(buffer >> (bitsLeft - 8));
                bitsLeft -= 8;
            }
        }
        return result;
    }
}
