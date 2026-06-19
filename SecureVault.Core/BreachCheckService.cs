using System.Globalization;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;

namespace SecureVault.Core;

public sealed class BreachCheckService
{
    private const string RangeEndpoint = "https://api.pwnedpasswords.com/range/";
    private const int MaxCacheEntries = 512;
    private readonly HttpClient _httpClient;
    private readonly Dictionary<string, string> _rangeCache = new(StringComparer.OrdinalIgnoreCase);

    public BreachCheckService(HttpClient? httpClient = null)
    {
        _httpClient = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        if (!_httpClient.DefaultRequestHeaders.UserAgent.Any())
        {
            _httpClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("SecureVault", "1.0"));
        }
    }

    public async Task<BreachCheckResult> CheckPasswordAsync(string password, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrEmpty(password))
        {
            throw new ArgumentException("Password is required for breach checking.", nameof(password));
        }

        var hash = ComputeSha1Hex(password);
        var prefix = hash[..5];
        var suffix = hash[5..];

        if (!_rangeCache.TryGetValue(prefix, out var content))
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, RangeEndpoint + prefix);
            request.Headers.Add("Add-Padding", "true");
            using var response = await _httpClient.SendAsync(request, cancellationToken);
            response.EnsureSuccessStatusCode();
            content = await response.Content.ReadAsStringAsync(cancellationToken);
            if (_rangeCache.Count >= MaxCacheEntries)
            {
                _rangeCache.Clear();
            }

            _rangeCache[prefix] = content;
        }

        var count = FindSuffixCount(content, suffix);
        return new BreachCheckResult(count > 0, count, prefix);
    }

    public static string ComputeSha1Hex(string value)
    {
        var bytes = SHA1.HashData(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(bytes);
    }

    public static int FindSuffixCount(string rangeResponse, string suffix)
    {
        using var reader = new StringReader(rangeResponse);
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            var parts = line.Split(':', 2);
            if (parts.Length != 2 || !parts[0].Equals(suffix, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            return int.TryParse(parts[1], NumberStyles.Integer, CultureInfo.InvariantCulture, out var count)
                ? count
                : 0;
        }

        return 0;
    }
}
