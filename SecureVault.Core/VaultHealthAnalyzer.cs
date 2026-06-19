namespace SecureVault.Core;

public sealed class VaultHealthAnalyzer
{
    private readonly PasswordGenerator _passwordGenerator;

    public VaultHealthAnalyzer(PasswordGenerator passwordGenerator)
    {
        _passwordGenerator = passwordGenerator;
    }

    public VaultHealthReport Analyze(Vault vault)
    {
        var oldCutoff = DateTimeOffset.UtcNow.AddDays(-vault.Settings.OldPasswordDays);
        var weak = vault.Credentials
            .Where(c => _passwordGenerator.EvaluateStrength(c.Password).Score <= 2)
            .OrderBy(c => c.Title)
            .ToList();

        var reused = vault.Credentials
            .Where(c => !string.IsNullOrEmpty(c.Password))
            .GroupBy(c => c.Password)
            .Where(g => g.Count() > 1)
            .Select(g => (IReadOnlyList<CredentialEntry>)g.OrderBy(c => c.Title).ToList())
            .ToList();

        var old = vault.Credentials
            .Where(c => c.UpdatedAt <= oldCutoff)
            .OrderBy(c => c.UpdatedAt)
            .ToList();

        var duplicateTitles = vault.Credentials
            .GroupBy(c => c.Title.Trim(), StringComparer.OrdinalIgnoreCase)
            .Where(g => !string.IsNullOrWhiteSpace(g.Key) && g.Count() > 1)
            .SelectMany(g => g)
            .OrderBy(c => c.Title)
            .ToList();

        return new VaultHealthReport(vault.Credentials.Count, weak, reused, old, duplicateTitles);
    }
}
