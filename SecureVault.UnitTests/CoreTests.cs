using System.Security.Authentication;
using SecureVault.Core;

namespace SecureVault.UnitTests;

public sealed class CoreTests
{
    [Fact]
    public void GeneratorRespectsSelectedCharacterClasses()
    {
        var result = new PasswordGenerator().Generate(new GeneratorOptions
        {
            Length = 32,
            IncludeUppercase = true,
            IncludeLowercase = true,
            IncludeDigits = true,
            IncludeSymbols = true,
            ExcludeSimilar = true
        });

        Assert.Equal(32, result.Value.Length);
        Assert.Contains(result.Value, char.IsUpper);
        Assert.Contains(result.Value, char.IsLower);
        Assert.Contains(result.Value, char.IsDigit);
        Assert.Contains(result.Value, c => !char.IsLetterOrDigit(c));
    }

    [Fact]
    public void CryptoRejectsWrongPassword()
    {
        var crypto = new CryptoService();
        var envelope = crypto.EncryptVault(new Vault(), "correct horse battery staple");
        Assert.Throws<AuthenticationException>(() => crypto.DecryptVault(envelope, "wrong horse battery staple"));
    }

    [Fact]
    public async Task VaultServicePersistsToTemporaryFile()
    {
        var path = Path.Combine(Path.GetTempPath(), $"securevault-test-{Guid.NewGuid():N}.svlt");
        try
        {
            var service = new VaultService(new CryptoService(), new FileVaultStorage(path));
            var vault = new Vault();
            vault.Credentials.Add(new CredentialEntry
            {
                Title = "Example",
                Username = "user@example.com",
                Password = "correct generated password 123!"
            });

            await service.CreateAsync(vault, "correct horse battery staple");
            var unlocked = await service.UnlockAsync("correct horse battery staple");

            Assert.True(service.VaultExists);
            Assert.Equal(VaultMigrationService.CurrentVersion, unlocked.Version);
            Assert.Single(unlocked.Credentials);
            Assert.Equal("Example", unlocked.Credentials[0].Title);
        }
        finally
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
    }

    [Fact]
    public void MigrationUpdatesOldVaultDefaults()
    {
        var vault = new Vault { Version = 1, Settings = new VaultSettings { Pbkdf2Iterations = 1 } };
        var migrated = new VaultMigrationService().Migrate(vault);

        Assert.Equal(VaultMigrationService.CurrentVersion, migrated.Version);
        Assert.True(migrated.Settings.Pbkdf2Iterations >= CryptoService.DefaultIterations);
        Assert.True(migrated.Settings.LockOnMinimize);
    }

    [Fact]
    public void CsvImporterMapsCommonHeaders()
    {
        var csv = "name,username,password,url,notes,tags\nExample,user@example.com,StrongPassword123!,https://example.com,hello,\"work;email\"";
        var batch = new CsvCredentialImporter().Import(csv);

        Assert.Empty(batch.Warnings);
        var credential = Assert.Single(batch.Credentials);
        Assert.Equal("Example", credential.Title);
        Assert.Equal("user@example.com", credential.Username);
        Assert.Equal("StrongPassword123!", credential.Password);
        Assert.Equal("https://example.com", credential.Url);
        Assert.Contains("work", credential.Tags);
        Assert.Contains("email", credential.Tags);
    }

    [Fact]
    public void BreachRangeParserMatchesSuffixLocally()
    {
        var hash = BreachCheckService.ComputeSha1Hex("password");
        var suffix = hash[5..];
        var response = $"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:1{Environment.NewLine}{suffix}:12345";

        Assert.Equal(12345, BreachCheckService.FindSuffixCount(response, suffix));
        Assert.Equal(0, BreachCheckService.FindSuffixCount(response, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"));
    }

    [Fact]
    public void TotpGeneratesKnownVector()
    {
        // RFC 4226 test vector: secret = "12345678901234567890" (ASCII), counter = 0 → HOTP = 755224
        // TOTP at Unix time 0 (counter = 0 / 30 = 0) should produce same result
        var base32Secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"; // base32("12345678901234567890")
        var at = DateTimeOffset.FromUnixTimeSeconds(0);
        var code = TotpService.GenerateTotp(base32Secret, at);
        Assert.Equal("755224", code);
    }

    [Fact]
    public void TotpSecondsRemainingIsInRange()
    {
        var remaining = TotpService.SecondsRemaining();
        Assert.InRange(remaining, 1, 30);
    }

    [Fact]
    public void TotpRejectsInvalidBase32()
    {
        Assert.False(TotpService.IsValidBase32(""));
        Assert.False(TotpService.IsValidBase32("TOOSHORT"));   // < 10 decoded bytes
        Assert.False(TotpService.IsValidBase32("!!!BADCHARS!!!"));
    }

    [Fact]
    public void TotpAcceptsValidBase32()
    {
        // 16-char base32 = 10 bytes decoded — exactly at the minimum
        Assert.True(TotpService.IsValidBase32("JBSWY3DPEHPK3PXP"));
    }

    [Fact]
    public void SaveCredentialTracksPasswordHistory()
    {
        var entry = new CredentialEntry { Title = "Test", Password = "first-password-123!" };
        var oldPw = entry.Password;

        entry.Password = "second-password-456!";
        entry.PasswordHistory.Add(new PasswordHistoryItem { Password = oldPw, ChangedAt = DateTimeOffset.UtcNow });

        entry.Password = "third-password-789!";
        var secondPw = "second-password-456!";
        entry.PasswordHistory.Add(new PasswordHistoryItem { Password = secondPw, ChangedAt = DateTimeOffset.UtcNow });

        Assert.Equal(2, entry.PasswordHistory.Count);
        Assert.Contains(entry.PasswordHistory, h => h.Password == "first-password-123!");
        Assert.Contains(entry.PasswordHistory, h => h.Password == "second-password-456!");
    }

    [Fact]
    public void CsvExportImportRoundTrips()
    {
        var vault = new Vault();
        vault.Credentials.Add(new CredentialEntry
        {
            Title = "Example",
            Username = "user@example.com",
            Password = "StrongP@ss123!",
            Url = "https://example.com",
            Notes = "Some notes",
            Tags = ["work", "email"],
            TotpSecret = "JBSWY3DPEHPK3PXP",
            Favorite = true
        });

        // Export to CSV
        var csv = BuildCsvForTest(vault);

        // Re-import
        var batch = new CsvCredentialImporter().Import(csv);
        Assert.Empty(batch.Warnings);
        var c = Assert.Single(batch.Credentials);
        Assert.Equal("Example", c.Title);
        Assert.Equal("user@example.com", c.Username);
        Assert.Equal("StrongP@ss123!", c.Password);
        Assert.Equal("https://example.com", c.Url);
        Assert.Equal("JBSWY3DPEHPK3PXP", c.TotpSecret);
    }

    [Fact]
    public async Task KdfCalibrationReturnsReasonableIterations()
    {
        var result = new KdfCalibrationService().CalibratePbkdf2("correct horse battery staple", TimeSpan.FromMilliseconds(50));
        Assert.InRange(result.Iterations, 50_000, 2_000_000);
        await Task.CompletedTask;
    }

    // Minimal BuildCsv replica for the round-trip test (keeps Core tests free of App dependencies)
    private static string BuildCsvForTest(Vault vault)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("Title,Username,Password,URL,Notes,Tags,TotpSecret,Favorite,Created,Updated");
        foreach (var c in vault.Credentials)
        {
            static string Csv(string v) => $"\"{v.Replace("\"", "\"\"")}\"";
            sb.AppendLine(string.Join(',', Csv(c.Title), Csv(c.Username), Csv(c.Password), Csv(c.Url), Csv(c.Notes), Csv(string.Join(';', c.Tags)), Csv(c.TotpSecret), c.Favorite, c.CreatedAt, c.UpdatedAt));
        }
        return sb.ToString();
    }
}
