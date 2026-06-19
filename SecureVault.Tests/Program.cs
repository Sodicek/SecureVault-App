using System.Security.Authentication;
using SecureVault.Core;

var tests = new (string Name, Action Test)[]
{
    ("generator respects length and required classes", GeneratorRespectsOptions),
    ("passphrase generator produces multiple words", PassphraseWorks),
    ("crypto decrypts round trip", CryptoRoundTrip),
    ("crypto rejects wrong password", CryptoRejectsWrongPassword),
    ("vault health detects weak, reused, and old passwords", HealthDetectsIssues),
    ("credential validation catches bad input", ValidationWorks),
    ("breach range parser matches suffix locally", BreachRangeParserWorks)
};

var failed = 0;
foreach (var (name, test) in tests)
{
    try
    {
        test();
        Console.WriteLine($"PASS {name}");
    }
    catch (Exception ex)
    {
        failed++;
        Console.WriteLine($"FAIL {name}: {ex.Message}");
    }
}

if (failed > 0)
{
    Environment.ExitCode = 1;
}

static void GeneratorRespectsOptions()
{
    var generator = new PasswordGenerator();
    var result = generator.Generate(new GeneratorOptions
    {
        Length = 32,
        IncludeUppercase = true,
        IncludeLowercase = true,
        IncludeDigits = true,
        IncludeSymbols = true,
        ExcludeSimilar = true
    });

    Assert(result.Value.Length == 32, "length mismatch");
    Assert(result.Value.Any(char.IsUpper), "missing uppercase");
    Assert(result.Value.Any(char.IsLower), "missing lowercase");
    Assert(result.Value.Any(char.IsDigit), "missing digit");
    Assert(result.Value.Any(c => !char.IsLetterOrDigit(c)), "missing symbol");
    Assert(result.EntropyBits > 100, "entropy too low");
}

static void PassphraseWorks()
{
    var result = new PasswordGenerator().GeneratePassphrase(5);
    Assert(result.Value.Split('-').Length == 5, "word count mismatch");
    Assert(result.EntropyBits > 25, "passphrase entropy too low");
}

static void CryptoRoundTrip()
{
    var crypto = new CryptoService();
    var vault = new Vault();
    vault.Credentials.Add(new CredentialEntry { Title = "Email", Username = "user@example.com", Password = "P@ssw0rd-with-enough-length" });
    var envelope = crypto.EncryptVault(vault, "correct horse battery staple");
    var decrypted = crypto.DecryptVault(envelope, "correct horse battery staple");
    Assert(decrypted.Credentials.Count == 1, "credential missing");
    Assert(decrypted.Credentials[0].Password == vault.Credentials[0].Password, "password mismatch");
}

static void CryptoRejectsWrongPassword()
{
    var crypto = new CryptoService();
    var envelope = crypto.EncryptVault(new Vault(), "correct horse battery staple");
    AssertThrows<AuthenticationException>(() => crypto.DecryptVault(envelope, "wrong horse battery staple"));
}

static void HealthDetectsIssues()
{
    var vault = new Vault { Settings = new VaultSettings { OldPasswordDays = 30 } };
    var oldDate = DateTimeOffset.UtcNow.AddDays(-90);
    vault.Credentials.Add(new CredentialEntry { Title = "A", Password = "password", UpdatedAt = oldDate });
    vault.Credentials.Add(new CredentialEntry { Title = "B", Password = "same-password-123!", UpdatedAt = DateTimeOffset.UtcNow });
    vault.Credentials.Add(new CredentialEntry { Title = "C", Password = "same-password-123!", UpdatedAt = DateTimeOffset.UtcNow });

    var report = new VaultHealthAnalyzer(new PasswordGenerator()).Analyze(vault);
    Assert(report.Weak.Any(c => c.Title == "A"), "weak password not detected");
    Assert(report.ReusedGroups.Count == 1, "reused group not detected");
    Assert(report.Old.Any(c => c.Title == "A"), "old password not detected");
}

static void ValidationWorks()
{
    var result = Validation.ValidateCredential(new CredentialEntry { Title = "", Password = "", Url = "not a url" });
    Assert(!result.IsValid, "invalid credential passed validation");
    Assert(result.Errors.Count >= 3, "expected validation errors");
}

static void BreachRangeParserWorks()
{
    var hash = BreachCheckService.ComputeSha1Hex("password");
    var suffix = hash[5..];
    var response = $"00000000000000000000000000000000000:4{Environment.NewLine}{suffix}:12345{Environment.NewLine}";
    var count = BreachCheckService.FindSuffixCount(response, suffix);
    Assert(count == 12345, "expected suffix count was not parsed");
    Assert(BreachCheckService.FindSuffixCount(response, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF") == 0, "unexpected suffix match");
}

static void Assert(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }
}

static void AssertThrows<TException>(Action action) where TException : Exception
{
    try
    {
        action();
    }
    catch (TException)
    {
        return;
    }

    throw new InvalidOperationException($"Expected {typeof(TException).Name}.");
}
