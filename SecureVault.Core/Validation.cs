namespace SecureVault.Core;

public static class Validation
{
    public static ValidationResult ValidateCredential(CredentialEntry entry)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(entry.Title)) errors.Add("Title is required.");
        if (string.IsNullOrWhiteSpace(entry.Password)) errors.Add("Password is required.");
        if (!string.IsNullOrWhiteSpace(entry.Url) && !Uri.TryCreate(entry.Url, UriKind.Absolute, out _))
        {
            errors.Add("URL must be absolute, for example https://example.com.");
        }

        return errors.Count == 0 ? ValidationResult.Success : new ValidationResult(false, errors);
    }
}
