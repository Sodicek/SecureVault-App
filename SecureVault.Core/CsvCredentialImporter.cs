using System.Text;

namespace SecureVault.Core;

public sealed class CsvCredentialImporter
{
    public ImportedCredentialBatch Import(string csv)
    {
        var rows = Parse(csv);
        var warnings = new List<string>();
        if (rows.Count == 0)
        {
            return new ImportedCredentialBatch([], ["CSV file is empty."]);
        }

        var headers = rows[0].Select(NormalizeHeader).ToList();
        var credentials = new List<CredentialEntry>();
        for (var rowIndex = 1; rowIndex < rows.Count; rowIndex++)
        {
            var row = rows[rowIndex];
            if (row.All(string.IsNullOrWhiteSpace))
            {
                continue;
            }

            var entry = new CredentialEntry
            {
                Title = Value(headers, row, "title", "name", "login_uri", "url", "website"),
                Username = Value(headers, row, "username", "login_username", "email", "user", "login"),
                Password = Value(headers, row, "password", "login_password"),
                Url = Value(headers, row, "url", "website", "login_uri"),
                Notes = Value(headers, row, "notes", "note", "extra"),
                Tags = SplitTags(Value(headers, row, "tags", "folder", "group", "collection")),
                TotpSecret = Value(headers, row, "totpsecret", "totp_secret", "totp"),
                CreatedAt = DateTimeOffset.UtcNow,
                UpdatedAt = DateTimeOffset.UtcNow
            };

            if (string.IsNullOrWhiteSpace(entry.Title))
            {
                entry.Title = string.IsNullOrWhiteSpace(entry.Url) ? $"Imported row {rowIndex + 1}" : entry.Url;
            }

            var validation = Validation.ValidateCredential(entry);
            if (validation.IsValid)
            {
                credentials.Add(entry);
            }
            else
            {
                warnings.Add($"Row {rowIndex + 1} skipped: {string.Join(" ", validation.Errors)}");
            }
        }

        return new ImportedCredentialBatch(credentials, warnings);
    }

    private static string NormalizeHeader(string header)
    {
        return header.Trim().ToLowerInvariant().Replace(" ", "_", StringComparison.Ordinal).Replace("-", "_", StringComparison.Ordinal);
    }

    private static string Value(IReadOnlyList<string> headers, IReadOnlyList<string> row, params string[] names)
    {
        foreach (var name in names)
        {
            var index = IndexOf(headers, name);
            if (index >= 0 && index < row.Count)
            {
                return row[index].Trim();
            }
        }

        return "";
    }

    private static int IndexOf(IReadOnlyList<string> values, string target)
    {
        for (var i = 0; i < values.Count; i++)
        {
            if (values[i].Equals(target, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static List<string> SplitTags(string value)
    {
        return value.Split([';', ',', '/'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static List<List<string>> Parse(string csv)
    {
        var rows = new List<List<string>>();
        var row = new List<string>();
        var cell = new StringBuilder();
        var inQuotes = false;

        for (var i = 0; i < csv.Length; i++)
        {
            var c = csv[i];
            if (inQuotes)
            {
                if (c == '"' && i + 1 < csv.Length && csv[i + 1] == '"')
                {
                    cell.Append('"');
                    i++;
                }
                else if (c == '"')
                {
                    inQuotes = false;
                }
                else
                {
                    cell.Append(c);
                }

                continue;
            }

            if (c == '"')
            {
                inQuotes = true;
            }
            else if (c == ',')
            {
                row.Add(cell.ToString());
                cell.Clear();
            }
            else if (c == '\r')
            {
                continue;
            }
            else if (c == '\n')
            {
                row.Add(cell.ToString());
                cell.Clear();
                rows.Add(row);
                row = [];
            }
            else
            {
                cell.Append(c);
            }
        }

        row.Add(cell.ToString());
        if (row.Count > 1 || !string.IsNullOrWhiteSpace(row[0]))
        {
            rows.Add(row);
        }

        return rows;
    }
}
