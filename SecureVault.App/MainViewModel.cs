using System.Collections.ObjectModel;
using SecureVault.Core;

namespace SecureVault.App;

public sealed class MainViewModel
{
    public Vault? Vault { get; set; }
    public string? MasterPassword { get; set; }
    public CredentialEntry? SelectedCredential { get; set; }
    public SecureNote? SelectedNote { get; set; }
    public GeneratedPassword? CurrentGenerated { get; set; }
    public DateTimeOffset LastActivity { get; set; } = DateTimeOffset.UtcNow;
    public bool SyncingPasswordFields { get; set; }
    public AppPreferences Preferences { get; set; } = new();
    public ObservableCollection<string> GeneratorHistory { get; } = [];

    public void AddGeneratedPassword(string password)
    {
        if (string.IsNullOrEmpty(password))
        {
            return;
        }

        GeneratorHistory.Insert(0, password);
        while (GeneratorHistory.Count > 10)
        {
            GeneratorHistory.RemoveAt(GeneratorHistory.Count - 1);
        }
    }

    public void ClearSensitiveSession()
    {
        Vault = null;
        MasterPassword = null;
        SelectedCredential = null;
        SelectedNote = null;
        CurrentGenerated = null;
        GeneratorHistory.Clear();
    }
}
