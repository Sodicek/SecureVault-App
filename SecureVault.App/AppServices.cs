namespace SecureVault.App;

public interface IClipboardService
{
    void SetText(string text);
    void Clear();
}

public sealed class WpfClipboardService : IClipboardService
{
    public void SetText(string text) => System.Windows.Clipboard.SetText(text);

    public void Clear() => System.Windows.Clipboard.Clear();
}

public interface IDialogService
{
    bool Confirm(string message, string title, System.Windows.MessageBoxImage image = System.Windows.MessageBoxImage.Question);
}

public sealed class WpfDialogService : IDialogService
{
    public bool Confirm(string message, string title, System.Windows.MessageBoxImage image = System.Windows.MessageBoxImage.Question)
    {
        return System.Windows.MessageBox.Show(message, title, System.Windows.MessageBoxButton.YesNo, image) == System.Windows.MessageBoxResult.Yes;
    }
}
