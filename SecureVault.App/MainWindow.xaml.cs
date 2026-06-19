using System.IO;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using SecureVault.Core;
using Forms = System.Windows.Forms;
using WpfBrush = System.Windows.Media.Brush;
using WpfButton = System.Windows.Controls.Button;
using WpfColor = System.Windows.Media.Color;
using OpenFileDialog = Microsoft.Win32.OpenFileDialog;
using SaveFileDialog = Microsoft.Win32.SaveFileDialog;

namespace SecureVault.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _state = new();
    private readonly PasswordGenerator _passwordGenerator = new();
    private readonly VaultHealthAnalyzer _healthAnalyzer;
    private readonly VaultService _vaultService;
    private readonly BreachCheckService _breachCheckService = new();
    private readonly AppPreferencesService _preferencesService = new();
    private readonly CsvCredentialImporter _csvImporter = new();
    private readonly KdfCalibrationService _kdfCalibrationService = new();
    private readonly IClipboardService _clipboardService = new WpfClipboardService();
    private readonly IDialogService _dialogService = new WpfDialogService();
    private readonly DispatcherTimer _autoLockTimer = new();
    private readonly DispatcherTimer _clipboardTimer = new();
    private readonly DispatcherTimer _totpTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private Forms.NotifyIcon? _trayIcon;
    private bool _isClosing;
    private bool _isUiReady;
    private bool _syncingNav;
    private int _failedUnlockAttempts;
    private bool _credentialDirty;
    private bool _noteDirty;
    private bool _loadingCredential;
    private bool _loadingNote;
    private CancellationTokenSource? _scanCts;

    private static readonly string[] SortModes = ["A – Z", "Z – A", "Newest first", "Favorites first"];

    private record HealthItem(CredentialEntry Entry, string Label);

    public MainWindow()
    {
        InitializeComponent();

        _healthAnalyzer = new VaultHealthAnalyzer(_passwordGenerator);
        _vaultService = new VaultService(new CryptoService());

        PresetCombo.ItemsSource = GeneratorPreset.Defaults.Select(p => p.Name).ToList();
        SortCombo.ItemsSource = SortModes;
        SortCombo.SelectedIndex = 0;

        _autoLockTimer.Interval = TimeSpan.FromSeconds(15);
        _autoLockTimer.Tick += AutoLockTimer_Tick;
        _autoLockTimer.Start();

        _clipboardTimer.Tick += (_, _) =>
        {
            _clipboardService.Clear();
            _clipboardTimer.Stop();
            FooterText.Text = "Clipboard cleared.";
        };

        _totpTimer.Tick += TotpTimer_Tick;

        PreviewMouseDown += (_, _) => MarkActivity();
        PreviewKeyDown += MainWindow_PreviewKeyDown;
        Loaded += MainWindow_Loaded;
        Closing += MainWindow_Closing;
        StateChanged += MainWindow_StateChanged;
        SystemEvents.PowerModeChanged += SystemEvents_PowerModeChanged;

        ConfigureStartupState();

        _isUiReady = true;

        PresetCombo.SelectedIndex = 0;
        GeneratePassword();
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        _state.Preferences = await _preferencesService.LoadAsync();
        Width = Math.Max(MinWidth, _state.Preferences.WindowWidth);
        Height = Math.Max(MinHeight, _state.Preferences.WindowHeight);
        ApplyTheme();
        InitializeTrayIcon();
    }

    private async void MainWindow_Closing(object? sender, System.ComponentModel.CancelEventArgs e)
    {
        if (_state.Vault?.Settings.MinimizeToTray == true && !_isClosing)
        {
            e.Cancel = true;
            Hide();
            _trayIcon?.ShowBalloonTip(1500, "SecureVault", "SecureVault is still running in the tray.", Forms.ToolTipIcon.Info);
            return;
        }

        SystemEvents.PowerModeChanged -= SystemEvents_PowerModeChanged;
        _trayIcon?.Dispose();
        _state.Preferences.WindowWidth = Width;
        _state.Preferences.WindowHeight = Height;
        _state.Preferences.LastSelectedTab = MainTabs.SelectedIndex;
        _state.Preferences.LastTheme = _state.Vault?.Settings.Theme ?? _state.Preferences.LastTheme;
        await _preferencesService.SaveAsync(_state.Preferences);
    }

    private void MainWindow_StateChanged(object? sender, EventArgs e)
    {
        if (WindowState != WindowState.Minimized || _state.Vault is null)
        {
            return;
        }

        var lockOnMinimize = _state.Vault.Settings.LockOnMinimize;
        var minimizeToTray = _state.Vault.Settings.MinimizeToTray;

        if (lockOnMinimize)
        {
            LockVault();
        }

        if (minimizeToTray)
        {
            Hide();
        }
    }

    private void SystemEvents_PowerModeChanged(object sender, PowerModeChangedEventArgs e)
    {
        if (e.Mode == PowerModes.Suspend && _state.Vault?.Settings.LockOnMinimize == true)
        {
            LockVault();
        }
    }

    private void InitializeTrayIcon()
    {
        _trayIcon = new Forms.NotifyIcon
        {
            Text = "SecureVault",
            Icon = System.Drawing.SystemIcons.Shield,
            Visible = true,
            ContextMenuStrip = new Forms.ContextMenuStrip()
        };
        _trayIcon.ContextMenuStrip.Items.Add("Show", null, (_, _) => ShowFromTray());
        _trayIcon.ContextMenuStrip.Items.Add("Lock", null, (_, _) => LockVault());
        _trayIcon.ContextMenuStrip.Items.Add("Exit", null, (_, _) =>
        {
            _isClosing = true;
            Close();
        });
        _trayIcon.DoubleClick += (_, _) => ShowFromTray();
    }

    private void ShowFromTray()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    private void ConfigureStartupState()
    {
        var hasVault = _vaultService.VaultExists;
        WelcomeTitle.Text = hasVault ? "Unlock your vault" : "Create your local vault";
        WelcomeDescription.Text = hasVault
            ? "Enter your master password. Vault contents are decrypted only in memory after unlock."
            : "Your vault is encrypted on this device with a master password. There is no recovery if you forget it.";
        UnlockCreateButton.Content = hasVault ? "Unlock Vault" : "Create Vault";
        ConfirmPasswordLabel.Visibility = hasVault ? Visibility.Collapsed : Visibility.Visible;
        ConfirmMasterPasswordBox.Visibility = hasVault ? Visibility.Collapsed : Visibility.Visible;
        LockButton.Visibility = Visibility.Collapsed;
        VaultStatusText.Text = hasVault ? "Locked" : "No vault yet";
    }

    private async void UnlockCreateButton_Click(object sender, RoutedEventArgs e)
    {
        AuthErrorText.Text = "";
        try
        {
            var password = MasterPasswordBox.Password;
            CryptoService.ValidateMasterPassword(password);

            if (_vaultService.VaultExists)
            {
                _state.Vault = await _vaultService.UnlockAsync(password);
            }
            else
            {
                if (password != ConfirmMasterPasswordBox.Password)
                {
                    AuthErrorText.Text = "Master passwords do not match.";
                    return;
                }

                _state.Vault = new Vault();
                await _vaultService.CreateAsync(_state.Vault, password);
            }

            _state.MasterPassword = password;
            _failedUnlockAttempts = 0;
            MasterPasswordBox.Clear();
            ConfirmMasterPasswordBox.Clear();
            ShowUnlocked();
        }
        catch (Exception ex)
        {
            _failedUnlockAttempts++;
            var message = FriendlyError(ex);
            if (_failedUnlockAttempts > 3)
            {
                var delaySeconds = (int)Math.Min(Math.Pow(2, _failedUnlockAttempts - 3), 30);
                AuthErrorText.Text = $"{message} Too many attempts — wait {delaySeconds}s.";
                UnlockCreateButton.IsEnabled = false;
                await Task.Delay(TimeSpan.FromSeconds(delaySeconds));
                UnlockCreateButton.IsEnabled = true;
                AuthErrorText.Text = message;
            }
            else
            {
                AuthErrorText.Text = message;
            }
        }
    }

    private void ShowUnlocked()
    {
        if (_state.Vault is null) return;
        LockedPanel.Visibility = Visibility.Collapsed;
        MainTabs.Visibility = Visibility.Visible;
        SidebarPanel.Visibility = Visibility.Visible;
        LockButton.Visibility = Visibility.Visible;
        VaultStatusText.Text = $"Unlocked · {_state.Vault.Credentials.Count} credentials";
        LoadSettings();
        ApplyTheme();
        RefreshAll();
        if (_state.Preferences.LastSelectedTab >= 0 && _state.Preferences.LastSelectedTab < MainTabs.Items.Count)
        {
            MainTabs.SelectedIndex = _state.Preferences.LastSelectedTab;
        }

        FooterText.Text = "Vault unlocked.";
    }

    private void LockButton_Click(object sender, RoutedEventArgs e) => LockVault();

    private void MasterPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        AuthErrorText.Text = "";
    }

    private void LockVault()
    {
        _totpTimer.Stop();
        _state.ClearSensitiveSession();
        _clipboardService.Clear();
        MainTabs.Visibility = Visibility.Collapsed;
        SidebarPanel.Visibility = Visibility.Collapsed;
        LockedPanel.Visibility = Visibility.Visible;
        LockButton.Visibility = Visibility.Collapsed;
        CredentialList.ItemsSource = null;
        NoteList.ItemsSource = null;
        SetCredentialPassword("");
        TotpCodePanel.Visibility = Visibility.Collapsed;
        MasterPasswordBox.Focus();
        ConfigureStartupState();
        FooterText.Text = "Vault locked.";
    }

    private void SidebarNav_Checked(object sender, RoutedEventArgs e)
    {
        if (_syncingNav) return;
        if (sender is System.Windows.Controls.RadioButton rb && rb.Tag is string tag && int.TryParse(tag, out var index))
            MainTabs.SelectedIndex = index;
    }

    private void MainTabs_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_credentialDirty && e.RemovedItems.Count > 0)
        {
            if (!_dialogService.Confirm("Discard unsaved changes to the current credential?", "Unsaved changes", MessageBoxImage.Warning))
            {
                MainTabs.SelectionChanged -= MainTabs_SelectionChanged;
                MainTabs.SelectedItem = e.RemovedItems[0];
                MainTabs.SelectionChanged += MainTabs_SelectionChanged;
                return;
            }
            _credentialDirty = false;
        }
        if (_noteDirty && e.RemovedItems.Count > 0)
        {
            if (!_dialogService.Confirm("Discard unsaved changes to the current note?", "Unsaved changes", MessageBoxImage.Warning))
            {
                MainTabs.SelectionChanged -= MainTabs_SelectionChanged;
                MainTabs.SelectedItem = e.RemovedItems[0];
                MainTabs.SelectionChanged += MainTabs_SelectionChanged;
                return;
            }
            _noteDirty = false;
        }
        SyncSidebarNav();
        var anim = new System.Windows.Media.Animation.DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(120));
        MainTabs.BeginAnimation(UIElement.OpacityProperty, anim);
    }

    private void SyncSidebarNav()
    {
        _syncingNav = true;
        try
        {
            System.Windows.Controls.RadioButton?[] navs = [NavDashboard, NavVault, NavGenerator, NavHealth, NavNotes, NavSettings];
            var idx = MainTabs.SelectedIndex;
            if (idx >= 0 && idx < navs.Length)
                navs[idx]!.IsChecked = true;
        }
        finally
        {
            _syncingNav = false;
        }
    }

    private async Task SaveVaultAsync()
    {
        if (_state.Vault is null || _state.MasterPassword is null) return;
        try
        {
            await _vaultService.SaveAsync(_state.Vault, _state.MasterPassword);
            VaultStatusText.Text = $"Unlocked · {_state.Vault.Credentials.Count} credentials";
            FooterText.Text = "Vault saved.";
        }
        catch (Exception ex)
        {
            FooterText.Text = $"Save failed: {FriendlyError(ex)}";
        }
    }

    private void RefreshAll()
    {
        RefreshTagFilter();
        RefreshCredentialList();
        RefreshDashboard();
        RefreshHealth();
        RefreshNotes();
        BreachedList.ItemsSource = null;
    }

    private void RefreshCredentialList()
    {
        if (_state.Vault is null) return;
        var query = SearchBox.Text.Trim();
        var selectedTag = TagFilterCombo.SelectedItem as string;
        var filtered = _state.Vault.Credentials
            .Where(c => string.IsNullOrWhiteSpace(query) || Matches(c, query))
            .Where(c => string.IsNullOrWhiteSpace(selectedTag) || selectedTag == "All tags" || c.Tags.Contains(selectedTag, StringComparer.OrdinalIgnoreCase));

        var items = (SortCombo.SelectedIndex switch
        {
            1 => filtered.OrderBy(c => c.Title),
            2 => filtered.OrderByDescending(c => c.UpdatedAt),
            3 => filtered.OrderByDescending(c => c.Favorite).ThenBy(c => c.Title),
            _ => filtered.OrderBy(c => c.Title)
        }).ToList();

        CredentialList.ItemsSource = items;
        EmptyStateText.Visibility = _state.Vault.Credentials.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        SearchStatusText.Text = $"{items.Count} shown of {_state.Vault.Credentials.Count}";
    }

    private void SortCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_isUiReady) RefreshCredentialList();
    }

    private void RefreshTagFilter()
    {
        if (_state.Vault is null) return;
        var selected = TagFilterCombo.SelectedItem as string;
        var tags = _state.Vault.Credentials
            .SelectMany(c => c.Tags)
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(t => t)
            .Prepend("All tags")
            .ToList();

        TagFilterCombo.ItemsSource = tags;
        TagFilterCombo.SelectedItem = selected is not null && tags.Contains(selected) ? selected : "All tags";
    }

    private static bool Matches(CredentialEntry c, string query)
    {
        return c.Title.Contains(query, StringComparison.OrdinalIgnoreCase)
            || c.Username.Contains(query, StringComparison.OrdinalIgnoreCase)
            || c.Url.Contains(query, StringComparison.OrdinalIgnoreCase)
            || c.Notes.Contains(query, StringComparison.OrdinalIgnoreCase)
            || c.Tags.Any(t => t.Contains(query, StringComparison.OrdinalIgnoreCase));
    }

    private void RefreshDashboard()
    {
        if (_state.Vault is null) return;
        var health = _healthAnalyzer.Analyze(_state.Vault);
        TotalCountText.Text = health.TotalCredentials.ToString();
        WeakCountText.Text = health.Weak.Count.ToString();
        ReusedCountText.Text = health.ReusedGroups.Count.ToString();
        FavoritesList.ItemsSource = _state.Vault.Credentials.Where(c => c.Favorite).OrderBy(c => c.Title).Take(12).ToList();
        RecentList.ItemsSource = _state.Vault.Credentials.Where(c => c.LastUsedAt is not null).OrderByDescending(c => c.LastUsedAt).Take(12).ToList();
    }

    private void RefreshHealth()
    {
        if (_state.Vault is null) return;
        var health = _healthAnalyzer.Analyze(_state.Vault);
        WeakList.ItemsSource = health.Weak.ToList();
        var reused = health.ReusedGroups.SelectMany(g => g).ToList();
        ReusedList.ItemsSource = reused;
        var old = health.Old.Select(c => new HealthItem(c, "OLD"))
            .Concat(health.DuplicateTitles.Select(c => new HealthItem(c, "DUP")))
            .ToList();
        OldList.ItemsSource = old;

        WeakEmptyText.Visibility = health.Weak.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ReusedEmptyText.Visibility = reused.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        OldEmptyText.Visibility = old.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void HealthCredential_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (sender is not System.Windows.Controls.ListBox lb || lb.SelectedItem is null) return;
        var entry = lb.SelectedItem as CredentialEntry ?? (lb.SelectedItem as HealthItem)?.Entry;
        if (entry is null) return;
        lb.SelectedItem = null;
        SearchBox.Text = "";
        TagFilterCombo.SelectedIndex = 0;
        MainTabs.SelectedIndex = 1;
        RefreshCredentialList();
        var match = CredentialList.Items.Cast<CredentialEntry>().FirstOrDefault(c => c.Id == entry.Id);
        if (match is not null) CredentialList.SelectedItem = match;
    }

    private void RefreshNotes()
    {
        if (_state.Vault is null) return;
        var query = NoteSearchBox?.Text.Trim() ?? "";
        NoteList.ItemsSource = _state.Vault.SecureNotes
            .Where(n => string.IsNullOrWhiteSpace(query)
                || n.Title.Contains(query, StringComparison.OrdinalIgnoreCase)
                || n.Body.Contains(query, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(n => n.Favorite)
            .ThenBy(n => n.Title)
            .ToList();
    }

    private void NoteSearchBox_TextChanged(object sender, TextChangedEventArgs e) => RefreshNotes();

    private void CredentialList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_credentialDirty && CredentialList.SelectedItem != _state.SelectedCredential)
        {
            if (!_dialogService.Confirm("Discard unsaved changes to the current credential?", "Unsaved changes", MessageBoxImage.Warning))
            {
                CredentialList.SelectedItem = _state.SelectedCredential;
                return;
            }
        }
        _state.SelectedCredential = CredentialList.SelectedItem as CredentialEntry;
        LoadCredential(_state.SelectedCredential);
    }

    private void LoadCredential(CredentialEntry? entry)
    {
        _loadingCredential = true;
        _credentialDirty = false;
        _totpTimer.Stop();
        if (entry is null)
        {
            TitleBox.Text = "";
            UsernameBox.Text = "";
            SetCredentialPassword("");
            UrlBox.Text = "";
            NotesBox.Text = "";
            TagsBox.Text = "";
            TotpSecretBox.Text = "";
            TotpCodePanel.Visibility = Visibility.Collapsed;
            FavoriteBox.IsChecked = false;
            EntryMetaText.Text = "";
            LastUsedText.Text = "";
            CredentialBreachText.Text = "";
            FaviconText.Text = "Icon: -";
            _loadingCredential = false;
            return;
        }

        TitleBox.Text = entry.Title;
        UsernameBox.Text = entry.Username;
        SetCredentialPassword(entry.Password);
        UrlBox.Text = entry.Url;
        NotesBox.Text = entry.Notes;
        TagsBox.Text = string.Join(", ", entry.Tags);
        TotpSecretBox.Text = entry.TotpSecret;
        FavoriteBox.IsChecked = entry.Favorite;
        var age = Math.Max(0, (DateTimeOffset.UtcNow - entry.UpdatedAt).Days);
        EntryMetaText.Text = $"Created {entry.CreatedAt.LocalDateTime:g} · Updated {entry.UpdatedAt.LocalDateTime:g} · Password age {age}d";
        LastUsedText.Text = entry.LastUsedAt is null
            ? ""
            : $"Last used: {FormatRelative(entry.LastUsedAt.Value)}";
        CredentialBreachText.Text = "";
        FaviconText.Text = BuildFaviconPlaceholder(entry.Url);
        if (!string.IsNullOrWhiteSpace(entry.TotpSecret))
        {
            UpdateTotpDisplay(entry.TotpSecret);
            _totpTimer.Start();
        }
        else
        {
            TotpCodePanel.Visibility = Visibility.Collapsed;
        }
        _loadingCredential = false;
    }

    private static string FormatRelative(DateTimeOffset dt)
    {
        var delta = DateTimeOffset.UtcNow - dt;
        if (delta.TotalMinutes < 2) return "just now";
        if (delta.TotalHours < 1) return $"{(int)delta.TotalMinutes} min ago";
        if (delta.TotalDays < 1) return $"{(int)delta.TotalHours}h ago";
        if (delta.TotalDays < 7) return $"{(int)delta.TotalDays}d ago";
        if (delta.TotalDays < 31) return $"{(int)(delta.TotalDays / 7)}w ago";
        return dt.LocalDateTime.ToString("d");
    }

    private void CredentialFieldChanged(object sender, RoutedEventArgs e)
    {
        if (_isUiReady && !_loadingCredential) _credentialDirty = true;
    }

    private void NewCredential_Click(object sender, RoutedEventArgs e)
    {
        if (_credentialDirty && !_dialogService.Confirm("Discard unsaved changes to the current credential?", "Unsaved changes", MessageBoxImage.Warning))
            return;
        _state.SelectedCredential = null;
        CredentialList.SelectedItem = null;
        LoadCredential(null);
        TitleBox.Focus();
        MainTabs.SelectedIndex = 1;
    }

    private async void SaveCredential_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;
        var entry = _state.SelectedCredential ?? new CredentialEntry();
        var oldPassword = entry.Password;
        entry.Title = TitleBox.Text.Trim();
        entry.Username = UsernameBox.Text.Trim();
        entry.Password = GetCredentialPassword();
        entry.Url = UrlBox.Text.Trim();
        entry.Notes = NotesBox.Text;
        entry.TotpSecret = TotpSecretBox.Text.Trim().ToUpperInvariant().Replace(" ", "").Replace("-", "");
        entry.Tags = TagsBox.Text.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        entry.Favorite = FavoriteBox.IsChecked == true;
        entry.UpdatedAt = DateTimeOffset.UtcNow;

        var validation = SecureVault.Core.Validation.ValidateCredential(entry);
        if (!validation.IsValid)
        {
            ValidationText.Text = string.Join(Environment.NewLine, validation.Errors);
            return;
        }

        ValidationText.Text = "";
        if (_state.SelectedCredential is null)
        {
            entry.CreatedAt = DateTimeOffset.UtcNow;
            _state.Vault.Credentials.Add(entry);
            _state.SelectedCredential = entry;
        }
        else if (!string.Equals(oldPassword, entry.Password, StringComparison.Ordinal))
        {
            entry.PasswordHistory.Add(new PasswordHistoryItem { Password = oldPassword, ChangedAt = DateTimeOffset.UtcNow });
        }

        _credentialDirty = false;
        await SaveVaultAsync();
        RefreshAll();
        CredentialList.SelectedItem = entry;
    }

    private async void DuplicateCredential_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null || _state.SelectedCredential is null) return;
        var src = _state.SelectedCredential;
        var copy = new CredentialEntry
        {
            Title = src.Title + " (copy)",
            Username = src.Username,
            Password = src.Password,
            Url = src.Url,
            Notes = src.Notes,
            TotpSecret = src.TotpSecret,
            Tags = new List<string>(src.Tags),
            Favorite = src.Favorite,
            CreatedAt = DateTimeOffset.UtcNow,
            UpdatedAt = DateTimeOffset.UtcNow
        };
        _state.Vault.Credentials.Add(copy);
        _state.SelectedCredential = copy;
        await SaveVaultAsync();
        RefreshAll();
        CredentialList.SelectedItem = copy;
        FooterText.Text = $"Duplicated '{src.Title}'.";
    }

    private void ShowPasswordHistory_Click(object sender, RoutedEventArgs e)
    {
        var entry = _state.SelectedCredential;
        if (entry is null) return;
        var dialog = CreateStyledDialog($"Password history — {entry.Title}", 520, 420);

        var panel = new StackPanel { Margin = new Thickness(24) };
        panel.Children.Add(new TextBlock
        {
            Text = "Password History",
            FontSize = 18,
            FontWeight = FontWeights.SemiBold,
            Foreground = (WpfBrush)Resources["TextPrimary"],
            Margin = new Thickness(0, 0, 0, 4)
        });
        panel.Children.Add(new TextBlock
        {
            Text = entry.Title,
            FontSize = 12,
            Foreground = (WpfBrush)Resources["TextMuted"],
            Margin = new Thickness(0, 0, 0, 18)
        });

        if (entry.PasswordHistory.Count == 0)
        {
            panel.Children.Add(new TextBlock
            {
                Text = "No previous passwords recorded. History is saved automatically whenever the password is changed.",
                FontSize = 12,
                Foreground = (WpfBrush)Resources["TextMuted"],
                TextWrapping = TextWrapping.Wrap
            });
        }
        else
        {
            var items = new StackPanel();
            foreach (var h in entry.PasswordHistory.OrderByDescending(h => h.ChangedAt))
            {
                var row = new Border
                {
                    Background = (WpfBrush)Resources["PanelAlt"],
                    CornerRadius = new CornerRadius(6),
                    Padding = new Thickness(14, 10, 14, 10),
                    Margin = new Thickness(0, 0, 0, 6)
                };
                var grid = new Grid();
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(155) });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
                grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

                var dateText = new TextBlock
                {
                    Text = h.ChangedAt.LocalDateTime.ToString("g"),
                    Foreground = (WpfBrush)Resources["TextMuted"],
                    FontSize = 11,
                    VerticalAlignment = VerticalAlignment.Center
                };
                Grid.SetColumn(dateText, 0);

                var maskText = new TextBlock
                {
                    Text = new string('•', Math.Min(h.Password.Length, 22)),
                    FontFamily = new System.Windows.Media.FontFamily("Consolas"),
                    FontSize = 13,
                    Foreground = (WpfBrush)Resources["TextPrimary"],
                    VerticalAlignment = VerticalAlignment.Center,
                    Margin = new Thickness(8, 0, 8, 0)
                };
                Grid.SetColumn(maskText, 1);

                var copyBtn = new WpfButton
                {
                    Content = "Copy",
                    Style = (Style)dialog.Resources[typeof(WpfButton)],
                    Padding = new Thickness(10, 5, 10, 5),
                    Margin = new Thickness(0)
                };
                var captured = h.Password;
                copyBtn.Click += (_, _) => CopySecret(captured, "Historical password copied.");
                Grid.SetColumn(copyBtn, 2);

                grid.Children.Add(dateText);
                grid.Children.Add(maskText);
                grid.Children.Add(copyBtn);
                row.Child = grid;
                items.Children.Add(row);
            }

            var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = 300 };
            scroll.Content = items;
            panel.Children.Add(scroll);
        }

        dialog.Content = new Border
        {
            Background = (WpfBrush)Resources["PanelBackground"],
            Child = panel
        };
        dialog.ShowDialog();
    }

    private async void DeleteCredential_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null || _state.SelectedCredential is null) return;
        if (!_dialogService.Confirm($"Delete '{_state.SelectedCredential.Title}'?", "Confirm deletion", MessageBoxImage.Warning))
        {
            return;
        }

        _state.Vault.Credentials.Remove(_state.SelectedCredential);
        _state.SelectedCredential = null;
        await SaveVaultAsync();
        RefreshAll();
        LoadCredential(null);
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => RefreshCredentialList();

    private void TagFilterCombo_SelectionChanged(object sender, SelectionChangedEventArgs e) => RefreshCredentialList();

    private void OpenUrl_Click(object sender, RoutedEventArgs e)
    {
        var url = UrlBox.Text.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri))
        {
            ValidationText.Text = "Enter a valid absolute URL before opening it.";
            return;
        }

        Process.Start(new ProcessStartInfo(uri.ToString()) { UseShellExecute = true });
    }

    private static string BuildFaviconPlaceholder(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || string.IsNullOrWhiteSpace(uri.Host))
        {
            return "Icon: -";
        }

        var host = uri.Host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? uri.Host[4..] : uri.Host;
        return $"Icon: {char.ToUpperInvariant(host[0])} ({host})";
    }

    private async void CopyUsername_Click(object sender, RoutedEventArgs e)
    {
        if (_state.SelectedCredential is null) return;
        CopySecret(_state.SelectedCredential.Username, "Username copied.", sender as WpfButton);
        _state.SelectedCredential.LastUsedAt = DateTimeOffset.UtcNow;
        await SaveVaultAsync();
        RefreshDashboard();
        LoadCredential(_state.SelectedCredential);
    }

    private async void CopyPassword_Click(object sender, RoutedEventArgs e)
    {
        if (_state.SelectedCredential is null) return;
        CopySecret(_state.SelectedCredential.Password, "Password copied.", sender as WpfButton);
        _state.SelectedCredential.LastUsedAt = DateTimeOffset.UtcNow;
        await SaveVaultAsync();
        RefreshDashboard();
        LoadCredential(_state.SelectedCredential);
    }

    private string GetCredentialPassword() => RevealPasswordCheck.IsChecked == true ? PasswordBoxPlain.Text : HiddenPasswordBox.Password;

    private void SetCredentialPassword(string value)
    {
        _state.SyncingPasswordFields = true;
        try
        {
            HiddenPasswordBox.Password = value;
            PasswordBoxPlain.Text = value;
        }
        finally
        {
            _state.SyncingPasswordFields = false;
        }
        UpdateCredentialStrength(value);
    }

    private void HiddenPasswordBox_PasswordChanged(object sender, RoutedEventArgs e)
    {
        if (_state.SyncingPasswordFields) return;
        _state.SyncingPasswordFields = true;
        try { PasswordBoxPlain.Text = HiddenPasswordBox.Password; }
        finally { _state.SyncingPasswordFields = false; }
        UpdateCredentialStrength(HiddenPasswordBox.Password);
        if (_isUiReady && !_loadingCredential) _credentialDirty = true;
    }

    private void PasswordBoxPlain_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (_state.SyncingPasswordFields) return;
        _state.SyncingPasswordFields = true;
        try { HiddenPasswordBox.Password = PasswordBoxPlain.Text; }
        finally { _state.SyncingPasswordFields = false; }
        UpdateCredentialStrength(PasswordBoxPlain.Text);
        if (_isUiReady && !_loadingCredential) _credentialDirty = true;
    }

    private void RevealPasswordCheck_Changed(object sender, RoutedEventArgs e)
    {
        var reveal = RevealPasswordCheck.IsChecked == true;
        PasswordBoxPlain.Visibility = reveal ? Visibility.Visible : Visibility.Collapsed;
        HiddenPasswordBox.Visibility = reveal ? Visibility.Collapsed : Visibility.Visible;
    }

    private void UseGenerated_Click(object sender, RoutedEventArgs e)
    {
        if (_state.CurrentGenerated is not null)
        {
            SetCredentialPassword(_state.CurrentGenerated.Value);
        }
    }

    private async void CheckCredentialBreach_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null)
        {
            return;
        }

        if (!EnsureBreachChecksEnabled(CredentialBreachText))
        {
            return;
        }

        var password = GetCredentialPassword();
        if (string.IsNullOrEmpty(password))
        {
            CredentialBreachText.Text = "Enter a password before checking breach data.";
            return;
        }

        CredentialBreachText.Text = "Checking HIBP k-anonymity range...";
        try
        {
            var result = await _breachCheckService.CheckPasswordAsync(password);
            CredentialBreachText.Text = FormatBreachResult(result);
        }
        catch (Exception ex)
        {
            CredentialBreachText.Text = $"Breach check failed: {FriendlyError(ex)}";
        }
    }

    private void CopySecret(string value, string status, WpfButton? flashButton = null)
    {
        if (string.IsNullOrEmpty(value)) return;
        _clipboardService.SetText(value);
        _clipboardTimer.Stop();
        _clipboardTimer.Interval = TimeSpan.FromSeconds(Math.Max(5, _state.Vault?.Settings.ClipboardClearSeconds ?? 30));
        _clipboardTimer.Start();
        FooterText.Text = $"{status} Clipboard clears automatically.";
        if (flashButton is not null) FlashButton(flashButton);
    }

    private static void FlashButton(WpfButton btn)
    {
        var original = btn.Background;
        btn.Background = new SolidColorBrush(WpfColor.FromRgb(0x34, 0xD3, 0x99));
        var t = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(600) };
        t.Tick += (_, _) => { btn.Background = original; t.Stop(); };
        t.Start();
    }

    private void PresetCombo_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (!_isUiReady) return;
        if (PresetCombo.SelectedIndex < 0) return;

        var options = GeneratorPreset.Defaults[PresetCombo.SelectedIndex].Options;

        LengthSlider.Value = options.Length;
        UppercaseCheck.IsChecked = options.IncludeUppercase;
        LowercaseCheck.IsChecked = options.IncludeLowercase;
        DigitsCheck.IsChecked = options.IncludeDigits;
        SymbolsCheck.IsChecked = options.IncludeSymbols;
        SimilarCheck.IsChecked = options.ExcludeSimilar;

        GeneratePassword();
    }

    private void GeneratorOptionsChanged(object sender, RoutedEventArgs e)
    {
        if (!_isUiReady) return;

        GeneratePassword();
    }

    private void Regenerate_Click(object sender, RoutedEventArgs e) => GeneratePassword();

    private void Passphrase_Click(object sender, RoutedEventArgs e)
    {
        _state.CurrentGenerated = _passwordGenerator.GeneratePassphrase();
        RenderGeneratedPassword();
    }

    private void CopyGenerated_Click(object sender, RoutedEventArgs e)
    {
        if (_state.CurrentGenerated is not null)
        {
            CopySecret(_state.CurrentGenerated.Value, "Generated password copied.");
        }
    }

    private void GeneratePassword()
    {
        if (!_isUiReady) return;
        if (LengthSlider is null || GeneratorWarningText is null) return;

        try
        {
            LengthText.Text = $"{(int)LengthSlider.Value} characters";
            _state.CurrentGenerated = _passwordGenerator.Generate(new GeneratorOptions
            {
                Length = (int)LengthSlider.Value,
                IncludeUppercase = UppercaseCheck.IsChecked == true,
                IncludeLowercase = LowercaseCheck.IsChecked == true,
                IncludeDigits = DigitsCheck.IsChecked == true,
                IncludeSymbols = SymbolsCheck.IsChecked == true,
                ExcludeSimilar = SimilarCheck.IsChecked == true
            });
            RenderGeneratedPassword();
        }
        catch (Exception ex)
        {
            GeneratorWarningText.Text = FriendlyError(ex);
        }
    }

    private void RenderGeneratedPassword()
    {
        if (_state.CurrentGenerated is null) return;
        GeneratedPasswordBox.Text = _state.CurrentGenerated.Value;
        _state.AddGeneratedPassword(_state.CurrentGenerated.Value);
        GeneratorHistoryList.ItemsSource = _state.GeneratorHistory;
        StrengthBar.Value = _state.CurrentGenerated.Strength.Score;
        StrengthBar.Foreground = StrengthColor(_state.CurrentGenerated.Strength.Score);
        StrengthText.Text = _state.CurrentGenerated.Strength.Label;
        EntropyText.Text = $"Estimated entropy: {_state.CurrentGenerated.EntropyBits:0} bits";
        GeneratorWarningText.Text = _state.CurrentGenerated.Strength.Warnings.Count == 0
            ? "No obvious local strength warnings."
            : string.Join(Environment.NewLine, _state.CurrentGenerated.Strength.Warnings);
        GeneratorBreachText.Text = "";
    }

    private async void CheckGeneratedBreach_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null || _state.CurrentGenerated is null)
        {
            return;
        }

        if (!EnsureBreachChecksEnabled(GeneratorBreachText))
        {
            return;
        }

        GeneratorBreachText.Text = "Checking HIBP k-anonymity range...";
        try
        {
            var result = await _breachCheckService.CheckPasswordAsync(_state.CurrentGenerated.Value);
            GeneratorBreachText.Text = FormatBreachResult(result);
        }
        catch (Exception ex)
        {
            GeneratorBreachText.Text = $"Breach check failed: {FriendlyError(ex)}";
        }
    }

    private async void ScanVaultBreaches_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;

        if (!_state.Vault.Settings.BreachCheckEnabled)
        {
            BreachedList.ItemsSource = new[] { "Enable breach checks in Settings first." };
            BreachedEmptyText.Visibility = Visibility.Collapsed;
            return;
        }

        _scanCts?.Cancel();
        _scanCts = new CancellationTokenSource();
        var cts = _scanCts;

        BusyText.Text = "Scanning passwords against HIBP…";
        BusyProgressText.Text = "";
        CancelScanButton.Visibility = Visibility.Visible;
        BusyOverlay.Visibility = Visibility.Visible;
        ScanVaultButton.IsEnabled = false;
        BreachedEmptyText.Visibility = Visibility.Collapsed;

        var breached = new List<string>();
        var credentialsToCheck = _state.Vault.Credentials.Where(c => !string.IsNullOrEmpty(c.Password)).ToList();
        for (var i = 0; i < credentialsToCheck.Count; i++)
        {
            if (cts.Token.IsCancellationRequested) break;
            BusyProgressText.Text = $"{i + 1} / {credentialsToCheck.Count} checked…";
            var credential = credentialsToCheck[i];
            try
            {
                var result = await _breachCheckService.CheckPasswordAsync(credential.Password, cts.Token);
                if (result.IsPwned) breached.Add($"{credential.Title}: found {result.Count:N0} times");
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { breached.Add($"{credential.Title}: check failed ({FriendlyError(ex)})"); }

            if (i < credentialsToCheck.Count - 1)
                await Task.Delay(200, CancellationToken.None);
        }

        BusyOverlay.Visibility = Visibility.Collapsed;
        CancelScanButton.Visibility = Visibility.Collapsed;
        ScanVaultButton.IsEnabled = true;

        BreachedList.ItemsSource = breached.Count == 0
            ? new[] { "No saved passwords were found in the checked breach corpus." }
            : breached;
        BreachedEmptyText.Visibility = Visibility.Collapsed;
    }

    private void CancelScan_Click(object sender, RoutedEventArgs e)
    {
        _scanCts?.Cancel();
        BusyOverlay.Visibility = Visibility.Collapsed;
        CancelScanButton.Visibility = Visibility.Collapsed;
        ScanVaultButton.IsEnabled = true;
        FooterText.Text = "Breach scan cancelled.";
    }

    private bool EnsureBreachChecksEnabled(TextBlock target)
    {
        if (_state.Vault?.Settings.BreachCheckEnabled == true)
        {
            return true;
        }

        target.Text = "Enable optional breach checks in Settings before contacting HIBP.";
        return false;
    }

    private static string FormatBreachResult(BreachCheckResult result)
    {
        return result.IsPwned
            ? $"Warning: this password appears in known breach data {result.Count:N0} times. Only SHA-1 prefix {result.HashPrefix} was sent."
            : $"Good sign: not found in the checked breach corpus. Only SHA-1 prefix {result.HashPrefix} was sent.";
    }

    private void NoteList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (_noteDirty && NoteList.SelectedItem != _state.SelectedNote)
        {
            if (!_dialogService.Confirm("Discard unsaved changes to the current note?", "Unsaved changes", MessageBoxImage.Warning))
            {
                NoteList.SelectedItem = _state.SelectedNote;
                return;
            }
        }
        _loadingNote = true;
        _noteDirty = false;
        _state.SelectedNote = NoteList.SelectedItem as SecureNote;
        NoteTitleBox.Text = _state.SelectedNote?.Title ?? "";
        NoteBodyBox.Text = _state.SelectedNote?.Body ?? "";
        NoteFavoriteBox.IsChecked = _state.SelectedNote?.Favorite == true;
        _loadingNote = false;
    }

    private void NoteFieldChanged(object sender, RoutedEventArgs e)
    {
        if (_isUiReady && !_loadingNote) _noteDirty = true;
    }

    private void NewNote_Click(object sender, RoutedEventArgs e)
    {
        if (_noteDirty && !_dialogService.Confirm("Discard unsaved changes to the current note?", "Unsaved changes", MessageBoxImage.Warning))
            return;
        _loadingNote = true;
        _state.SelectedNote = null;
        NoteList.SelectedItem = null;
        NoteTitleBox.Text = "";
        NoteBodyBox.Text = "";
        NoteFavoriteBox.IsChecked = false;
        _loadingNote = false;
        _noteDirty = false;
        NoteTitleBox.Focus();
    }

    private async void SaveNote_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;
        var note = _state.SelectedNote ?? new SecureNote { CreatedAt = DateTimeOffset.UtcNow };
        note.Title = string.IsNullOrWhiteSpace(NoteTitleBox.Text) ? "Untitled note" : NoteTitleBox.Text.Trim();
        note.Body = NoteBodyBox.Text;
        note.Favorite = NoteFavoriteBox.IsChecked == true;
        note.UpdatedAt = DateTimeOffset.UtcNow;
        if (_state.SelectedNote is null)
        {
            _state.Vault.SecureNotes.Add(note);
            _state.SelectedNote = note;
        }

        _noteDirty = false;
        await SaveVaultAsync();
        RefreshNotes();
        NoteList.SelectedItem = note;
    }

    private async void DeleteNote_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null || _state.SelectedNote is null) return;
        if (!_dialogService.Confirm($"Delete note '{_state.SelectedNote.Title}'?", "Confirm deletion", MessageBoxImage.Warning))
        {
            return;
        }

        _state.Vault.SecureNotes.Remove(_state.SelectedNote);
        _state.SelectedNote = null;
        await SaveVaultAsync();
        RefreshNotes();
        NewNote_Click(sender, e);
    }

    private void LoadSettings()
    {
        if (_state.Vault is null) return;
        LightModeCheck.IsChecked = _state.Vault.Settings.Theme == SecureVault.Core.ThemeMode.Light;
        AutoLockBox.Text = _state.Vault.Settings.AutoLockMinutes.ToString();
        ClipboardTimeoutBox.Text = _state.Vault.Settings.ClipboardClearSeconds.ToString();
        OldPasswordDaysBox.Text = _state.Vault.Settings.OldPasswordDays.ToString();
        KdfIterationsBox.Text = _state.Vault.Settings.Pbkdf2Iterations.ToString();
        LockOnMinimizeCheck.IsChecked = _state.Vault.Settings.LockOnMinimize;
        MinimizeToTrayCheck.IsChecked = _state.Vault.Settings.MinimizeToTray;
        BreachCheckBox.IsChecked = _state.Vault.Settings.BreachCheckEnabled;
    }

    private void SettingsNumericChanged(object sender, TextChangedEventArgs e)
    {
        if (!_isUiReady || sender is not System.Windows.Controls.TextBox box) return;
        var (ok, _) = ValidateSettingsBox(box);
        box.BorderBrush = ok
            ? new SolidColorBrush(WpfColor.FromRgb(0x34, 0xD3, 0x99))
            : new SolidColorBrush(WpfColor.FromRgb(0xFF, 0x5C, 0x6A));
    }

    private (bool ok, int value) ValidateSettingsBox(System.Windows.Controls.TextBox box)
    {
        if (!int.TryParse(box.Text, out var v)) return (false, 0);
        if (box == AutoLockBox) return (v >= 1 && v <= 120, v);
        if (box == ClipboardTimeoutBox) return (v >= 5 && v <= 300, v);
        if (box == OldPasswordDaysBox) return (v >= 30 && v <= 3650, v);
        if (box == KdfIterationsBox) return (v >= CryptoService.DefaultIterations && v <= 2_000_000, v);
        return (true, v);
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;
        if (!int.TryParse(AutoLockBox.Text, out var autoLock) || autoLock < 1 || autoLock > 120
            || !int.TryParse(ClipboardTimeoutBox.Text, out var clipboard) || clipboard < 5 || clipboard > 300
            || !int.TryParse(OldPasswordDaysBox.Text, out var oldDays) || oldDays < 30 || oldDays > 3650
            || !int.TryParse(KdfIterationsBox.Text, out var iterations) || iterations < CryptoService.DefaultIterations || iterations > 2_000_000)
        {
            SettingsStatusText.Text = "Settings must be valid numbers: auto-lock 1-120, clipboard 5-300, old threshold 30-3650, KDF iterations 310000-2000000.";
            return;
        }

        _state.Vault.Settings.AutoLockMinutes = autoLock;
        _state.Vault.Settings.ClipboardClearSeconds = clipboard;
        _state.Vault.Settings.OldPasswordDays = oldDays;
        _state.Vault.Settings.Pbkdf2Iterations = iterations;
        _state.Vault.Settings.Theme = LightModeCheck.IsChecked == true ? SecureVault.Core.ThemeMode.Light : SecureVault.Core.ThemeMode.Dark;
        _state.Vault.Settings.BreachCheckEnabled = BreachCheckBox.IsChecked == true;
        _state.Vault.Settings.LockOnMinimize = LockOnMinimizeCheck.IsChecked == true;
        _state.Vault.Settings.MinimizeToTray = MinimizeToTrayCheck.IsChecked == true;
        ApplyTheme();
        await SaveVaultAsync();
        RefreshHealth();
        SettingsStatusText.Text = "Settings saved.";
    }

    private void SettingsChanged(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;
        _state.Vault.Settings.Theme = LightModeCheck.IsChecked == true ? SecureVault.Core.ThemeMode.Light : SecureVault.Core.ThemeMode.Dark;
        _state.Vault.Settings.BreachCheckEnabled = BreachCheckBox.IsChecked == true;
        _state.Vault.Settings.LockOnMinimize = LockOnMinimizeCheck.IsChecked == true;
        _state.Vault.Settings.MinimizeToTray = MinimizeToTrayCheck.IsChecked == true;
        ApplyTheme();
    }

    private void ApplyTheme()
    {
        if ((_state.Vault?.Settings.Theme ?? _state.Preferences.LastTheme) == SecureVault.Core.ThemeMode.Light)
        {
            Resources["AppBackground"]  = new SolidColorBrush(WpfColor.FromRgb(240, 244, 252));
            Resources["SidebarBg"]       = new SolidColorBrush(WpfColor.FromRgb(224, 230, 242));
            Resources["PanelBackground"] = new SolidColorBrush(WpfColor.FromRgb(255, 255, 255));
            Resources["PanelAlt"]        = new SolidColorBrush(WpfColor.FromRgb(232, 238, 250));
            Resources["TextPrimary"]     = new SolidColorBrush(WpfColor.FromRgb(15, 23, 42));
            Resources["TextMuted"]       = new SolidColorBrush(WpfColor.FromRgb(80, 95, 120));
            Resources["InputBorder"]     = new SolidColorBrush(WpfColor.FromRgb(190, 205, 228));
            Resources["NavActive"]       = new SolidColorBrush(WpfColor.FromArgb(50, 37, 99, 235));
            Resources["NavHover"]        = new SolidColorBrush(WpfColor.FromArgb(25, 37, 99, 235));
        }
        else
        {
            Resources["AppBackground"]  = new SolidColorBrush(WpfColor.FromRgb(11, 14, 23));
            Resources["SidebarBg"]       = new SolidColorBrush(WpfColor.FromRgb(8, 11, 18));
            Resources["PanelBackground"] = new SolidColorBrush(WpfColor.FromRgb(17, 24, 39));
            Resources["PanelAlt"]        = new SolidColorBrush(WpfColor.FromRgb(26, 34, 54));
            Resources["TextPrimary"]     = new SolidColorBrush(WpfColor.FromRgb(226, 232, 245));
            Resources["TextMuted"]       = new SolidColorBrush(WpfColor.FromRgb(107, 122, 150));
            Resources["InputBorder"]     = new SolidColorBrush(WpfColor.FromRgb(30, 45, 69));
            Resources["NavActive"]       = new SolidColorBrush(WpfColor.FromRgb(28, 52, 96));
            Resources["NavHover"]        = new SolidColorBrush(WpfColor.FromRgb(19, 31, 56));
        }
    }

    private async void EncryptedBackup_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null || _state.MasterPassword is null) return;
        var dialog = new SaveFileDialog { Filter = "SecureVault backup (*.svlt)|*.svlt", FileName = $"securevault-backup-{DateTime.Now:yyyyMMdd}.svlt" };
        if (dialog.ShowDialog() == true)
        {
            try
            {
                await _vaultService.ExportEncryptedAsync(_state.Vault, _state.MasterPassword, dialog.FileName);
                SettingsStatusText.Text = "Encrypted backup exported.";
            }
            catch (Exception ex)
            {
                SettingsStatusText.Text = $"Backup export failed: {FriendlyError(ex)}";
            }
        }
    }

    private async void ImportBackup_Click(object sender, RoutedEventArgs e)
    {
        if (_state.MasterPassword is null) return;
        var dialog = new OpenFileDialog { Filter = "SecureVault backup (*.svlt)|*.svlt" };
        if (dialog.ShowDialog() == true)
        {
            try
            {
                var imported = await _vaultService.ImportEncryptedAsync(dialog.FileName, _state.MasterPassword);
                if (_dialogService.Confirm("Replace the current vault with this encrypted backup?", "Import backup", MessageBoxImage.Warning))
                {
                    _state.Vault = imported;
                    await SaveVaultAsync();
                    RefreshAll();
                    SettingsStatusText.Text = "Backup imported.";
                }
            }
            catch (Exception ex)
            {
                SettingsStatusText.Text = $"Backup import failed: {FriendlyError(ex)}";
            }
        }
    }

    private async void CsvImport_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;

        var warning = "CSV import reads a plain-text password export. Only import files from a trusted source, then delete the CSV when finished.";
        if (!_dialogService.Confirm(warning, "CSV import warning", MessageBoxImage.Warning)) return;

        var dialog = new OpenFileDialog { Filter = "CSV file (*.csv)|*.csv|All files (*.*)|*.*" };
        if (dialog.ShowDialog() != true) return;

        BusyText.Text = "Importing CSV…";
        BusyProgressText.Text = "";
        CancelScanButton.Visibility = Visibility.Collapsed;
        BusyOverlay.Visibility = Visibility.Visible;
        try
        {
            var batch = _csvImporter.Import(await File.ReadAllTextAsync(dialog.FileName, Encoding.UTF8));
            if (batch.Credentials.Count == 0)
            {
                SettingsStatusText.Text = batch.Warnings.Count == 0 ? "No credentials found in CSV." : string.Join(" ", batch.Warnings.Take(3));
                return;
            }
            foreach (var credential in batch.Credentials) _state.Vault.Credentials.Add(credential);
            await SaveVaultAsync();
            RefreshAll();
            SettingsStatusText.Text = $"Imported {batch.Credentials.Count} credentials. {string.Join(" ", batch.Warnings.Take(2))}";
        }
        catch (Exception ex) { SettingsStatusText.Text = $"CSV import failed: {FriendlyError(ex)}"; }
        finally { BusyOverlay.Visibility = Visibility.Collapsed; }
    }

    private async void CalibrateKdf_Click(object sender, RoutedEventArgs e)
    {
        if (_state.MasterPassword is null)
        {
            return;
        }

        SettingsStatusText.Text = "Calibrating PBKDF2 target around 250 ms...";
        await Task.Yield();
        try
        {
            var result = _kdfCalibrationService.CalibratePbkdf2(_state.MasterPassword, TimeSpan.FromMilliseconds(250));
            KdfIterationsBox.Text = result.Iterations.ToString();
            SettingsStatusText.Text = $"Suggested PBKDF2 iterations: {result.Iterations:N0} ({result.Elapsed.TotalMilliseconds:0} ms sample). Save settings to apply on next vault save.";
        }
        catch (Exception ex)
        {
            SettingsStatusText.Text = $"KDF calibration failed: {FriendlyError(ex)}";
        }
    }

    private async void ChangeMasterPassword_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null || _state.MasterPassword is null)
        {
            return;
        }

        var current = PromptForSecret("Confirm current master password", "Current master password");
        if (current != _state.MasterPassword)
        {
            SettingsStatusText.Text = "Master password change cancelled: current password did not match.";
            return;
        }

        var next = PromptForSecret("New master password", "New master password");
        var confirm = PromptForSecret("Confirm new master password", "Confirm new master password");
        try
        {
            CryptoService.ValidateMasterPassword(next);
            if (next != confirm)
            {
                SettingsStatusText.Text = "New master passwords did not match.";
                return;
            }

            _state.MasterPassword = next;
            await SaveVaultAsync();
            SettingsStatusText.Text = "Master password changed and vault re-encrypted.";
        }
        catch (Exception ex)
        {
            SettingsStatusText.Text = FriendlyError(ex);
        }
    }

    private async void RecoverySheet_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null)
        {
            return;
        }

        var dialog = new SaveFileDialog { Filter = "Text file (*.txt)|*.txt", FileName = $"securevault-recovery-sheet-{DateTime.Now:yyyyMMdd}.txt" };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        try
        {
            string vaultHash;
            if (File.Exists(_vaultService.VaultPath))
            {
                var vaultBytes = await File.ReadAllBytesAsync(_vaultService.VaultPath);
                vaultHash = Convert.ToHexString(SHA256.HashData(vaultBytes));
            }
            else
            {
                vaultHash = "Vault file not found on disk yet.";
            }

            var text = $"""
SecureVault Emergency Recovery Sheet
Created: {DateTimeOffset.Now:g}

This sheet intentionally does not contain your master password, passwords, keys, or recovery secrets.

Vault path:
{_vaultService.VaultPath}

Vault file SHA-256:
{vaultHash}

To recover:
1. Install or build the same SecureVault app.
2. Restore the encrypted .svlt vault file.
3. Unlock it with the master password you memorized separately.

Important:
- There is no backdoor or cloud recovery.
- If the master password is lost, the vault cannot be decrypted.
- Keep encrypted backups in multiple private locations.
- Never write the master password on this sheet unless you choose to store it separately at your own risk.
""";
            await File.WriteAllTextAsync(dialog.FileName, text, Encoding.UTF8);
            SettingsStatusText.Text = "Recovery sheet exported without secrets.";
        }
        catch (Exception ex)
        {
            SettingsStatusText.Text = $"Recovery sheet export failed: {FriendlyError(ex)}";
        }
    }

    private void WindowsHello_Click(object sender, RoutedEventArgs e)
    {
        SettingsStatusText.Text = "Windows Hello convenience unlock is scaffolded but not enabled: it requires a reviewed Windows Hello key-wrapping implementation and release signing.";
    }

    private async void ManageTags_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;
        var tags = _state.Vault.Credentials.SelectMany(c => c.Tags)
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(t => t)
            .ToList();
        if (tags.Count == 0)
        {
            SettingsStatusText.Text = "No tags exist yet.";
            return;
        }

        var dialog = CreateStyledDialog("Manage Tags", 480, 480);
        var panel = new StackPanel { Margin = new Thickness(24) };
        panel.Children.Add(new TextBlock
        {
            Text = "Manage Tags",
            FontSize = 18, FontWeight = FontWeights.SemiBold,
            Foreground = (WpfBrush)Resources["TextPrimary"],
            Margin = new Thickness(0, 0, 0, 4)
        });
        panel.Children.Add(new TextBlock
        {
            Text = "Rename or delete a tag across all credentials.",
            FontSize = 12, Foreground = (WpfBrush)Resources["TextMuted"],
            Margin = new Thickness(0, 0, 0, 16)
        });

        var rows = new StackPanel();
        foreach (var tag in tags)
        {
            var row = new Grid { Margin = new Thickness(0, 0, 0, 6) };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var input = new System.Windows.Controls.TextBox
            {
                Text = tag,
                Margin = new Thickness(0, 0, 6, 0),
                Padding = new Thickness(10, 7, 10, 7)
            };
            Grid.SetColumn(input, 0);

            var renameBtn = new WpfButton { Content = "Rename", Margin = new Thickness(0, 0, 4, 0), Padding = new Thickness(10, 7, 10, 7) };
            var capturedTag = tag;
            renameBtn.Click += async (_, _) =>
            {
                var newTag = input.Text.Trim();
                if (string.IsNullOrWhiteSpace(newTag) || newTag.Equals(capturedTag, StringComparison.OrdinalIgnoreCase)) return;
                foreach (var c in _state.Vault.Credentials)
                {
                    var idx = c.Tags.FindIndex(t => t.Equals(capturedTag, StringComparison.OrdinalIgnoreCase));
                    if (idx >= 0) c.Tags[idx] = newTag;
                }
                await SaveVaultAsync();
                RefreshAll();
                SettingsStatusText.Text = $"Tag '{capturedTag}' renamed to '{newTag}'.";
                dialog.Close();
            };
            Grid.SetColumn(renameBtn, 1);

            var deleteBtn = new WpfButton
            {
                Content = "Delete",
                Style = (Style)dialog.Resources["DangerButton"],
                Padding = new Thickness(10, 7, 10, 7),
                Margin = new Thickness(0)
            };
            deleteBtn.Click += async (_, _) =>
            {
                foreach (var c in _state.Vault.Credentials)
                    c.Tags.RemoveAll(t => t.Equals(capturedTag, StringComparison.OrdinalIgnoreCase));
                await SaveVaultAsync();
                RefreshAll();
                SettingsStatusText.Text = $"Tag '{capturedTag}' removed from all credentials.";
                dialog.Close();
            };
            Grid.SetColumn(deleteBtn, 2);

            row.Children.Add(input);
            row.Children.Add(renameBtn);
            row.Children.Add(deleteBtn);
            rows.Children.Add(row);
        }

        var scroll = new ScrollViewer { VerticalScrollBarVisibility = ScrollBarVisibility.Auto, MaxHeight = 340 };
        scroll.Content = rows;
        panel.Children.Add(scroll);

        dialog.Content = new Border { Background = (WpfBrush)Resources["PanelBackground"], Child = panel };
        dialog.ShowDialog();
    }

    private Window CreateStyledDialog(string title, double width, double height)
    {
        var window = new Window
        {
            Owner = this,
            Title = title,
            Width = width,
            Height = height,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Background = (WpfBrush)Resources["AppBackground"]
        };
        foreach (var key in Resources.Keys) window.Resources[key] = Resources[key];
        window.KeyDown += (_, ke) => { if (ke.Key == Key.Escape) window.Close(); };
        return window;
    }

    private async void CsvExport_Click(object sender, RoutedEventArgs e)
    {
        if (_state.Vault is null) return;
        var warning = "CSV export writes usernames, passwords, URLs, and notes in plain text. Continue only in a private location, delete the file when finished, and avoid syncing it to cloud folders.";
        if (!_dialogService.Confirm(warning, "Plain-text CSV warning", MessageBoxImage.Warning))
        {
            return;
        }

        var reauth = PromptForMasterPassword();
        if (reauth != _state.MasterPassword)
        {
            SettingsStatusText.Text = "CSV export cancelled: re-authentication failed.";
            return;
        }

        var dialog = new SaveFileDialog { Filter = "CSV file (*.csv)|*.csv", FileName = $"securevault-export-{DateTime.Now:yyyyMMdd}.csv" };
        if (dialog.ShowDialog() == true)
        {
            try
            {
                await File.WriteAllTextAsync(dialog.FileName, BuildCsv(_state.Vault), Encoding.UTF8);
                SettingsStatusText.Text = "Plain-text CSV exported. Secure deletion guidance: remove it immediately after import and empty any recycle bin or cloud backup copy.";
            }
            catch (Exception ex)
            {
                SettingsStatusText.Text = $"CSV export failed: {FriendlyError(ex)}";
            }
        }
    }

    private static string BuildCsv(Vault vault)
    {
        var builder = new StringBuilder();
        builder.AppendLine("Title,Username,Password,URL,Notes,Tags,TotpSecret,Favorite,Created,Updated");
        foreach (var c in vault.Credentials)
        {
            builder.AppendLine(string.Join(',', Csv(c.Title), Csv(c.Username), Csv(c.Password), Csv(c.Url), Csv(c.Notes), Csv(string.Join(';', c.Tags)), Csv(c.TotpSecret), c.Favorite, c.CreatedAt, c.UpdatedAt));
        }

        return builder.ToString();
    }

    private static string Csv(string value) => $"\"{value.Replace("\"", "\"\"", StringComparison.Ordinal)}\"";

    private string PromptForMasterPassword() => PromptForSecret("Re-authenticate", "Master password");

    private string PromptForSecret(string title, string label)
    {
        var window = CreateStyledDialog(title, 360, 180);
        var box = new PasswordBox { Margin = new Thickness(16, 10, 16, 12) };
        var result = "";
        var ok = new WpfButton { Content = "Continue", Style = (Style)Resources["PrimaryButton"], HorizontalAlignment = System.Windows.HorizontalAlignment.Left, Margin = new Thickness(16, 0, 0, 0) };
        ok.Click += (_, _) => { result = box.Password; window.DialogResult = true; };
        box.KeyDown += (_, ke) => { if (ke.Key == Key.Enter) { result = box.Password; window.DialogResult = true; } };
        window.Content = new StackPanel
        {
            Children =
            {
                new TextBlock { Text = label, Margin = new Thickness(16, 16, 16, 0), Foreground = (WpfBrush)Resources["TextPrimary"] },
                box,
                ok
            }
        };
        window.ShowDialog();
        return result;
    }

    private void GoGenerator_Click(object sender, RoutedEventArgs e) => MainTabs.SelectedIndex = 2;

    private void MasterPasswordBox_KeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        if (e.Key == Key.Enter) UnlockCreateButton_Click(sender, e);
    }

    private void MainWindow_PreviewKeyDown(object sender, System.Windows.Input.KeyEventArgs e)
    {
        MarkActivity();
        if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.L)
        {
            LockVault();
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.N)
        {
            NewCredential_Click(sender, e);
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.G)
        {
            MainTabs.SelectedIndex = 2;
            GeneratePassword();
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.F)
        {
            MainTabs.SelectedIndex = 1;
            SearchBox.Focus();
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.S)
        {
            if (MainTabs.SelectedIndex == 1)
            {
                SaveCredential_Click(sender, e);
            }
            else if (MainTabs.SelectedIndex == 4)
            {
                SaveNote_Click(sender, e);
            }
            else if (MainTabs.SelectedIndex == 5)
            {
                SaveSettings_Click(sender, e);
            }
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.R)
        {
            GeneratePassword();
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.T)
        {
            CopyTotp_Click(sender, e);
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.I)
        {
            CsvImport_Click(sender, e);
        }
        else if (Keyboard.Modifiers == ModifierKeys.Control && e.Key == Key.D)
        {
            if (MainTabs.SelectedIndex == 1) DeleteCredential_Click(sender, e);
            else if (MainTabs.SelectedIndex == 4) DeleteNote_Click(sender, e);
        }
    }

    private void MarkActivity() => _state.LastActivity = DateTimeOffset.UtcNow;

    private void AutoLockTimer_Tick(object? sender, EventArgs e)
    {
        if (_state.Vault is null) return;
        var minutes = Math.Max(1, _state.Vault.Settings.AutoLockMinutes);
        if (DateTimeOffset.UtcNow - _state.LastActivity >= TimeSpan.FromMinutes(minutes))
        {
            LockVault();
        }
    }

    private void TotpSecretBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        var text = TotpSecretBox.Text.Trim();

        if (text.StartsWith("otpauth://totp/", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                var uri = new Uri(text);
                var secret = GetQueryParam(uri.Query, "secret");
                if (string.IsNullOrWhiteSpace(secret)) return;
                TotpSecretBox.TextChanged -= TotpSecretBox_TextChanged;
                TotpSecretBox.Text = secret.Trim().ToUpperInvariant().Replace(" ", "").Replace("-", "");
                TotpSecretBox.TextChanged += TotpSecretBox_TextChanged;
                if (string.IsNullOrWhiteSpace(TitleBox.Text))
                {
                    var issuer = GetQueryParam(uri.Query, "issuer")
                        ?? Uri.UnescapeDataString(uri.AbsolutePath.TrimStart('/'));
                    if (issuer.Contains(':')) issuer = issuer.Split(':')[0];
                    if (!string.IsNullOrWhiteSpace(issuer)) TitleBox.Text = issuer.Trim();
                }
                FooterText.Text = "TOTP secret extracted from otpauth URI.";
                return;
            }
            catch { /* fall through to validity check */ }
        }

        // Validity indicator: green border if valid, red if non-empty and invalid
        if (!string.IsNullOrWhiteSpace(text))
        {
            TotpSecretBox.BorderBrush = TotpService.IsValidBase32(text)
                ? new SolidColorBrush(WpfColor.FromRgb(0x34, 0xD3, 0x99))
                : new SolidColorBrush(WpfColor.FromRgb(0xFF, 0x5C, 0x6A));
        }
        else
        {
            TotpSecretBox.ClearValue(BorderBrushProperty);
        }
    }

    private static string? GetQueryParam(string query, string key)
    {
        foreach (var part in query.TrimStart('?').Split('&'))
        {
            var kv = part.Split('=', 2);
            if (kv.Length == 2 && kv[0].Equals(key, StringComparison.OrdinalIgnoreCase))
                return Uri.UnescapeDataString(kv[1]);
        }
        return null;
    }

    private void TotpTimer_Tick(object? sender, EventArgs e)
    {
        var secret = _state.SelectedCredential?.TotpSecret;
        if (string.IsNullOrWhiteSpace(secret))
        {
            _totpTimer.Stop();
            TotpCodePanel.Visibility = Visibility.Collapsed;
            return;
        }
        UpdateTotpDisplay(secret);
    }

    private void UpdateTotpDisplay(string secret)
    {
        try
        {
            var code = TotpService.GenerateTotp(secret);
            var remaining = TotpService.SecondsRemaining();
            TotpCodeText.Text = $"{code[..3]} {code[3..]}";
            TotpCountdownText.Text = $"({remaining}s)";
            TotpCodePanel.Visibility = Visibility.Visible;
        }
        catch
        {
            TotpCodeText.Text = "Invalid secret";
            TotpCountdownText.Text = "";
            TotpCodePanel.Visibility = Visibility.Visible;
        }
    }

    private void CopyTotp_Click(object sender, RoutedEventArgs e)
    {
        var secret = _state.SelectedCredential?.TotpSecret;
        if (string.IsNullOrWhiteSpace(secret)) return;
        try
        {
            var code = TotpService.GenerateTotp(secret);
            CopySecret(code, "TOTP code copied.", sender as WpfButton);
        }
        catch (Exception ex)
        {
            FooterText.Text = $"TOTP failed: {FriendlyError(ex)}";
        }
    }

    private void UpdateCredentialStrength(string password)
    {
        if (CredentialStrengthBar is null || CredentialStrengthText is null) return;
        if (string.IsNullOrEmpty(password))
        {
            CredentialStrengthBar.Value = 0;
            CredentialStrengthBar.Foreground = StrengthColor(0);
            CredentialStrengthText.Text = "";
            return;
        }
        var strength = _passwordGenerator.EvaluateStrength(password);
        CredentialStrengthBar.Value = strength.Score;
        CredentialStrengthBar.Foreground = StrengthColor(strength.Score);
        CredentialStrengthText.Text = strength.Label;
    }

    private static SolidColorBrush StrengthColor(int score) => score switch
    {
        1 => new SolidColorBrush(WpfColor.FromRgb(0xFF, 0x5C, 0x6A)),
        2 => new SolidColorBrush(WpfColor.FromRgb(0xFB, 0xBF, 0x24)),
        3 => new SolidColorBrush(WpfColor.FromRgb(0xFB, 0xBF, 0x24)),
        4 => new SolidColorBrush(WpfColor.FromRgb(0x34, 0xD3, 0x99)),
        5 => new SolidColorBrush(WpfColor.FromRgb(0x10, 0xB9, 0x81)),
        _ => new SolidColorBrush(WpfColor.FromRgb(0x1E, 0x2D, 0x45))
    };

    private static string FriendlyError(Exception ex)
    {
        return ex switch
        {
            ArgumentException => ex.Message,
            IOException => "The vault file could not be read or written.",
            UnauthorizedAccessException => "SecureVault does not have permission to access that file.",
            _ => ex.Message
        };
    }
}
