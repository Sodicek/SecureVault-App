# SecureVault — Future Upgrades Roadmap

A living document of planned and considered improvements. Items are grouped by theme and roughly ordered by effort vs. impact.

---

## 1. Cross-Platform Rewrite

### Recommended: Avalonia UI
The entire `SecureVault.Core` library is already cross-platform (.NET, no Windows dependencies). Only the WPF UI layer needs replacing.

**Why Avalonia over MAUI:**
- XAML dialect is closest to WPF — layout and styles translate structurally
- Targets Windows, macOS, and Linux (MAUI drops Linux)
- Desktop-first design philosophy matches a password manager
- Mature ecosystem, active development

**Estimated effort:** 1–2 weeks full-time

**What carries over unchanged:**
- All of `SecureVault.Core` (crypto, vault service, TOTP, health analyzer, importers)
- All unit tests
- App logic in code-behind (only WPF-specific API calls change)

**What needs rewriting:**
- All XAML layouts and styles (~1140 lines)
- `DispatcherTimer` → `Avalonia.Threading.DispatcherTimer`
- `PasswordBox` → `MaskedTextBox` or custom control
- `SystemEvents` → platform-specific equivalents
- File/folder dialogs → Avalonia storage picker API

**Platforms unlocked after rewrite:** Windows, macOS, Linux

---

## 2. Certificate Authentication (certmgr.msc)

Replace or supplement the master password with any certificate already in the Windows Certificate Store — works with smartcards (G&D Starcos, etc.), TPM-backed certs, corporate CA certs, national eID, or self-signed certs.

**How it works:**
1. User picks a certificate from their `Personal` store (any cert with an accessible private key)
2. On setup — a random vault unlock key is generated and encrypted to the certificate's public key; the encrypted blob is stored alongside the vault file
3. On unlock — the encrypted blob is presented to the cert's private key for decryption; Windows handles PIN dialogs (smartcard PIN, TPM confirmation) automatically
4. The decrypted bytes are used as the vault master key

**Why this is better than password-only:**
- Private key never leaves the smartcard / TPM
- No master password to forget or leak
- Works with any PKI infrastructure already in place

**Files to add/change:**
- New: `SecureVault.Core/CertificateAuthService.cs`
- Changed: `SecureVault.Core/Models.cs` — add `CertificateThumbprint` to `VaultSettings`
- Changed: `SecureVault.App/MainWindow.xaml` — lock screen gains "Use Certificate" option
- Changed: `SecureVault.App/MainWindow.xaml.cs` — setup and unlock flows

**Estimated effort:** 2–4 hours (code) + hardware testing time

**Smartcard prerequisite:** G&D minidriver (or vendor equivalent) must be installed so Windows sees the card. Once it appears in `certmgr.msc`, no further integration work is needed — the code is identical regardless of key storage.

---

## 3. High-Impact Features

### 3a. Tray Icon
Vault lives in the system tray — never fully closes, instant access from anywhere.
- Double-click tray icon → bring window to front
- Right-click → Lock, Open, Exit
- Badge count showing breach alerts or expiring passwords
- **Effort:** 1 day

### 3b. Auto-Type (Global Hotkey)
Press a configurable hotkey (e.g. `Ctrl+Alt+V`) from any window — SecureVault finds the matching credential by active window title, types username → Tab → password into the focused field.
- Uses `InputSimulator` NuGet or `SendInput` P/Invoke
- Matching logic: credential URL domain vs. active window title
- Confirmation prompt before typing (security)
- **Effort:** 3–5 days

### 3c. Password Expiry Warnings
- Add optional `PasswordExpiresAt` field to `CredentialEntry`
- Health tab 5th column: "Expiring Soon" (within 30 days)
- Dashboard badge count for expiring credentials
- **Effort:** 1–2 days

### 3d. Custom Fields
Store non-standard data per credential: security questions, PINs, account numbers, license keys.
- `List<CustomField>` (Label + Value, optionally masked) on `CredentialEntry`
- Add/remove rows in credential editor
- **Effort:** 2 days

### 3e. Bulk Operations
Multi-select credentials for delete, re-tag, or export.
- `SelectionMode="Extended"` on credential list
- Contextual action bar when >1 item selected
- **Effort:** 2 days

### 3f. Right-Click Context Menu on Credential List
Copy username / Copy password / Copy URL / Open URL / Delete — without opening the editor.
- **Effort:** half a day

### 3g. Open URL in Browser
Make the URL field clickable — `Process.Start` with `UseShellExecute = true`.
- Validate `http`/`https` scheme before launching
- **Effort:** 1–2 hours

---

## 4. Security Hardening

### 4a. Auto-Lock on Windows Session Lock
Lock vault when Win+L is pressed or screen saver activates.
- Subscribe to `SystemEvents.SessionSwitch` (`SessionSwitchReason.SessionLock`)
- **Effort:** 2–3 hours

### 4b. Session Timeout Warning
Show a dismissible banner 60 seconds before auto-lock: "Vault locks in 60s — click to stay active."
- **Effort:** half a day

### 4c. HTTP Timeout in BreachCheckService
`HttpClient` currently has no timeout. Set `Timeout = TimeSpan.FromSeconds(10)` and catch `TaskCanceledException`.
- **Effort:** 30 minutes

### 4d. Argon2id KDF (when library available)
PBKDF2 is solid, but Argon2id is the modern standard. `KeyDerivation.cs` already has the enum value stubbed.
- Add `Konscious.Security.Cryptography.Argon2` NuGet
- Recommended params: 64 MB memory, 3 iterations, 4 parallelism
- **Effort:** 1 day + migration path for existing vaults

---

## 5. Import / Export

### 5a. Bitwarden JSON Import
Many users migrating from Bitwarden. Parse the standard Bitwarden export format.
- New: `SecureVault.Core/BitwardenJsonImporter.cs`
- Fields: `items[].login.username`, `.password`, `.uris[].uri`, `.totp`, `.name`, `.notes`
- **Effort:** 1 day

### 5b. 1Password 1PUX Import
1Password's export format (ZIP containing `export.data` JSON). Slightly more complex than Bitwarden.
- **Effort:** 1–2 days

### 5c. CsvCredentialExporter in Core
`BuildCsv` currently lives in `MainWindow.xaml.cs` — untestable. Move to `SecureVault.Core/CsvCredentialExporter.cs`.
- **Effort:** 2 hours

### 5d. Scheduled Auto-Backups
Silently write an encrypted `.svlt` backup every 7 days on vault save, keep last 5, show a non-intrusive toast.
- **Effort:** half a day

---

## 6. UX Polish

### 6a. System Theme Auto-Switch
Follow Windows dark/light mode automatically via `SystemEvents.UserPreferenceChanged` + registry read.
- **Effort:** 2–3 hours

### 6b. Dashboard Recent Credentials — Clickable
Recent credentials on the dashboard navigate to the Vault tab and select the entry.
- **Effort:** 1–2 hours

### 6c. Passphrase Generator Improvements
- Word count slider (3–8 words)
- Separator selector (hyphen, dot, space, none)
- Entropy estimate displayed (e.g. "~64 bits")
- **Effort:** 2–3 hours

### 6d. Local REST API (Power Users)
A toggle in Settings spins up a local `localhost:PORT` HTTP server — scripts and other tools can read credentials without opening the UI.
- `GET /api/credential?title=github` → prompts vault unlock, returns fields
- **Effort:** 2–3 days

---

## 7. Missing Test Coverage

| Test | Description |
|------|-------------|
| `EncryptedBackup_ExportThenImport` | Round-trip backup → restore, verify credentials |
| `ChangeMasterPassword_ReencryptsWithNewKey` | Old password fails after change |
| `HealthAnalyzer_DetectsWeakPasswords` | Analyzer correctly flags score ≤ 2 |
| `HealthAnalyzer_DetectsReusedPasswords` | Same password across entries |
| `HealthAnalyzer_DetectsOldCredentials` | Age threshold respected |
| `CertificateAuth_RoundTrip` | Encrypt + decrypt vault key with self-signed cert (no hardware needed) |
| `BitwardenImporter_ParsesMinimalExport` | Minimal JSON → CredentialEntry |

All belong in `SecureVault.UnitTests/CoreTests.cs`.

---

## Priority Quick Reference

| # | Item | Effort | Impact |
|---|------|--------|--------|
| 4c | HTTP timeout fix | 30 min | Security |
| 3g | Open URL in browser | 1–2 hrs | UX |
| 6a | System theme auto-switch | 2–3 hrs | Polish |
| 6b | Dashboard nav | 1–2 hrs | UX |
| 4a | Auto-lock on session lock | 2–3 hrs | Security |
| 5c | CsvCredentialExporter in Core | 2 hrs | Architecture |
| 6c | Passphrase improvements | 2–3 hrs | Feature |
| 3f | Right-click context menu | 4 hrs | UX |
| 4b | Session timeout warning | 4 hrs | UX |
| 3c | Password expiry | 1–2 days | Feature |
| 5a | Bitwarden import | 1 day | Feature |
| 5d | Auto-backups | 4 hrs | Reliability |
| 2 | Certificate auth | 2–4 hrs + testing | Security |
| 3a | Tray icon | 1 day | Polish |
| 3d | Custom fields | 2 days | Feature |
| 3e | Bulk operations | 2 days | Feature |
| 3b | Auto-type | 3–5 days | Feature |
| 4d | Argon2id KDF | 1 day | Security |
| 6d | Local REST API | 2–3 days | Power user |
| 1 | Avalonia rewrite | 1–2 weeks | Platform |
