# SecureVault

SecureVault is a modern local password generator and encrypted desktop password manager built with C#/.NET and WPF.

It is designed as a practical personal vault: fast to unlock, pleasant to use, and conservative about security. The app keeps vault data local by default, encrypts everything before it touches disk, and avoids custom cryptographic algorithms.

## Project Status

SecureVault is a working desktop application, not a mockup.

Current state:

- Builds successfully with .NET 10 SDK.
- Runs as a Windows WPF desktop app.
- Stores encrypted vault data locally.
- Includes a lightweight test runner for core security and validation behavior.
- Includes a formal xUnit test project for core and persistence behavior.
- Includes release packaging scaffolding and a release/security checklist.
- Uses only .NET platform cryptography for key derivation and authenticated encryption.

## Highlights

- Local-only encrypted vault.
- Strong password generator with entropy estimate and color-coded strength meter.
- Passphrase generator.
- Credential manager with search, tag filter, sort, favorites, notes, tags, history, and duplicate.
- TOTP (2FA) code generation with live validity indicator and countdown.
- Secure notes with search.
- Password health dashboard with empty-state guidance.
- Unsaved-changes guard — navigating away from a modified credential prompts to confirm.
- Optional HIBP Pwned Passwords breach checks using k-anonymity, with live cancel and progress.
- CSV import for common password manager exports.
- Master password change and re-encryption.
- Recovery sheet export without secrets.
- System tray support and lock-on-minimize.
- Schema migration and non-secret app preferences.
- Clipboard auto-clear.
- Auto-lock after inactivity.
- Dark and light modes.
- Encrypted backup and import.
- CSV export with strong warning and re-authentication.
- Keyboard shortcuts.
- Tag management — rename or delete a tag globally across all credentials.
- Password history viewer per credential.
- No cloud account, telemetry, or remote sync.

## Screens And Workflows

SecureVault is organized around a simple unlock-first workflow.

1. Create or unlock a local vault with a master password.
2. Use the dashboard to see vault health, favorites, and recently used items.
3. Manage credentials in the vault tab.
4. Generate strong passwords or passphrases in the generator tab.
5. Review weak, reused, old, or duplicated entries in the health tab.
6. Store private text in secure notes.
7. Configure lock timing, clipboard timing, theme, backup, and export from settings.

## Core Features

### Password Generator

The generator supports:

- Configurable password length.
- Uppercase, lowercase, digit, and symbol toggles.
- Option to exclude visually similar characters.
- Built-in presets:
  - Balanced
  - Maximum
  - Memorable
- Passphrase generation.
- Entropy estimate.
- Strength label.
- Local warnings for obvious weaknesses.
- Copy button.
- Regenerate button.
- One-click use of generated password in a credential.

Generator design notes:

- Randomness comes from `RandomNumberGenerator`.
- Required character classes are guaranteed when selected.
- Characters are shuffled after generation.
- Entropy is an estimate, not a formal password audit.

### Password Vault

Credential entries support:

- Title.
- Username or email.
- Password.
- URL.
- Notes.
- Tags/categories.
- Favorite flag.
- Created date.
- Updated date.
- Last-used date.
- Password history when the password changes.

Vault actions:

- Add credentials.
- Edit credentials.
- Delete credentials with confirmation.
- Search credentials by title, username, URL, notes, or tags.
- Mark favorites.
- Copy username.
- Copy password.
- Reveal or hide password.
- Use a generated password.

### Secure Notes

Secure notes are stored inside the encrypted vault.

Each note supports:

- Title.
- Body.
- Favorite flag.
- Created and updated dates.

Use secure notes for recovery codes, private instructions, license keys, or sensitive personal references that do not fit the credential model.

### Password Health

The health dashboard checks for:

- Weak passwords.
- Reused passwords.
- Old passwords.
- Duplicate credential titles.
- Passwords found in the HIBP Pwned Passwords corpus when optional breach checks are enabled.

Weak, reused, old, and duplicate-title checks are local and deterministic. Optional breach checks contact the HIBP Pwned Passwords API using a partial SHA-1 hash prefix, never the full password.

### Breach Checks

SecureVault can optionally check passwords against Have I Been Pwned's Pwned Passwords corpus.

How it works:

- The password is hashed locally with SHA-1.
- Only the first 5 hexadecimal SHA-1 characters are sent to `https://api.pwnedpasswords.com/range/{prefix}`.
- The request includes `Add-Padding: true`.
- HIBP returns hash suffixes and prevalence counts for that prefix range.
- SecureVault compares the full suffix locally.
- The full password is never sent.
- The full SHA-1 hash is never sent.
- Returned range data (hash suffixes and counts) is cached in memory per session by hash prefix to avoid redundant API calls. It is not written to disk and contains no password material.

What the API returns:

- Whether the password hash appears in the Pwned Passwords data set.
- How many times it appears.

What the API does not return:

- The specific breach name.
- The specific leaked database.
- The account or website where the password was used.

This is a deliberate privacy tradeoff. Getting exact breach names for a password would require a very different model and would risk exposing more sensitive information.

### Clipboard Safety

When a username or password is copied:

- The clipboard is populated only after user action.
- A timer clears the clipboard automatically.
- Timeout is configurable in settings.

Default clipboard timeout: 30 seconds.

### Auto-Lock

The app tracks local keyboard and mouse activity.

When the inactivity timeout is reached:

- The vault locks.
- The in-memory vault reference is cleared.
- The master password reference is cleared.
- The clipboard is cleared.
- The unlock screen is shown again.

Default auto-lock timeout: 5 minutes.

### Backup And Import

Encrypted backup:

- Exports an encrypted `.svlt` file.
- Uses the same authenticated encryption model as the main vault.
- Suitable for storing on an external drive or private backup location.

Encrypted import:

- Reads a `.svlt` file.
- Requires the master password.
- Can replace the current vault after confirmation.

### CSV Export

CSV export is intentionally treated as dangerous.

Before CSV export:

- The app warns that CSV is plain text.
- The user must confirm.
- The user must re-enter the master password.

CSV files should be deleted as soon as they are no longer needed.

### CSV Import

SecureVault can import common password-manager CSV exports.

Supported header styles include generic and common fields such as:

- `name`
- `title`
- `username`
- `email`
- `password`
- `url`
- `website`
- `notes`
- `tags`
- `folder`
- `group`

CSV import is treated as sensitive because the source file is plain text. The app warns before import and saves imported credentials into the encrypted vault immediately after import.

### Master Password Change

The settings screen includes a master-password change workflow.

It requires:

- Current master password confirmation.
- New master password.
- New master password confirmation.

After a successful change, the vault is immediately re-encrypted with the new master password.

### Recovery Sheet

The recovery sheet export creates a text file with non-secret recovery guidance.

It includes:

- Vault file path.
- Vault file SHA-256 hash.
- Recovery instructions.

It intentionally does not include:

- Master password.
- Credential passwords.
- Encryption keys.
- Recovery secrets.

### System Tray And Locking

The app can minimize to the Windows system tray and lock when minimized or when the system suspends.

Related settings:

- Lock on minimize or system suspend.
- Minimize to system tray.

Tray actions:

- Show.
- Lock.
- Exit.

## Security Model

SecureVault protects data at rest. The primary asset is the local vault file.

### Storage Location

Default vault path:

```text
%AppData%\SecureVault\vault.svlt
```

The vault file is encrypted JSON. It contains encryption metadata and ciphertext, not plaintext credential data.

### Encryption

SecureVault uses:

- AES-GCM for authenticated encryption.
- 256-bit encryption keys.
- 96-bit AES-GCM nonces.
- 128-bit authentication tags.
- Additional authenticated data to bind the envelope format.

AES-GCM provides:

- Confidentiality.
- Integrity.
- Tamper detection.

If the ciphertext, tag, nonce, salt, or metadata are modified incorrectly, decryption fails.

### Key Derivation

SecureVault derives encryption keys from the master password using:

- PBKDF2-HMAC-SHA256.
- Random 32-byte salt.
- 310,000 iterations.
- 256-bit derived key.

PBKDF2 is the active KDF because it is available in the .NET base class library and avoids adding unaudited third-party dependencies.

The codebase includes a KDF provider abstraction and a guarded Argon2id provider slot. Argon2id is not enabled by default because the .NET base class library does not ship Argon2id; enabling it should happen only after selecting and reviewing an audited third-party implementation.

The settings screen also includes PBKDF2 calibration. Calibration benchmarks the local machine and suggests an iteration count for future vault saves.

### Randomness

Random values are generated with:

```csharp
System.Security.Cryptography.RandomNumberGenerator
```

Random values include:

- Vault salts.
- AES-GCM nonces.
- Generated password characters.
- Passphrase word choices.

### What Is Stored In Plain Text

The encrypted vault envelope stores the following non-secret metadata in plain text:

- File format version.
- KDF name.
- PBKDF2 iteration count.
- Random salt.
- Cipher name.
- Random nonce.
- Authentication tag.
- Ciphertext.
- Created and updated timestamps.

Salts and nonces are not secrets. They must be unique/random, but they do not need to be hidden.

### What Is Never Intentionally Stored In Plain Text

SecureVault should never intentionally store or log:

- Master password.
- Derived encryption keys.
- Credential passwords.
- Secure note contents.
- Credential notes.
- Password history.

The exception is user-requested CSV export, which is clearly warned as plain text and requires re-authentication.

### In-Memory Limitations

When the vault is unlocked, decrypted data exists in process memory so the app can display and edit it.

This means SecureVault does not protect against:

- Malware running as the same user.
- Memory scraping.
- A compromised operating system.
- Screen capture tools.
- Physical access to an unlocked session.

Auto-lock and clipboard clearing reduce exposure but cannot make an unlocked app invisible to a compromised machine.

## Threat Model

SecureVault is intended to protect against:

- Someone obtaining the vault file from disk.
- Accidental disclosure from normal local file browsing.
- Tampering with the encrypted vault file.
- Clipboard secrets lingering longer than necessary.
- Casual local access after inactivity.

SecureVault is not intended to protect against:

- A weak master password.
- A stolen unlocked computer.
- Malware or keyloggers.
- Malicious system administrators.
- Kernel-level compromise.
- Cloud sync providers that already captured a plaintext CSV export.

## Master Password Guidance

Choose a master password that is:

- Long.
- Unique.
- Not reused anywhere else.
- Memorable enough that you will not lose access.

Good examples are long passphrases with several unrelated words and extra variation.

Do not use:

- A reused account password.
- A short password.
- A password based on public personal information.
- Anything saved in the same vault.

There is no recovery flow. If the master password is forgotten, the vault cannot be decrypted.

## Keyboard Shortcuts

| Shortcut | Action |
| --- | --- |
| `Ctrl+L` | Lock vault |
| `Ctrl+N` | New credential |
| `Ctrl+G` | Open generator and regenerate |
| `Ctrl+F` | Focus vault search |
| `Ctrl+S` | Save the active credential, note, or settings view |
| `Ctrl+R` | Regenerate password |
| `Ctrl+T` | Copy current TOTP code |
| `Ctrl+D` | Delete the current credential or note |
| `Ctrl+I` | Import CSV |

## Build And Run

Requirements:

- Windows.
- .NET 10 SDK.
- Windows Desktop runtime, included with the installed SDK/runtime on this machine.

Build:

```powershell
dotnet build SecureVault.slnx
```

Run the desktop app:

```powershell
dotnet run --project SecureVault.App\SecureVault.App.csproj
```

Run tests:

```powershell
dotnet run --project SecureVault.Tests\SecureVault.Tests.csproj
dotnet test SecureVault.UnitTests\SecureVault.UnitTests.csproj
```

## Project Structure

```text
SecureVault.slnx
README.md
SecureVault.Core/
  Models.cs
  PasswordGenerator.cs
  CryptoService.cs
  VaultService.cs
  Infrastructure.cs
  KeyDerivation.cs
  CsvCredentialImporter.cs
  VaultHealthAnalyzer.cs
  Validation.cs
SecureVault.App/
  App.xaml
  App.xaml.cs
  MainWindow.xaml
  MainWindow.xaml.cs
  MainViewModel.cs
  AppServices.cs
  Assets/app-icon.svg
  Properties/PublishProfiles/FolderProfile.pubxml
SecureVault.Tests/
  Program.cs
SecureVault.UnitTests/
  CoreTests.cs
packaging/
  RELEASE_CHECKLIST.md
LICENSE
```

## Architecture

### SecureVault.Core

Core contains the business and security logic.

Responsibilities:

- Domain models.
- Password generation.
- Passphrase generation.
- Password strength analysis.
- Credential validation.
- Vault health analysis.
- Encryption and decryption.
- Vault file persistence.
- Encrypted backup/import.
- Schema migration.
- Non-secret app preferences.
- CSV credential import.
- KDF calibration and provider abstractions.

The core project has no WPF dependency.

### SecureVault.App

The app project contains the WPF desktop experience.

Responsibilities:

- Onboarding and unlock screen.
- Dashboard.
- Credential editor.
- Generator UI.
- Health UI.
- Secure notes UI.
- Settings UI.
- Clipboard clearing.
- Auto-lock tracking.
- System tray behavior.
- CSV import/export workflows.
- Master password rotation.
- User-friendly error messages.

The current UI intentionally keeps dependencies low. Mutable screen/session state is kept in `MainViewModel`, while WPF event handlers coordinate the visual controls.

### SecureVault.Tests

The `SecureVault.Tests` project is a lightweight console runner.

`SecureVault.UnitTests` is a formal xUnit test project.

Covered behavior:

- Password generator length and character-class guarantees.
- Passphrase generation.
- Encryption/decryption round trip.
- Wrong master password rejection.
- Health checks for weak, reused, and old passwords.
- Credential validation.
- Vault persistence through a temporary encrypted file.
- Vault migration defaults.
- CSV import mapping.

## Data Model

### Vault

The vault contains:

- Version.
- Credential list.
- Secure note list.
- Settings.
- Created timestamp.
- Updated timestamp.

### CredentialEntry

Each credential contains:

- ID.
- Title.
- Username.
- Password.
- URL.
- Notes.
- Tags.
- Favorite flag.
- Created timestamp.
- Updated timestamp.
- Last-used timestamp.
- Password history.

### SecureNote

Each note contains:

- ID.
- Title.
- Body.
- Favorite flag.
- Created timestamp.
- Updated timestamp.

### VaultSettings

Settings contain:

- Theme.
- Auto-lock timeout.
- Clipboard clear timeout.
- Old password threshold.
- Breach-check preference.
- PBKDF2 iteration count.
- Lock-on-minimize preference.
- Minimize-to-tray preference.

### AppPreferences

Non-secret app preferences are stored outside the encrypted vault.

They can include:

- Last theme.
- Last selected tab.
- Window size.

These preferences do not contain passwords, notes, credentials, or keys.

## Vault File Format

The encrypted vault file is a JSON envelope with this logical shape:

```json
{
  "version": 1,
  "vaultSchemaVersion": 2,
  "appVersion": "1.0.0",
  "backupId": "hex-guid",
  "kdf": "PBKDF2-HMAC-SHA256",
  "iterations": 310000,
  "salt": "base64",
  "cipher": "AES-256-GCM",
  "nonce": "base64",
  "tag": "base64",
  "ciphertext": "base64",
  "ciphertextSha256": "hex",
  "createdAt": "timestamp",
  "updatedAt": "timestamp"
}
```

The decrypted vault JSON is never written directly to disk by normal app operations.

## Error Handling

The app attempts to show friendly errors for common cases:

- Wrong master password.
- Missing vault file.
- Invalid credential URL.
- File permission errors.
- Invalid settings values.

Security-sensitive errors are kept general where possible, especially around decryption failures.

## Design Principles

SecureVault follows a few product and engineering principles:

- Prefer local-first behavior.
- Avoid cloud assumptions.
- Keep secrets encrypted at rest.
- Use platform cryptography.
- Keep the UI calm and direct.
- Make dangerous actions explicit.
- Keep core logic separate from presentation.
- Add dependencies only when they clearly improve safety or maintainability.

## Current Limitations

- No master-password recovery.
- No cloud sync.
- No browser extension.
- No mobile app.
- Windows Hello convenience unlock is scaffolded but not enabled because a production implementation needs reviewed key wrapping and release signing.
- No automatic remote favicon fetching; the app uses a privacy-preserving local domain placeholder.
- No breach-source attribution for passwords because the privacy-preserving API returns prevalence counts, not database names.
- Release packaging currently uses a folder publish profile, not a full MSIX/WiX installer.
- No accessibility audit yet.
- No localization yet.
- Schema migration covers up to v2; adding new settings in the future requires a new migration step in `VaultMigrationService`.

## Privacy

SecureVault is local-only in this build.

It does not include:

- Telemetry.
- Analytics.
- Cloud login.
- Remote sync.
- Advertising.
- Automatic network calls.

When breach checks are enabled, SecureVault performs explicit user-triggered requests to the HIBP Pwned Passwords range API. No email addresses, usernames, URLs, or full passwords are sent.

## Backup Advice

Recommended backup strategy:

- Export encrypted `.svlt` backups regularly.
- Store backups in at least two private locations.
- Never rely on CSV as a backup.
- Keep your master password memorable and protected.
- Test restore occasionally with a non-critical backup.

If using cloud storage for encrypted backups, remember that the master password is the real protection.

## CSV Export Warning

CSV export is for migration and emergency interoperability only.

CSV exposes:

- Titles.
- Usernames.
- Passwords.
- URLs.
- Notes.
- Tags.

Only export CSV when:

- You are on a trusted machine.
- You understand the file is plain text.
- You know exactly where the file is saved.
- You can securely delete it afterward.

## Developer Notes

Useful commands:

```powershell
dotnet build SecureVault.slnx
dotnet run --project SecureVault.App\SecureVault.App.csproj
dotnet run --project SecureVault.Tests\SecureVault.Tests.csproj
```

Clean generated build output:

```powershell
dotnet clean SecureVault.slnx
```

The project currently uses the newer `.slnx` solution format created by the installed .NET SDK.

## Testing Strategy

Current tests focus on the parts most likely to create security or data-loss bugs:

- Random password generation.
- Cryptographic round trips.
- Authentication failure behavior.
- Health analysis.
- Input validation.
- Vault save/load using a temporary encrypted file path.
- Schema migration defaults.
- CSV import mapping.
- Breach range parsing.

Recommended next tests:

- Backup/import round trip.
- Password history preservation.
- Settings validation.
- CSV escaping.
- Auto-lock timer behavior behind a testable clock abstraction.
- Clipboard clearing behind a testable clipboard abstraction.

## Implemented Roadmap Items

Engineering improvements added:

- Vault storage interface and file-backed implementation.
- Clipboard and dialog service abstractions.
- Clock abstraction.
- View-model-backed screen/session state.
- Formal xUnit test project.
- Temporary-file vault persistence tests.
- Schema migration service.
- Non-secret app preferences file.
- CSV importer for common password-manager exports.
- Folder publish profile.
- Release/security checklist.
- MIT license.
- Vector app icon asset.

Security improvements added:

- PBKDF2 calibration workflow.
- KDF provider abstraction with guarded Argon2id slot.
- In-memory HIBP range response caching by SHA-1 prefix.
- Stronger CSV warning and secure deletion guidance.
- Ciphertext SHA-256 integrity metadata in the vault envelope.
- Master-password change and re-encryption workflow.
- Emergency recovery sheet that intentionally exports no secrets.
- Release security checklist.

UX improvements added:

- Richer onboarding copy.
- Current-session password generator history.
- Tag filter.
- Search result count.
- URL launch button.
- Duplicate merge suggestions in health output.
- Password age indicator in the credential editor.
- Privacy-preserving favicon placeholder.
- CSV import wizard.
- CSV export warning flow.
- More keyboard shortcuts.
- System tray show/lock/exit behavior.
- Lock on minimize or system suspend.

## Remaining Security-Sensitive Work

Some roadmap items require external trust material or platform-specific design before they should be considered complete:

- Real Argon2id encryption must use a selected, audited, reviewed package.
- Windows Hello convenience unlock needs reviewed local key wrapping and careful recovery behavior.
- Signed release builds require a real code-signing certificate.
- A full installer should be built with MSIX, WiX, or a similar installer system and then signed.
- Clipboard and dialog abstractions can be pushed further for UI-level automated tests.

## Assumptions

- The app is for Windows desktop.
- The app is single-user.
- The vault is local-only.
- The user owns responsibility for backups.
- The user can remember the master password.
- The installed .NET SDK is available for build and run commands.

## Non-Goals For This Build

This build intentionally does not include:

- Cloud synchronization.
- Shared vaults.
- Team administration.
- Browser autofill.
- Mobile sync.
- Server accounts.
- Remote recovery.
- Analytics.

Those features can be valuable, but they change the security model significantly.

## License

SecureVault now includes an MIT license in `LICENSE`.

## Short Version

SecureVault is a local encrypted password manager with a real WPF UI, strong password generation, AES-GCM encrypted vault storage, automatic locking, clipboard clearing, health checks, secure notes, backups, CSV import/export, breach checks, schema migration, xUnit tests, release scaffolding, and a documented security model.
