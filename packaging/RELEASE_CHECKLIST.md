# SecureVault Release Checklist

Use this checklist before publishing a new SecureVault release.

SecureVault is currently packaged as a self-contained single-file Windows executable. The release build is intended for Windows x64 and does not require the target machine to have the .NET runtime installed.

## Requirements

Before creating a release, make sure the build machine has:

* Windows 10/11
* .NET 10 SDK
* Visual Studio 2022 or VS Code with C# Dev Kit
* Git
* Windows SDK, required only for code signing with `signtool`

## Build

Clean the solution:

```powershell
dotnet clean SecureVault.slnx
```

Restore dependencies:

```powershell
dotnet restore SecureVault.slnx
```

Build the solution in Release mode:

```powershell
dotnet build SecureVault.slnx -c Release
```

Run unit tests:

```powershell
dotnet test SecureVault.UnitTests\SecureVault.UnitTests.csproj -c Release
```

Run the application locally:

```powershell
dotnet run --project SecureVault.App\SecureVault.App.csproj
```

## Publish

Create a self-contained single-file Windows x64 executable:

```powershell
dotnet publish SecureVault.App\SecureVault.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:PublishTrimmed=false -o .\publish-single
```

The final executable will be created here:

```text
.\publish-single\SecureVault.App.exe
```

## Full Release Command

This command cleans the solution, removes the previous publish output, restores dependencies, builds the solution, runs tests, and creates a new release executable:

```powershell
dotnet clean SecureVault.slnx; Remove-Item -Recurse -Force ".\publish-single" -ErrorAction SilentlyContinue; dotnet restore SecureVault.slnx; dotnet build SecureVault.slnx -c Release; dotnet test SecureVault.UnitTests\SecureVault.UnitTests.csproj -c Release; dotnet publish SecureVault.App\SecureVault.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -p:PublishTrimmed=false -o .\publish-single
```

## Release Validation

Before publishing the release, verify the generated executable manually.

* [ ] The application starts from `.\publish-single\SecureVault.App.exe`.
* [ ] A new vault can be created.
* [ ] An existing test vault can be unlocked.
* [ ] The vault can be locked and unlocked again.
* [ ] Password generation works.
* [ ] Password entries can be added, edited, deleted, and saved.
* [ ] Clipboard copy works.
* [ ] Clipboard auto-clear works.
* [ ] CSV export requires confirmation and re-authentication.
* [ ] CSV import works with a test file.
* [ ] Encrypted backup and import work with a test vault.
* [ ] Master-password change re-encrypts the vault.
* [ ] Smart-card unlock works if enabled.
* [ ] The app does not crash when started from a clean `%AppData%\SecureVault` folder.
* [ ] Minimize-to-tray hides the window correctly when both lock-on-minimize and minimize-to-tray are enabled simultaneously.
* [ ] Importing an encrypted backup with the wrong master password shows an error message and does not crash the app.
* [ ] HIBP vault breach scan completes without errors for a vault with multiple credentials.
* [ ] All file operations (backup export, backup import, CSV import, CSV export, recovery sheet) show a status message on failure rather than crashing.

## Security Checks

Before publishing, confirm that no sensitive or local test data is included.

* [ ] No real vault files are included.
* [ ] No test vaults are included.
* [ ] No exported CSV files are included.
* [ ] No screenshots containing secrets are included.
* [ ] No debug logs with sensitive information are included.
* [ ] No real passwords, master passwords, recovery data, or encryption keys are included.
* [ ] No local user-specific settings are included.
* [ ] `README.md` reflects the current encryption behavior.
* [ ] `README.md` reflects the current breach-check behavior.
* [ ] Breach checks send only the first 5 SHA-1 hex characters; no password or full hash is transmitted.
* [ ] HIBP range responses are cached in memory only and are not written to disk.
* [ ] Smart-card unlock does not store the master password in plain text.
* [ ] Argon2id has not been enabled without an audited dependency review.

## Signing

Official production releases should be signed with a real code-signing certificate.

Recommended signing flow:

```powershell
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a .\publish-single\SecureVault.App.exe
signtool verify /pa /v .\publish-single\SecureVault.App.exe
```

Do not publish unsigned binaries as official production releases.

## Installer

Current packaging is a self-contained single-file Windows executable.

A future installer can be built with MSIX, WiX, or another Windows installer pipeline.

Installer requirements:

* Install under `Program Files`.
* Do not overwrite `%AppData%\SecureVault\vault.svlt`.
* Preserve user preferences.
* Preserve smart-card settings.
* Register the application icon.
* Register a Start Menu shortcut.
* Sign both the installer and executable.

## GitHub Release

Before publishing a GitHub release:

* [ ] Create a fresh release build.
* [ ] Test the generated executable.
* [ ] Confirm the release package contains only required files.
* [ ] Attach only the final executable or release ZIP.
* [ ] Add release notes with changes, fixes, and known limitations.
* [ ] Do not upload local vaults, exports, logs, screenshots, or test secrets.

## Final Notes

This build is intended for Windows x64 only. It is not a cross-platform release.

The application stores vault data under:

```text
%AppData%\SecureVault
```

Release builds must never overwrite or delete existing user vault data.
