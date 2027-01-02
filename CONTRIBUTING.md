# Contributing to Avault

Contributions, bug reports, and security/code-review feedback are welcome.

## Setup

1. Install .NET SDK pinned in `global.json` (`11.0.101`).
2. Restore and run the desktop test suite (no Android SDK required for desktop tests):
   ```powershell
   dotnet restore .\Tests\PasswordVault.Tests\PasswordVault.Tests.csproj --locked-mode
   dotnet test .\Tests\PasswordVault.Tests\PasswordVault.Tests.csproj --no-restore
   ```
3. For Android builds, install JDK 21, the Android SDK, and the matching `maui-android` workload.

## Guidelines

- Always use dummy credentials for development and tests.
- Never commit signing keys, real vault files, passwords, or production APKs.
- Keep `packages.lock.json` updated when changing dependencies and avoid breaking `--locked-mode` restores.
- Note that cryptographic, migration, or biometric changes require careful review and matching tests in `Tests/PasswordVault.Tests/`.
