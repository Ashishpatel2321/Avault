# Avault

[![CI](https://github.com/Ashishpatel2321/Avault/actions/workflows/ci.yml/badge.svg)](https://github.com/Ashishpatel2321/Avault/actions/workflows/ci.yml)

Avault is a personal, offline password vault for Android, built with **C#** and **.NET 11 MAUI**. It keeps credentials strictly on the device and is designed around a master password, authenticated local encrypted storage, and optional strong-biometric unlock.

> **Security status:** This is a portfolio project that has **not** received an independent security audit. Device and release verification are incomplete. Do not rely on it for real credentials without an independent review and your own risk assessment.

## Features

- Create a password-protected vault and manage credentials across seven categories.
- Search by category, user ID, or stored service; filter and sort the dashboard.
- Reveal and copy fields explicitly; edit passwords and confirm deletions.
- Unlock using a master password or, where supported and enrolled, a strong biometric protected by Android Keystore.
- Lock on background, manually, or after two minutes of foreground inactivity.
- Resume an unfinished Add form after background lock and successful reauthentication while the process remains alive.
- Operate offline: the Android manifest removes Internet and network-state permissions.

Notes appear on dashboard cards. Android controls the lifetime of copied clipboard content. There is no account, cloud sync, export, recovery key, or master-password reset. Losing access to the device or usable authentication can mean permanent loss of the vault.

## Architecture

The app uses .NET MAUI XAML and MVVM. Domain contracts and models are separated from the UI, while infrastructure handles sessions, authenticated encrypted storage, migration, and Android platform adapters.

```mermaid
flowchart TB
    UI["MAUI Pages + MainViewModel<br/>(XAML / MVVM)"] --> SVC["VaultService + VaultSession<br/>(Serialization, Locking, Generation Fences)"]
    SVC --> DRAFT["BackgroundDraftCoordinator<br/>(Encrypted In-Memory Draft)"]
    SVC --> STORE["HybridVaultStorage<br/>(No-Backup Storage & Migration)"]
    STORE --> V2["VaultV2Codec<br/>(Argon2id + HKDF-SHA256 + AES-GCM)"]
    STORE --> LEG["EncryptedVaultStorage<br/>(Legacy Format Support)"]
    SVC --> BIO["AndroidBiometricKeyService<br/>(BiometricPrompt + Keystore Cipher)"]
    UI --> CLIP["SensitiveClipboardService<br/>(Android Sensitive Clip)"]
```

The vault format uses **Argon2id**, **AES-GCM**, and **HKDF-SHA256**; biometric operations use a Keystore-backed cipher. This description is not a security certification. See [Architecture and security](docs/ARCHITECTURE.md) for design boundaries and limitations.

## Build and test

Requirements: Android SDK, JDK 21, .NET SDK **11.0.101**, and the matching `maui-android` workload. The SDK version is pinned in `global.json`. Android 13 (API 33) or later is required on the device.

```powershell
dotnet restore .\PasswordVault.csproj --locked-mode
dotnet restore .\Tests\PasswordVault.Tests\PasswordVault.Tests.csproj --locked-mode
dotnet test .\Tests\PasswordVault.Tests\PasswordVault.Tests.csproj --no-restore
dotnet build .\PasswordVault.csproj -f net11.0-android -c Debug --no-restore -p:JavaSdkDirectory="<path-to-jdk-21>"
```

Use dummy credentials for development. Android builds and desktop tests cover different layers; desktop platform doubles do not validate a physical device or Android Keystore. A release APK must be signed using your own protected signing key. Never commit signing keys, passwords, actual vault files, or production APKs.

## Project structure

| Path | Purpose |
| --- | --- |
| `Core/` | Domain models and service contracts |
| `ViewModels/` and root XAML pages | Presentation, navigation, and UI state |
| `Infrastructure/` | Vault orchestration, session, storage, and migration |
| `Platforms/Android/` | Biometrics, clipboard, manifest, and lifecycle integration |
| `Tests/PasswordVault.Tests/` | Desktop automated xUnit suite (126 passing tests using temporary data and platform doubles) |
| `docs/` | Architecture, security boundaries, and development notes |

## Planned / Remaining Validation *(Not Yet Implemented)*

- Full physical-device acceptance testing across Android 13+ hardware builds.
- Production-signed in-place upgrade verification.
- Independent third-party security review before any real-world credential use.
- Screenshot/demo gallery once physical-device verification is complete.

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md) for reporting guidelines and contribution setup.
