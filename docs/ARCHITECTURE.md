# Architecture and security boundaries

Avault is an Android-only, single-process .NET MAUI application. It has no service or account backend. The UI accesses a vault service and session through interfaces; the infrastructure layer supplies the storage, authentication orchestration, and Android adapters.

## Components

- **Presentation:** XAML pages and `MainViewModel` present setup, unlock, search, filtering, and credential management. Dashboard summaries omit passwords; note previews are displayed and are not searched.
- **Domain:** `Core/Models` contains credentials and vault documents; `Core/Interfaces` defines the service and platform contracts.
- **Session and orchestration:** `VaultService` serializes sensitive operations and uses session and storage generation checks. `VaultSession` coordinates locking, access, and inactivity.
- **Storage:** `HybridVaultStorage` dispatches existing formats, handles migration and recovery, and uses Android's no-backup storage. `VaultV2Codec` implements the current authenticated container; `EncryptedVaultStorage` supports the legacy format.
- **Android adapters:** `AndroidBiometricKeyService` uses a strong-biometric `BiometricPrompt` with an Android Keystore cipher. `SensitiveClipboardService` publishes sensitive clips. The manifest excludes network access and Android backup/transfer where configured.

## Data and authentication

The master password derives a wrapping key with Argon2id. A random root key protects encrypted vault data, with HKDF-SHA256 deriving snapshot keys and AES-GCM providing authenticated encryption. Optional biometric unlock uses a separate Android Keystore key that requires per-use strong biometric authentication. The master password remains the fallback; a device PIN or pattern is not an independent app unlock method.

The app locks when backgrounded, on manual lock, and after two minutes of foreground inactivity. A pending Add form can be encrypted in memory before background lock and restored only after successful reauthentication. The draft is not a saved credential and is lost if the process ends. Save and recovery operations use generation fences and authenticated encrypted staging; physical power-loss behavior remains a device-validation concern.

## Limits and remaining validation

- This project has **not** had an independent security audit. Do not treat a passing test suite or source inspection as proof of security.
- Device behavior depends on Android, hardware, and OS builds. Full device acceptance and a production-signed in-place update test remain outstanding.
- Managed strings, input controls, and operating-system components can retain sensitive data beyond the app's best-effort clearing. Clipboard expiration is controlled by Android.
- A valid older vault can be rolled back; local authenticated encryption does not provide a trusted monotonic version history.
- No password recovery, cloud backup, user export, or sync is provided. Losing the device or authentication can permanently lose access.
- Review and test any format, migration, key-management, or authentication changes independently before using them with valuable data.

## Verification

The desktop test project uses dummy credentials, temporary storage, and Android platform doubles to exercise authentication, encrypted storage, migration, session races, CRUD, biometric orchestration, and background drafts. It cannot prove hardware-backed keystore properties or Android lifecycle, filesystem, clipboard, and backup behavior. Physical-device checks and an independent security review are separate release gates.
