using PasswordVault.Core.Models;

namespace PasswordVault.Infrastructure;

public interface IVaultStorage
{
    bool Exists();
    Task CreateAsync(string masterPassword, VaultDocument document, CancellationToken cancellationToken = default);
    Task<VaultDocument> UnlockAsync(string masterPassword, CancellationToken cancellationToken = default);
    Task SaveAsync(VaultDocument document, CancellationToken cancellationToken = default);
    Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default);
    void Lock();
}

public interface IVaultService
{
    bool BiometricAvailable { get; }
    bool BiometricConfigured { get; }
    Task<bool> UnlockBiometricAsync(CancellationToken cancellationToken = default);
    Task<bool> SetBiometricAsync(string password, bool enabled, CancellationToken cancellationToken = default);
    bool HasVault { get; }
    Task CreateAsync(string masterPassword, CancellationToken cancellationToken = default);
    Task<bool> UnlockAsync(string masterPassword, CancellationToken cancellationToken = default);
    Task SaveCredentialAsync(Credential credential, CancellationToken cancellationToken = default);
    Task DeleteCredentialAsync(Guid id, CancellationToken cancellationToken = default);
    Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default);
    void Lock();
}

public interface IVaultSession
{
    VaultDocument? Current { get; }
    bool IsUnlocked { get; }
    void Start(VaultDocument document);
    long Generation { get; }
    bool TryStart(VaultDocument document, long generation);
    bool TryReplace(VaultDocument document, long generation);
    bool TryAccess(long generation, Action<VaultDocument> action);
    bool TryWhileLocked(long generation, Action action);
    bool TryLock(long generation);
    void Lock();
    void Touch();
    event EventHandler? Locked;
}

public interface IClipboardService
{
    Task CopyAsync(IVaultSession session, long generation, Guid id, bool password);
}

// Ephemeral draft bytes are available only while the authenticated session is active.
public interface ITransientDraftProtection
{
    byte[] ProtectDraft(byte[] plaintext, long generation);
    byte[] UnprotectDraft(byte[] protectedDraft, long generation);
}

public interface IBiometricKeyService
{
    bool IsAvailable { get; }
    // A failed wrap must remove any key created by that call, without deleting a pre-existing alias.
    Task<byte[]> WrapAsync(byte[] id, byte[] aad, byte[] root, CancellationToken ct);
    Task<byte[]> UnwrapAsync(byte[] id, byte[] aad, byte[] wrapped, CancellationToken ct);
    void DeleteKey(byte[] id);
}
