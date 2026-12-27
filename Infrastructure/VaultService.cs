using PasswordVault.Core.Models;

namespace PasswordVault.Infrastructure;

public sealed class VaultService : IVaultService, ITransientDraftProtection
{
    private readonly IVaultStorage _storage;
    private readonly IVaultSession _session;
    private readonly IClipboardService _clipboard;
    private readonly IBiometricKeyService? _biometric;
    private readonly SemaphoreSlim _authentication = new(1, 1);
    private readonly SemaphoreSlim _writes = new(1, 1);
    private const string FailuresKey = "vault.failedAttempts";
    private readonly TimeProvider _clock;
    private long _delayStarted;
    private TimeSpan _delay;
    internal Func<Task>? BeforeMutationStorage { get; set; }
    public VaultService(IVaultStorage storage, IVaultSession session, IClipboardService clipboard) : this(storage, session, clipboard, TimeProvider.System) { }
    public VaultService(IVaultStorage storage, IVaultSession session, IClipboardService clipboard, IBiometricKeyService biometric) : this(storage, session, clipboard, TimeProvider.System) { _biometric = biometric; }
    internal VaultService(IVaultStorage storage, IVaultSession session, IClipboardService clipboard, TimeProvider clock)
    {
        _storage = storage; _session = session; _clipboard = clipboard; _clock = clock;
        session.Locked += (_, _) => storage.Lock();
        // A fresh process (including after reboot) conservatively restarts the bounded delay.
        StartDelay(Math.Clamp(Preferences.Default.Get(FailuresKey, 0), 0, 9));
    }
    private static int DelaySeconds(int failures) => failures switch { < 5 => 0, 5 => 30, 6 => 60, 7 => 120, 8 => 240, _ => 300 };
    private void StartDelay(int failures) { _delayStarted = _clock.GetTimestamp(); _delay = TimeSpan.FromSeconds(DelaySeconds(failures)); }
    public bool HasVault => _storage.Exists();
    public byte[] ProtectDraft(byte[] plaintext, long generation) => TransformDraft(plaintext, generation, true);
    public byte[] UnprotectDraft(byte[] protectedDraft, long generation) => TransformDraft(protectedDraft, generation, false);
    private byte[] TransformDraft(byte[] bytes, long generation, bool protect)
    {
        if (_storage is not HybridVaultStorage storage) throw new InvalidOperationException("Temporary drafts are unavailable.");
        byte[]? result = null;
        if (!_session.TryAccess(generation, _ => result = storage.TransformDraft(bytes, protect))) throw new InvalidOperationException("Vault session has changed.");
        return result!;
    }
    public bool BiometricAvailable => _biometric?.IsAvailable == true;
    public bool BiometricConfigured => _storage is HybridVaultStorage storage && storage.BiometricConfigured();
    public async Task<bool> UnlockBiometricAsync(CancellationToken ct = default)
    {
        if (_biometric is null || !BiometricAvailable || _storage is not HybridVaultStorage storage) return false;
        var sessionGeneration = _session.Generation; var storageGeneration = storage.Generation;
        using var invalidated = CancellationTokenSource.CreateLinkedTokenSource(ct);
        using var cancellationFence = ct.Register(() => _session.TryLock(sessionGeneration));
        EventHandler onLock = (_, _) => { try { invalidated.Cancel(); } catch (ObjectDisposedException) { } }; _session.Locked += onLock;
        try { return await UnlockBiometricCoreAsync(storage, _biometric, sessionGeneration, storageGeneration, invalidated.Token); }
        finally { _session.Locked -= onLock; }
    }
    private async Task<bool> UnlockBiometricCoreAsync(HybridVaultStorage storage, IBiometricKeyService biometric, long sessionGeneration, long storageGeneration, CancellationToken ct)
    {
        await _authentication.WaitAsync(ct);
        try
        {
            if (_session.IsUnlocked || _session.Generation != sessionGeneration || _clock.GetElapsedTime(_delayStarted) < _delay) return false;
            try
            {
                var document = await storage.UnlockBiometricAsync(biometric, storageGeneration, ct);
                if (!_session.TryStart(document, sessionGeneration)) { document.Credentials.ForEach(c => { c.Password = ""; c.Notes = null; }); return false; }
                return true;
            }
            catch (OperationCanceledException) { return false; }
            catch (VaultAccessException) { return false; }
            catch (Exception) { return false; }
        }
        finally { _authentication.Release(); }
    }
    public async Task<bool> SetBiometricAsync(string password, bool enabled, CancellationToken ct = default)
    {
        if (_biometric is null || (enabled && !BiometricAvailable) || _storage is not HybridVaultStorage storage) return false;
        var sessionGeneration = _session.Generation; var storageGeneration = storage.Generation;
        using var invalidated = CancellationTokenSource.CreateLinkedTokenSource(ct);
        EventHandler onLock = (_, _) => { try { invalidated.Cancel(); } catch (ObjectDisposedException) { } }; _session.Locked += onLock;
        try { return await SetBiometricCoreAsync(password, enabled, storage, _biometric, sessionGeneration, storageGeneration, invalidated.Token); }
        finally { _session.Locked -= onLock; }
    }
    private async Task<bool> SetBiometricCoreAsync(string password, bool enabled, HybridVaultStorage storage, IBiometricKeyService biometric, long sessionGeneration, long storageGeneration, CancellationToken ct)
    {
        await _authentication.WaitAsync(ct);
        try
        {
            if (!_session.IsUnlocked || _session.Generation != sessionGeneration || _clock.GetElapsedTime(_delayStarted) < _delay) return false;
            await _writes.WaitAsync(ct);
            try
            {
                if (!_session.IsUnlocked || _session.Generation != sessionGeneration) return false;
                var failures = Math.Min(Math.Clamp(Preferences.Default.Get(FailuresKey, 0), 0, 9) + 1, 9); Preferences.Default.Set(FailuresKey, failures);
                try { await storage.SetBiometricAsync(password, biometric, enabled, storageGeneration, ct); Preferences.Default.Remove(FailuresKey); _delay = TimeSpan.Zero; return _session.IsUnlocked && _session.Generation == sessionGeneration; }
                catch (VaultCommitUncertainException) { _session.TryLock(sessionGeneration); throw; }
                catch (VaultAccessException) { StartDelay(failures); return false; }
                catch (OperationCanceledException) { StartDelay(failures); return false; }
                catch (Exception) { StartDelay(failures); return false; }
            }
            finally { _writes.Release(); }
        }
        finally { _authentication.Release(); }
    }
    public Task CreateAsync(string masterPassword, CancellationToken ct = default) => CreateInternalAsync(masterPassword, ct);
    private async Task CreateInternalAsync(string password, CancellationToken ct)
    {
        var generation = _session.Generation; var hybrid = _storage as HybridVaultStorage; var storageGeneration = hybrid?.Generation;
        if (_session.Generation != generation) throw new OperationCanceledException();
        var doc = new VaultDocument();
        if (hybrid is not null) await hybrid.CreateForGenerationAsync(password, doc, storageGeneration!.Value, ct); else await _storage.CreateAsync(password, doc, ct);
        if (!_session.TryStart(doc, generation)) throw new OperationCanceledException();
    }
    public async Task<bool> UnlockAsync(string password, CancellationToken ct = default)
    {
        await _authentication.WaitAsync(ct);
        try
        {
            if (_session.IsUnlocked) return false;
            if (_clock.GetElapsedTime(_delayStarted) < _delay) return false;
            var generation = _session.Generation;
            var hybrid = _storage as HybridVaultStorage;
            var storageGeneration = hybrid?.Generation;
            if (_session.Generation != generation) return false;
            var failures = Math.Min(Math.Clamp(Preferences.Default.Get(FailuresKey, 0), 0, 9) + 1, 9);
            // Persist before KDF so terminating an attempt is counted on restart.
            Preferences.Default.Set(FailuresKey, failures);
            try
            {
                var document = hybrid is not null ? await hybrid.UnlockForGenerationAsync(password, storageGeneration!.Value, ct) : await _storage.UnlockAsync(password, ct);
                if (!_session.TryStart(document, generation)) { document.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; }); if (!_session.IsUnlocked && Preferences.Default.Get(FailuresKey, 0) >= failures) StartDelay(failures); return false; }
                Preferences.Default.Remove(FailuresKey); _delay = TimeSpan.Zero;
                return true;
            }
            catch (VaultAccessException)
            {
                if (!_session.IsUnlocked && Preferences.Default.Get(FailuresKey, 0) >= failures) StartDelay(failures);
                return false;
            }
            catch { if (!_session.IsUnlocked && Preferences.Default.Get(FailuresKey, 0) >= failures) StartDelay(failures); throw; }
        }
        finally { _authentication.Release(); }
    }
    public Task SaveCredentialAsync(Credential credential, CancellationToken ct = default) => MutateAsync(doc =>
    {
        var existing = doc.Credentials.FindIndex(x => x.Id == credential.Id);
        if (credential.Id == Guid.Empty || !Enum.IsDefined(credential.Category) || string.IsNullOrWhiteSpace(credential.Password)) throw new ArgumentException("Invalid credential.");
        if (existing >= 0) { var edited = Clone(doc.Credentials[existing]); edited.Password = credential.Password; doc.Credentials[existing] = edited; }
        else
        {
            if (string.IsNullOrWhiteSpace(credential.Username)) throw new ArgumentException("Invalid credential.");
            doc.Credentials.Add(Clone(credential));
        }
    }, ct);
    public Task DeleteCredentialAsync(Guid id, CancellationToken ct = default) => MutateAsync(doc => doc.Credentials.RemoveAll(x => x.Id == id), ct);
    private async Task MutateAsync(Action<VaultDocument> mutation, CancellationToken ct)
    {
        var generation = _session.Generation;
        if (!_session.IsUnlocked) throw new InvalidOperationException("Vault is locked.");
        var hybrid = _storage as HybridVaultStorage;
        var storageGeneration = hybrid?.Generation;
        if (_session.Generation != generation) throw new InvalidOperationException("Vault session has changed.");
        await _writes.WaitAsync(ct);
        try
        {
            if (_session.Generation != generation) throw new InvalidOperationException("Vault session has changed.");
            var current = _session.Current ?? throw new InvalidOperationException("Vault is locked.");
            var candidate = new VaultDocument { Credentials = current.Credentials.Select(Clone).ToList(), Settings = current.Settings };
            var published = false;
            try
            {
                mutation(candidate);
                if (BeforeMutationStorage is not null) await BeforeMutationStorage();
                try { if (hybrid is not null) await hybrid.SaveForGenerationAsync(candidate, storageGeneration!.Value, ct); else await _storage.SaveAsync(candidate, ct); }
                catch (VaultCommitUncertainException) { _session.TryLock(generation); throw; }
                published = _session.TryReplace(candidate, generation);
                if (published) current.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
            }
            finally
            {
                if (!published) candidate.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
            }
        }
        finally { _writes.Release(); }
    }
    private static Credential Clone(Credential c) => new() { Id = c.Id, Title = c.Title, Category = c.Category, Username = c.Username, Password = c.Password, Location = c.Location, Notes = c.Notes };
    public Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken ct = default) => _storage.ChangeMasterPasswordAsync(currentPassword, newPassword, ct);
    public void Lock() { _session.Lock(); }
}
