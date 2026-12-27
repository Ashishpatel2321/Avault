using System.Security.Cryptography;
using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using PasswordVault.ViewModels;
using Xunit;

public sealed class BiometricIntegrationTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "pv-bio-" + Guid.NewGuid().ToString("N"));
    private const string Password = "dummy master password";
    public BiometricIntegrationTests() { Directory.CreateDirectory(dir); FileSystem.AppDataDirectory = dir; Preferences.Default.Clear(); }
    public void Dispose() { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    private sealed class Clipboard : IClipboardService { public Task CopyAsync(IVaultSession s, long g, Guid id, bool p) => Task.CompletedTask; }
    private sealed class Biometric : IBiometricKeyService
    {
        private readonly Dictionary<string, byte[]> keys = new();
        public bool IsAvailable => true;
        public bool Fail { get; set; }
        public Func<Task>? BeforeUnwrap { get; set; }
        public Task<byte[]> WrapAsync(byte[] id, byte[] aad, byte[] root, CancellationToken ct)
        {
            if (Fail) throw new OperationCanceledException(); var key = RandomNumberGenerator.GetBytes(32); keys[Convert.ToHexString(id)] = key;
            var output = new byte[60]; RandomNumberGenerator.Fill(output.AsSpan(0, 12)); using var aes = new AesGcm(key, 16); aes.Encrypt(output.AsSpan(0, 12), root, output.AsSpan(12, 32), output.AsSpan(44, 16), aad); return Task.FromResult(output);
        }
        public async Task<byte[]> UnwrapAsync(byte[] id, byte[] aad, byte[] wrapped, CancellationToken ct)
        {
            if (BeforeUnwrap is not null) await BeforeUnwrap(); if (Fail) throw new OperationCanceledException();
            var root = new byte[32]; using var aes = new AesGcm(keys[Convert.ToHexString(id)], 16); aes.Decrypt(wrapped.AsSpan(0, 12), wrapped.AsSpan(12, 32), wrapped.AsSpan(44, 16), root, aad); return root;
        }
        public void DeleteKey(byte[] id) { if (keys.Remove(Convert.ToHexString(id), out var key)) CryptographicOperations.ZeroMemory(key); }
    }
    private VaultService Service(VaultSession s, Biometric b) => new(new HybridVaultStorage(), s, new Clipboard(), b);
    [Fact]
    public async Task Biometric_unlock_restores_background_draft_only_after_authentication()
    {
        var biometric = new Biometric(); var session = new VaultSession(); var clipboard = new Clipboard(); var background = new BackgroundDraftCoordinator();
        var service = new VaultService(new HybridVaultStorage(), session, clipboard, biometric); await service.CreateAsync(Password);
        Assert.True(await service.SetBiometricAsync(Password, true));
        var vm = new MainViewModel(service, session, clipboard, background); vm.AddCommand.Execute(); vm.Username = "dummy user"; vm.Secret = "dummy password";
        background.NotifyBackgrounding(); service.Lock(); MainThread.Drain();
        biometric.Fail = true; await vm.UnlockWithBiometricAsync(); Assert.True(vm.IsUnlock); Assert.Equal("", vm.Secret);
        biometric.Fail = false; await vm.UnlockWithBiometricAsync(); Assert.True(vm.IsAdd); Assert.Equal("dummy user", vm.Username); Assert.Equal("dummy password", vm.Secret);
        service.Lock(); MainThread.Drain();
    }
    [Fact]
    public async Task Enrollment_unlock_disable_and_password_fallback_preserve_vault()
    {
        var biometric = new Biometric(); var session = new VaultSession(); var service = Service(session, biometric); await service.CreateAsync(Password);
        await service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "secret" });
        Assert.True(await service.SetBiometricAsync(Password, true)); Assert.True(service.BiometricConfigured);
        await service.SaveCredentialAsync(new Credential { Title = "second", Username = "dummy", Location = "dummy", Password = "other" }); service.Lock();
        var passwordSession = new VaultSession(); var passwordService = Service(passwordSession, biometric); Assert.True(await passwordService.UnlockAsync(Password)); Assert.Contains(passwordSession.Current!.Credentials, c => c.Password == "secret"); passwordService.Lock();
        var bioSession = new VaultSession(); var bioService = Service(bioSession, biometric); Assert.True(await bioService.UnlockBiometricAsync()); Assert.Contains(bioSession.Current!.Credentials, c => c.Password == "secret");
        Assert.True(await bioService.SetBiometricAsync(Password, false)); Assert.False(bioService.BiometricConfigured); bioService.Lock();
        var final = new VaultSession(); Assert.True(await Service(final, biometric).UnlockAsync(Password)); Assert.Contains(final.Current!.Credentials, c => c.Password == "secret"); final.Lock();
    }
    [Fact]
    public async Task Failed_and_stale_biometrics_cannot_unlock_and_password_still_works()
    {
        var biometric = new Biometric(); var session = new VaultSession(); var service = Service(session, biometric); await service.CreateAsync(Password);
        biometric.Fail = true; Assert.False(await service.SetBiometricAsync(Password, true)); Assert.True(session.IsUnlocked); biometric.Fail = false;
        Assert.True(await service.SetBiometricAsync(Password, true)); service.Lock();
        biometric.Fail = true; Assert.False(await service.UnlockBiometricAsync()); Assert.False(session.IsUnlocked); biometric.Fail = false;
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        biometric.BeforeUnwrap = async () => { reached.SetResult(); await resume.Task; };
        var pending = service.UnlockBiometricAsync(); await reached.Task; service.Lock(); resume.SetResult(); Assert.False(await pending); Assert.False(session.IsUnlocked);
        var reachedCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resumeCancel = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        biometric.BeforeUnwrap = async () => { reachedCancel.SetResult(); await resumeCancel.Task; };
        using var cancelled = new CancellationTokenSource(); var cancelledUnlock = service.UnlockBiometricAsync(cancelled.Token);
        await reachedCancel.Task; cancelled.Cancel(); resumeCancel.SetResult(); Assert.False(await cancelledUnlock); Assert.False(session.IsUnlocked);
        biometric.BeforeUnwrap = null; Assert.True(await service.UnlockAsync(Password)); service.Lock();
    }
    [Fact]
    public async Task Interrupted_enrollment_reopens_with_master_password()
    {
        var biometric = new Biometric(); var session = new VaultSession(); var storage = new HybridVaultStorage(); var service = new VaultService(storage, session, new Clipboard(), biometric);
        await service.CreateAsync(Password); await service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "secret" });
        storage.AfterSaveCommit = () => Task.FromException(new IOException("simulated interruption"));
        await Assert.ThrowsAsync<VaultCommitUncertainException>(() => service.SetBiometricAsync(Password, true)); Assert.False(session.IsUnlocked);
        storage.AfterSaveCommit = null; var reopened = new VaultSession(); Assert.True(await Service(reopened, biometric).UnlockAsync(Password)); Assert.Equal("secret", Assert.Single(reopened.Current!.Credentials).Password); reopened.Lock();
    }
    [Fact]
    public async Task Tampered_biometric_envelope_is_rejected()
    {
        var biometric = new Biometric(); var session = new VaultSession(); var service = Service(session, biometric); await service.CreateAsync(Password); Assert.True(await service.SetBiometricAsync(Password, true)); service.Lock();
        var path = Path.Combine(dir, "vault.pvlt"); var before = await File.ReadAllBytesAsync(path); var damaged = before.ToArray(); damaged[145] ^= 1; await File.WriteAllBytesAsync(path, damaged);
        Assert.False(await service.UnlockBiometricAsync()); Assert.False(session.IsUnlocked); Assert.False(await service.UnlockAsync(Password)); Assert.Equal(damaged, await File.ReadAllBytesAsync(path));
    }
}
