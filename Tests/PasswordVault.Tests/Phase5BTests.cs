using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using Xunit;

public sealed class Phase5BTests : IDisposable
{
    private readonly string dir = Path.Combine(Path.GetTempPath(), "pv-5b-" + Guid.NewGuid().ToString("N"));
    private const string Password = "dummy migration password";
    private string Old => Path.Combine(dir, "old", "vault.pvlt");
    private string Target => Path.Combine(dir, "no-backup", "vault.pvlt");
    public Phase5BTests() { Directory.CreateDirectory(Path.GetDirectoryName(Old)!); Preferences.Default.Clear(); }
    public void Dispose() { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    private sealed class Clipboard : IClipboardService { public Task CopyAsync(IVaultSession s, long g, Guid id, bool p) => Task.CompletedTask; }
    private VaultService Service(VaultSession s, HybridVaultStorage? storage = null) => new(storage ?? new HybridVaultStorage(Old, Target), s, new Clipboard());
    private static VaultDocument Document() => new() { Settings = new VaultSettings { Theme = "dummy theme", BiometricEnabled = false }, Credentials = [new Credential { Title = "dummy", Username = "user", Location = "dummy.invalid", Password = "dummy secret" }] };

    [Fact]
    public async Task Authenticated_reopen_discards_only_known_precommit_save_stage()
    {
        var session = new VaultSession(); var service = Service(session); await service.CreateAsync(Password); await service.SaveCredentialAsync(Document().Credentials[0]); service.Lock();
        var stage = Target + ".save.stage"; await File.WriteAllBytesAsync(stage, [1, 2, 3]); var committed = await File.ReadAllBytesAsync(Target); var backup = Target + ".backup"; await File.WriteAllBytesAsync(backup, committed[..32]);
        Assert.False(await Service(new VaultSession()).UnlockAsync("wrong dummy")); Assert.True(File.Exists(stage)); Assert.True(File.Exists(backup)); Assert.Equal(committed, await File.ReadAllBytesAsync(Target));
        var reopened = new VaultSession(); Assert.True(await Service(reopened).UnlockAsync(Password)); Assert.Equal("dummy secret", Assert.Single(reopened.Current!.Credentials).Password); Assert.False(File.Exists(stage)); Assert.False(File.Exists(backup)); reopened.Lock();
    }

    [Fact]
    public async Task Authenticated_migration_stage_matching_source_is_reconciled()
    {
        var document = Document(); var legacy = new EncryptedVaultStorage(Old); await legacy.CreateAsync(Password, document); legacy.Lock();
        Directory.CreateDirectory(Path.GetDirectoryName(Target)!); var stage = Path.Combine(Path.GetDirectoryName(Target)!, ".vault-v2-dummy.stage");
        await File.WriteAllBytesAsync(stage, await VaultV2Codec.CreateAsync(Password, document));
        Assert.False(await Service(new VaultSession()).UnlockAsync("wrong dummy")); Assert.True(File.Exists(stage)); Assert.True(File.Exists(Old));
        var session = new VaultSession(); Assert.True(await Service(session).UnlockAsync(Password)); Assert.False(File.Exists(stage)); Assert.Equal("dummy secret", Assert.Single(session.Current!.Credentials).Password); session.Lock();
    }

    [Fact]
    public async Task Interrupted_committed_save_authenticates_and_recovers_backup()
    {
        var storage = new HybridVaultStorage(Old, Target); var session = new VaultSession(); var service = Service(session, storage); await service.CreateAsync(Password); await service.SaveCredentialAsync(Document().Credentials[0]);
        storage.AfterSaveCommit = () => Task.FromException(new IOException("injected after commit"));
        await Assert.ThrowsAsync<VaultCommitUncertainException>(() => service.SaveCredentialAsync(new Credential { Title = "next", Username = "dummy", Location = "dummy", Password = "next secret" }));
        Assert.False(session.IsUnlocked); Assert.True(File.Exists(Target + ".backup"));
        var fresh = new VaultSession(); Assert.True(await Service(fresh).UnlockAsync(Password)); Assert.Equal(2, fresh.Current!.Credentials.Count); Assert.False(File.Exists(Target + ".backup")); fresh.Lock();
    }

    [Fact]
    public async Task Inaccessible_storage_is_not_treated_as_missing()
    {
        var storage = new HybridVaultStorage(Old, Target) { BeforePathProbe = _ => throw new UnauthorizedAccessException("injected denial") };
        var service = Service(new VaultSession(), storage);
        Assert.Throws<UnauthorizedAccessException>(() => service.HasVault);
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => service.CreateAsync(Password));
        Assert.False(File.Exists(Target)); Assert.False(File.Exists(Old));
    }

    [Fact]
    public async Task Orphaned_stage_fails_closed_and_is_preserved()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Target)!);
        var orphan = Target + ".orphan.new"; await File.WriteAllBytesAsync(orphan, [1, 2, 3]);
        var session = new VaultSession(); var service = Service(session);
        Assert.True(service.HasVault); Assert.False(await service.UnlockAsync(Password)); Assert.False(session.IsUnlocked);
        Assert.Equal(new byte[] { 1, 2, 3 }, await File.ReadAllBytesAsync(orphan)); Assert.False(File.Exists(Target));
    }

    [Fact]
    public async Task Legacy_authentication_migrates_and_preserves_records_and_settings()
    {
        var legacy = new EncryptedVaultStorage(Old); var document = Document(); await legacy.CreateAsync(Password, document); legacy.Lock(); var before = await File.ReadAllBytesAsync(Old);
        var denied = new VaultSession(); Assert.False(await Service(denied).UnlockAsync("wrong dummy")); Assert.Equal(before, await File.ReadAllBytesAsync(Old)); Assert.False(File.Exists(Target));
        var session = new VaultSession(); var service = Service(session); Assert.True(await service.UnlockAsync(Password)); Assert.False(File.Exists(Old)); Assert.True(File.Exists(Target));
        Assert.Equal(document.Credentials[0].Id, Assert.Single(session.Current!.Credentials).Id); Assert.Equal("dummy secret", session.Current.Credentials[0].Password); Assert.Equal("dummy theme", session.Current.Settings.Theme);
        service.Lock(); var fresh = new VaultSession(); Assert.True(await Service(fresh).UnlockAsync(Password)); Assert.Equal("dummy secret", Assert.Single(fresh.Current!.Credentials).Password); fresh.Lock();
    }

    [Fact]
    public async Task Interrupted_transfer_preserves_original_and_conflicts_fail_closed()
    {
        var legacy = new EncryptedVaultStorage(Old); await legacy.CreateAsync(Password, Document()); legacy.Lock(); var before = await File.ReadAllBytesAsync(Old);
        var storage = new HybridVaultStorage(Old, Target) { BeforeTransferCommit = () => Task.FromException(new IOException("injected")) };
        await Assert.ThrowsAsync<IOException>(() => Service(new VaultSession(), storage).UnlockAsync(Password)); Assert.Equal(before, await File.ReadAllBytesAsync(Old)); Assert.False(File.Exists(Target));
        Directory.CreateDirectory(Path.GetDirectoryName(Target)!); var conflicting = await VaultV2Codec.CreateAsync(Password, new VaultDocument()); await File.WriteAllBytesAsync(Target, conflicting);
        var denied = new VaultSession(); Assert.False(await Service(denied).UnlockAsync(Password)); Assert.Equal(before, await File.ReadAllBytesAsync(Old)); Assert.Equal(conflicting, await File.ReadAllBytesAsync(Target));
    }

    [Fact]
    public async Task Interrupted_after_commit_recovers_only_after_authentication()
    {
        var legacy = new EncryptedVaultStorage(Old); await legacy.CreateAsync(Password, Document()); legacy.Lock();
        var storage = new HybridVaultStorage(Old, Target) { AfterTransferCommit = () => Task.FromException(new IOException("injected after commit")) };
        await Assert.ThrowsAsync<IOException>(() => Service(new VaultSession(), storage).UnlockAsync(Password));
        Assert.True(File.Exists(Old)); Assert.True(File.Exists(Target)); var source = await File.ReadAllBytesAsync(Old); var target = await File.ReadAllBytesAsync(Target);
        Assert.False(await Service(new VaultSession()).UnlockAsync("wrong dummy")); Assert.Equal(source, await File.ReadAllBytesAsync(Old)); Assert.Equal(target, await File.ReadAllBytesAsync(Target));
        var session = new VaultSession(); var service = Service(session); Assert.True(await service.UnlockAsync(Password)); Assert.False(File.Exists(Old)); Assert.Equal("dummy secret", Assert.Single(session.Current!.Credentials).Password); service.Lock();
    }

    [Fact]
    public async Task New_vault_is_canonical_and_existing_v2_is_relocated()
    {
        var first = new VaultSession(); var creator = Service(first); await creator.CreateAsync(Password); Assert.True(File.Exists(Target)); Assert.False(File.Exists(Old));
        await creator.SaveCredentialAsync(Document().Credentials[0]); creator.Lock(); var bytes = await File.ReadAllBytesAsync(Target); File.Move(Target, Old);
        var denied = new VaultSession(); Assert.False(await Service(denied).UnlockAsync("wrong dummy")); Assert.Equal(bytes, await File.ReadAllBytesAsync(Old)); Assert.False(File.Exists(Target));
        var reopened = new VaultSession(); var service = Service(reopened); Assert.True(await service.UnlockAsync(Password)); Assert.False(File.Exists(Old)); Assert.Equal(bytes, await File.ReadAllBytesAsync(Target)); Assert.Equal("dummy secret", Assert.Single(reopened.Current!.Credentials).Password); service.Lock();
        var fresh = new VaultSession(); Assert.True(await Service(fresh).UnlockAsync(Password)); Assert.Single(fresh.Current!.Credentials); fresh.Lock();
    }
}
