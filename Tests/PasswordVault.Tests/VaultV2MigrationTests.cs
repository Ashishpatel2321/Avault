using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using Xunit;

public sealed class VaultV2MigrationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "vault-v2-test-" + Guid.NewGuid().ToString("N"));
    private const string Password = "dummy migration password";
    private string LegacyPath => Path.Combine(_dir, "vault.pvlt");
    private string TargetPath => Path.Combine(_dir, "no-backup", "vault.v2");
    public VaultV2MigrationTests() { Directory.CreateDirectory(_dir); FileSystem.AppDataDirectory = _dir; }
    public void Dispose() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }

    [Fact]
    public async Task Synthetic_migration_preserves_original_and_all_categories()
    {
        var records = Enum.GetValues<CredentialCategory>().Select(c => new Credential { Category = c, Username = "例", Location = "dummy", Password = "dummy" }).ToList();
        records.Add(new Credential { Category = CredentialCategory.Email, Username = "例", Location = "dummy", Password = "dummy" });
        var legacy = new EncryptedVaultStorage();
        await legacy.CreateAsync(Password, new VaultDocument { Credentials = records }); legacy.Lock();
        var before = await File.ReadAllBytesAsync(LegacyPath);
        await VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password);
        Assert.Equal(before, await File.ReadAllBytesAsync(LegacyPath));
        var migrated = await VaultV2Codec.OpenAsync(Password, await File.ReadAllBytesAsync(TargetPath));
        Assert.Equal(records.Select(c => c.Id), migrated.Credentials.Select(c => c.Id));
        Assert.All(migrated.Credentials, c => Assert.Equal("例", c.Username));
    }

    [Theory]
    [InlineData("staged", false)]
    [InlineData("before-commit", false)]
    [InlineData("after-commit", true)]
    public async Task Injected_interruption_never_deletes_legacy(string step, bool targetExists)
    {
        var legacy = new EncryptedVaultStorage();
        await legacy.CreateAsync(Password, new VaultDocument()); legacy.Lock();
        var before = await File.ReadAllBytesAsync(LegacyPath);
        await Assert.ThrowsAsync<IOException>(() => VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password, fault: where => where == step ? Task.FromException(new IOException("injected")) : Task.CompletedTask));
        Assert.Equal(before, await File.ReadAllBytesAsync(LegacyPath));
        Assert.Equal(targetExists, File.Exists(TargetPath));
        Assert.Empty((await new EncryptedVaultStorage().UnlockAsync(Password)).Credentials);
    }

    [Fact]
    public async Task Wrong_password_and_existing_destination_do_not_replace_any_file()
    {
        var legacy = new EncryptedVaultStorage();
        await legacy.CreateAsync(Password, new VaultDocument()); legacy.Lock();
        var before = await File.ReadAllBytesAsync(LegacyPath);
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, "wrong dummy password"));
        Assert.False(File.Exists(TargetPath));
        Directory.CreateDirectory(Path.GetDirectoryName(TargetPath)!);
        await File.WriteAllBytesAsync(TargetPath, [1, 2, 3]);
        await Assert.ThrowsAsync<IOException>(() => VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password));
        Assert.Equal(new byte[] { 1, 2, 3 }, await File.ReadAllBytesAsync(TargetPath));
        Assert.Equal(before, await File.ReadAllBytesAsync(LegacyPath));
    }

    [Fact]
    public async Task Corrupt_legacy_and_cancelled_migration_leave_legacy_untouched()
    {
        var legacy = new EncryptedVaultStorage();
        await legacy.CreateAsync(Password, new VaultDocument()); legacy.Lock();
        var before = await File.ReadAllBytesAsync(LegacyPath);
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password, cancelled.Token));
        Assert.Equal(before, await File.ReadAllBytesAsync(LegacyPath));
        await File.WriteAllTextAsync(LegacyPath, "invalid synthetic file");
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password));
        Assert.Equal("invalid synthetic file", await File.ReadAllTextAsync(LegacyPath));
        Assert.False(File.Exists(TargetPath));
    }

    [Fact]
    public async Task Tampered_stage_fails_verification_before_commit()
    {
        var legacy = new EncryptedVaultStorage();
        await legacy.CreateAsync(Password, new VaultDocument()); legacy.Lock();
        var before = await File.ReadAllBytesAsync(LegacyPath);
        async Task Tamper(string step)
        {
            if (step != "staged") return;
            var path = Assert.Single(Directory.GetFiles(Path.GetDirectoryName(TargetPath)!, ".vault-v2-*.stage"));
            var data = await File.ReadAllBytesAsync(path); data[^1] ^= 1; await File.WriteAllBytesAsync(path, data);
        }
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password, fault: Tamper));
        Assert.False(File.Exists(TargetPath));
        Assert.Equal(before, await File.ReadAllBytesAsync(LegacyPath));
    }

    [Fact]
    public async Task Concurrent_migrations_do_not_replace_committed_target()
    {
        var legacy = new EncryptedVaultStorage();
        await legacy.CreateAsync(Password, new VaultDocument()); legacy.Lock();
        var first = VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password);
        var second = VaultV2Migration.StageAndVerifyAsync(legacy, TargetPath, Password);
        await first;
        await Assert.ThrowsAsync<IOException>(() => second);
        Assert.Empty((await VaultV2Codec.OpenAsync(Password, await File.ReadAllBytesAsync(TargetPath))).Credentials);
        Assert.True(File.Exists(LegacyPath));
    }
}
