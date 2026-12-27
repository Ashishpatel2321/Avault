using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using Xunit;

public sealed class HybridIntegrationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pv-hybrid-" + Guid.NewGuid().ToString("N"));
    private const string Password = "dummy master for integration";
    private string Pathname => Path.Combine(_dir, "vault.pvlt");
    public HybridIntegrationTests() { Directory.CreateDirectory(_dir); FileSystem.AppDataDirectory = _dir; Preferences.Default.Clear(); }
    public void Dispose() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }
    private sealed class Clipboard : IClipboardService { public Task CopyAsync(IVaultSession session, long generation, Guid id, bool password) => Task.CompletedTask; public void ClearOwned() { } }
    [Fact]
    public async Task Lock_after_commit_does_not_republish_but_reopen_sees_committed_record()
    {
        var storage = new HybridVaultStorage(); var session = new VaultSession(); var service = new VaultService(storage, session, new Clipboard());
        await service.CreateAsync(Password);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        storage.AfterSaveCommit = async () => { reached.SetResult(); await resume.Task; };
        var item = new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "dummy" };
        var pending = service.SaveCredentialAsync(item); await reached.Task;
        service.Lock(); resume.SetResult(); await pending;
        Assert.False(session.IsUnlocked); Assert.Null(session.Current);
        storage.AfterSaveCommit = null;
        Assert.True(await service.UnlockAsync(Password)); Assert.Equal(item.Id, Assert.Single(session.Current!.Credentials).Id); service.Lock();
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Old_mutation_before_storage_entry_cannot_use_new_session_key(bool legacy)
    {
        if (legacy) { var initial = new EncryptedVaultStorage(); await initial.CreateAsync(Password, new VaultDocument()); initial.Lock(); }
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        if (legacy) Assert.True(await service.UnlockAsync(Password)); else await service.CreateAsync(Password);
        var before = await File.ReadAllBytesAsync(Pathname);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        service.BeforeMutationStorage = async () => { reached.SetResult(); await resume.Task; };
        var pending = service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "dummy" });
        await reached.Task; service.Lock(); Assert.True(await service.UnlockAsync(Password));
        service.BeforeMutationStorage = null; resume.SetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.True(session.IsUnlocked); Assert.Empty(session.Current!.Credentials); Assert.Equal(before, await File.ReadAllBytesAsync(Pathname));
        service.Lock();
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Lock_during_edit_or_delete_before_commit_preserves_prior_file(bool delete)
    {
        var storage = new HybridVaultStorage(); var session = new VaultSession(); var service = new VaultService(storage, session, new Clipboard());
        await service.CreateAsync(Password);
        var item = new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "old dummy" };
        await service.SaveCredentialAsync(item); var before = await File.ReadAllBytesAsync(Pathname);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        storage.BeforeSaveCommit = async () => { reached.SetResult(); await resume.Task; };
        item.Password = "new dummy";
        var pending = delete ? service.DeleteCredentialAsync(item.Id) : service.SaveCredentialAsync(item);
        await reached.Task; session.Lock(); resume.SetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.False(session.IsUnlocked); Assert.Equal(before, await File.ReadAllBytesAsync(Pathname));
        storage.BeforeSaveCommit = null;
        Assert.True(await service.UnlockAsync(Password)); Assert.Equal("old dummy", Assert.Single(session.Current!.Credentials).Password); service.Lock();
    }
    [Fact]
    public async Task Concurrent_valid_mutations_preserve_both_records()
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        await service.CreateAsync(Password);
        Credential New(string title) => new() { Title = title, Username = "dummy", Location = "dummy", Password = "dummy" };
        await Task.WhenAll(service.SaveCredentialAsync(New("first")), service.SaveCredentialAsync(New("second")));
        Assert.Equal(2, session.Current!.Credentials.Count); service.Lock();
        var reopened = new VaultSession(); Assert.True(await new VaultService(new HybridVaultStorage(), reopened, new Clipboard()).UnlockAsync(Password));
        Assert.Equal(2, reopened.Current!.Credentials.Count); reopened.Lock();
    }
    [Fact]
    public async Task Queued_old_session_mutation_cannot_run_after_reauthentication()
    {
        var storage = new HybridVaultStorage(); var session = new VaultSession(); var service = new VaultService(storage, session, new Clipboard());
        await service.CreateAsync(Password);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        storage.BeforeSaveCommit = async () => { reached.TrySetResult(); await resume.Task; };
        Credential New(string name) => new() { Title = name, Username = "dummy", Location = "dummy", Password = "dummy" };
        var first = service.SaveCredentialAsync(New("first")); await reached.Task;
        var queued = service.SaveCredentialAsync(New("queued")); service.Lock();
        Assert.True(await service.UnlockAsync(Password));
        storage.BeforeSaveCommit = null; resume.SetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        await Assert.ThrowsAsync<InvalidOperationException>(() => queued);
        Assert.True(session.IsUnlocked); Assert.Empty(session.Current!.Credentials);
        await service.SaveCredentialAsync(New("new session"));
        Assert.Single(session.Current!.Credentials); service.Lock();
    }

    [Fact]
    public async Task Old_uncertain_commit_cannot_lock_newer_authenticated_session()
    {
        var storage = new HybridVaultStorage(); var session = new VaultSession(); var service = new VaultService(storage, session, new Clipboard());
        await service.CreateAsync(Password);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        storage.AfterSaveCommit = async () => { reached.SetResult(); await resume.Task; throw new IOException(); };
        var pending = service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "dummy" });
        await reached.Task; service.Lock(); Assert.True(await service.UnlockAsync(Password));
        storage.AfterSaveCommit = null; resume.SetResult();
        await Assert.ThrowsAsync<VaultCommitUncertainException>(() => pending);
        Assert.True(session.IsUnlocked); Assert.Single(session.Current!.Credentials);
        await service.SaveCredentialAsync(new Credential { Title = "second", Username = "dummy", Location = "dummy", Password = "dummy" });
        Assert.Equal(2, session.Current!.Credentials.Count); service.Lock();
    }
    [Fact]
    public async Task All_categories_and_duplicate_unicode_credentials_persist_through_service()
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        await service.CreateAsync(Password);
        foreach (var category in Enum.GetValues<CredentialCategory>())
            await service.SaveCredentialAsync(new Credential { Title = "例", Category = category, Username = "👩‍💻 e\u0301", Location = "例", Password = " 🔐 $ x " });
        await service.SaveCredentialAsync(new Credential { Title = "例", Category = CredentialCategory.Website, Username = "👩‍💻 e\u0301", Location = "例", Password = " 🔐 $ x " });
        service.Lock();
        var reopened = new VaultSession(); Assert.True(await new VaultService(new HybridVaultStorage(), reopened, new Clipboard()).UnlockAsync(Password));
        Assert.Equal(8, reopened.Current!.Credentials.Count);
        Assert.Equal(8, reopened.Current.Credentials.Select(c => c.Id).Distinct().Count());
        Assert.All(reopened.Current.Credentials, c => { Assert.Equal("👩‍💻 e\u0301", c.Username); Assert.Equal(" 🔐 $ x ", c.Password); });
        service.Lock(); reopened.Lock();
    }
    [Theory]
    [InlineData("username")]
    [InlineData("password")]
    public async Task New_invalid_credentials_are_rejected_at_service_boundary(string missing)
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        await service.CreateAsync(Password);
        var before = await File.ReadAllBytesAsync(Pathname);
        var c = new Credential { Title = missing == "title" ? "" : "dummy", Username = missing == "username" ? "" : "dummy", Location = missing == "location" ? "" : "dummy", Password = missing == "password" ? "" : "dummy" };
        await Assert.ThrowsAsync<ArgumentException>(() => service.SaveCredentialAsync(c));
        Assert.Equal(before, await File.ReadAllBytesAsync(Pathname)); Assert.Empty(session.Current!.Credentials); service.Lock();
    }
    [Fact]
    public async Task Credential_without_title_or_location_preserves_notes_after_reopen_and_password_edit()
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        await service.CreateAsync(Password);
        var item = new Credential { Username = "dummy user", Password = "dummy secret", Notes = "dummy website and notes" };
        await service.SaveCredentialAsync(item); service.Lock();
        var reopened = new VaultSession(); var next = new VaultService(new HybridVaultStorage(), reopened, new Clipboard());
        Assert.True(await next.UnlockAsync(Password));
        var saved = Assert.Single(reopened.Current!.Credentials);
        Assert.Equal("", saved.Title); Assert.Equal("", saved.Location); Assert.Equal(item.Notes, saved.Notes);
        await next.SaveCredentialAsync(new Credential { Id = saved.Id, Password = "new dummy secret" });
        next.Lock();
        var finalSession = new VaultSession(); var final = new VaultService(new HybridVaultStorage(), finalSession, new Clipboard());
        Assert.True(await final.UnlockAsync(Password));
        var edited = Assert.Single(finalSession.Current!.Credentials);
        Assert.Equal("dummy website and notes", edited.Notes); Assert.Equal("new dummy secret", edited.Password);
        final.Lock();
    }
    [Theory]
    [InlineData("id")]
    [InlineData("category")]
    [InlineData("unicode")]
    public async Task Invalid_record_is_rejected_before_v2_file_is_replaced(string scenario)
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        await service.CreateAsync(Password);
        var before = await File.ReadAllBytesAsync(Pathname);
        var record = new Credential { Id = scenario == "id" ? Guid.Empty : Guid.NewGuid(), Category = scenario == "category" ? (CredentialCategory)999 : CredentialCategory.Website, Title = "dummy", Username = "dummy", Location = "dummy", Password = scenario == "unicode" ? "\ud800" : "dummy" };
        if (scenario == "unicode") await Assert.ThrowsAsync<VaultAccessException>(() => service.SaveCredentialAsync(record));
        else await Assert.ThrowsAsync<ArgumentException>(() => service.SaveCredentialAsync(record));
        Assert.Equal(before, await File.ReadAllBytesAsync(Pathname));
        Assert.Empty(session.Current!.Credentials);
        service.Lock();
    }
    [Fact]
    public async Task Legacy_blanks_and_unicode_credentials_round_trip_through_v2()
    {
        var doc = new VaultDocument { Credentials = [new Credential { Username = "", Location = "", Password = " 🔐 e\u0301 ! " }] };
        await File.WriteAllBytesAsync(Pathname, await VaultV2Codec.CreateAsync(Password, doc));
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        Assert.True(await service.UnlockAsync(Password));
        var original = Assert.Single(session.Current!.Credentials);
        Assert.Equal(" 🔐 e\u0301 ! ", original.Password);
        await service.SaveCredentialAsync(new Credential { Id = original.Id, Title = original.Title, Category = original.Category, Username = original.Username, Location = original.Location, Password = "new 🔐 " });
        service.Lock();
        var reopened = new VaultSession(); Assert.True(await new VaultService(new HybridVaultStorage(), reopened, new Clipboard()).UnlockAsync(Password));
        Assert.Equal("new 🔐 ", Assert.Single(reopened.Current!.Credentials).Password); reopened.Lock();
    }
    [Fact]
    public async Task Oversized_v2_mutation_preserves_active_and_reopened_committed_state()
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        await service.CreateAsync(Password);
        var original = new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "committed dummy secret" };
        await service.SaveCredentialAsync(original);
        var before = await File.ReadAllBytesAsync(Pathname);
        var rejected = new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "rejected dummy", Notes = new string('x', 17 * 1024 * 1024) };
        await Assert.ThrowsAsync<IOException>(() => service.SaveCredentialAsync(rejected));
        Assert.Equal(before, await File.ReadAllBytesAsync(Pathname));
        Assert.Equal(original.Id, Assert.Single(session.Current!.Credentials).Id);
        service.Lock();
        var freshSession = new VaultSession(); var fresh = new VaultService(new HybridVaultStorage(), freshSession, new Clipboard());
        Assert.True(await fresh.UnlockAsync(Password));
        Assert.Equal("committed dummy secret", Assert.Single(freshSession.Current!.Credentials).Password);
        fresh.Lock();
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Postcommit_failure_locks_session_and_reopen_observes_committed_data(bool cleanup)
    {
        var storage = new HybridVaultStorage(); var session = new VaultSession(); var service = new VaultService(storage, session, new Clipboard());
        await service.CreateAsync(Password);
        var original = new Credential { Title = "previous", Username = "dummy", Location = "dummy", Password = "previous dummy" };
        await service.SaveCredentialAsync(original);
        var before = await File.ReadAllBytesAsync(Pathname);
        if (cleanup) storage.AfterSaveCleanup = () => Task.FromException(new IOException());
        else storage.AfterSaveCommit = () => Task.FromException(new IOException());
        var committed = new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "postcommit dummy" };
        await Assert.ThrowsAsync<VaultCommitUncertainException>(() => service.SaveCredentialAsync(committed));
        Assert.False(session.IsUnlocked);
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.SaveCredentialAsync(new Credential { Password = "stale" }));
        var after = await File.ReadAllBytesAsync(Pathname);
        Assert.NotEqual(before, after);
        Assert.DoesNotContain("postcommit dummy", System.Text.Encoding.UTF8.GetString(after));
        var freshSession = new VaultSession(); var fresh = new VaultService(new HybridVaultStorage(), freshSession, new Clipboard());
        Assert.True(await fresh.UnlockAsync(Password));
        Assert.Equal(2, freshSession.Current!.Credentials.Count);
        Assert.Contains(freshSession.Current.Credentials, c => c.Id == committed.Id && c.Password == "postcommit dummy");
        Assert.Contains(freshSession.Current.Credentials, c => c.Id == original.Id && c.Password == "previous dummy");
        fresh.Lock();
    }
    [Fact]
    public async Task Synthetic_v1_full_service_workflow_preserves_format_and_unrelated_record()
    {
        var original = new Credential { Title = "unrelated", Category = CredentialCategory.Email, Location = "dummy mail", Username = "other", Password = "original secret", Notes = "dummy notes" };
        var legacy = new EncryptedVaultStorage();
        await legacy.CreateAsync(Password, new VaultDocument { Credentials = [original] });
        legacy.Lock();
        async Task AssertV1() { using var json = System.Text.Json.JsonDocument.Parse(await File.ReadAllBytesAsync(Pathname)); Assert.Equal("PasswordVault/1", json.RootElement.GetProperty("Format").GetString()); }
        await AssertV1();
        var bytes = await File.ReadAllBytesAsync(Pathname);
        var failedSession = new VaultSession(); var failed = new VaultService(new HybridVaultStorage(), failedSession, new Clipboard());
        Assert.False(await failed.UnlockAsync("incorrect dummy password"));
        Assert.False(failedSession.IsUnlocked);
        await Assert.ThrowsAsync<InvalidOperationException>(() => failed.SaveCredentialAsync(new Credential { Password = "dummy" }));
        Assert.Equal(bytes, await File.ReadAllBytesAsync(Pathname));
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        Assert.True(await service.UnlockAsync(Password));
        Assert.Equal(original.Id, Assert.Single(session.Current!.Credentials).Id);
        var added = new Credential { Title = "dummy", Category = CredentialCategory.Website, Location = "Example.Invalid", Username = "dummy user", Password = "old dummy" };
        await service.SaveCredentialAsync(added); await AssertV1();
        // The dashboard searches session metadata; this is its case-insensitive location predicate.
        var match = Assert.Single(session.Current!.Credentials, c => c.Location.Contains("example", StringComparison.OrdinalIgnoreCase));
        var details = Assert.Single(session.Current.Credentials, c => c.Id == match.Id);
        Assert.Equal(added.Id, details.Id); Assert.Equal("old dummy", details.Password);
        var edited = new Credential { Id = details.Id, Title = details.Title, Category = details.Category, Location = details.Location, Username = details.Username, Password = "new dummy", Notes = details.Notes };
        await service.SaveCredentialAsync(edited); await AssertV1(); service.Lock();
        var secondSession = new VaultSession(); var second = new VaultService(new HybridVaultStorage(), secondSession, new Clipboard());
        Assert.True(await second.UnlockAsync(Password));
        Assert.Equal("new dummy", Assert.Single(secondSession.Current!.Credentials, c => c.Id == added.Id).Password);
        await second.DeleteCredentialAsync(added.Id); await AssertV1(); second.Lock();
        var thirdSession = new VaultSession(); var third = new VaultService(new HybridVaultStorage(), thirdSession, new Clipboard());
        Assert.True(await third.UnlockAsync(Password));
        var remaining = Assert.Single(thirdSession.Current!.Credentials);
        Assert.Equal(original.Id, remaining.Id); Assert.Equal("original secret", remaining.Password); Assert.Equal("dummy notes", remaining.Notes);
        await AssertV1(); third.Lock();
    }
    [Theory]
    [InlineData("fail")]
    [InlineData("cancel")]
    [InlineData("manual")]
    [InlineData("background")]
    public async Task Precommit_failure_or_lock_preserves_committed_vault(string scenario)
    {
        var storage = new HybridVaultStorage(); var session = new VaultSession(); var service = new VaultService(storage, session, new Clipboard());
        await service.CreateAsync(Password);
        var before = await File.ReadAllBytesAsync(Pathname);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        storage.BeforeSaveCommit = async () => { reached.SetResult(); await resume.Task; if (scenario == "fail") throw new IOException(); };
        using var cancel = new CancellationTokenSource();
        var pending = service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "dummy" }, cancel.Token);
        await reached.Task;
        if (scenario == "cancel") cancel.Cancel();
        if (scenario == "manual") service.Lock();
        if (scenario == "background") session.Lock();
        resume.SetResult();
        await Assert.ThrowsAnyAsync<Exception>(() => pending);
        Assert.Equal(before, await File.ReadAllBytesAsync(Pathname));
        service.Lock();
        var reopenedSession = new VaultSession();
        var reopened = new VaultService(new HybridVaultStorage(), reopenedSession, new Clipboard());
        Assert.True(await reopened.UnlockAsync(Password));
        Assert.Empty(reopenedSession.Current!.Credentials);
        reopened.Lock();
    }
    [Theory]
    [InlineData("wrong")]
    [InlineData("ciphertext")]
    [InlineData("metadata")]
    [InlineData("version")]
    public async Task Invalid_authentication_or_modified_v2_is_rejected_without_replacement(string scenario)
    {
        var service = new VaultService(new HybridVaultStorage(), new VaultSession(), new Clipboard());
        await service.CreateAsync(Password); service.Lock();
        var bytes = await File.ReadAllBytesAsync(Pathname);
        if (scenario == "ciphertext") bytes[^1] ^= 1;
        if (scenario == "metadata") bytes[13] ^= 1;
        if (scenario == "version") bytes[8] = 99;
        await File.WriteAllBytesAsync(Pathname, bytes);
        var session = new VaultSession();
        var next = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        Assert.False(await next.UnlockAsync(scenario == "wrong" ? "wrong dummy password" : Password));
        Assert.False(session.IsUnlocked);
        Assert.Equal(bytes, await File.ReadAllBytesAsync(Pathname));
    }
    [Fact]
    public async Task V2_service_crud_reopens_and_preserves_password_envelope()
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        await service.CreateAsync(Password);
        var created = await File.ReadAllBytesAsync(Pathname);
        Assert.Equal("PVLT2", System.Text.Encoding.ASCII.GetString(created, 0, 5));
        var credential = new Credential { Title = "dummy", Username = "user", Location = "dummy", Password = "secret" };
        await service.SaveCredentialAsync(credential);
        var firstSave = await File.ReadAllBytesAsync(Pathname);
        Assert.Equal(created[..117], firstSave[..117]);
        Assert.NotEqual(created[117..149], firstSave[117..149]);
        credential.Password = "changed"; await service.SaveCredentialAsync(credential); service.Lock();
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.SaveCredentialAsync(credential));
        var reopenedSession = new VaultSession(); var reopened = new VaultService(new HybridVaultStorage(), reopenedSession, new Clipboard());
        Assert.True(await reopened.UnlockAsync(Password));
        Assert.Equal("changed", Assert.Single(reopenedSession.Current!.Credentials).Password);
        await reopened.DeleteCredentialAsync(credential.Id); reopened.Lock();
        var last = new VaultSession(); Assert.True(await new VaultService(new HybridVaultStorage(), last, new Clipboard()).UnlockAsync(Password));
        Assert.Empty(last.Current!.Credentials); last.Lock();
    }
    [Fact]
    public async Task Existing_v1_opens_and_remains_v1_after_save()
    {
        var legacy = new EncryptedVaultStorage(); await legacy.CreateAsync(Password, new VaultDocument()); legacy.Lock();
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        Assert.True(await service.UnlockAsync(Password));
        await service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "dummy" }); service.Lock();
        Assert.Equal((byte)'{', (await File.ReadAllBytesAsync(Pathname))[0]);
        Assert.Single((await new EncryptedVaultStorage().UnlockAsync(Password)).Credentials);
    }
}
