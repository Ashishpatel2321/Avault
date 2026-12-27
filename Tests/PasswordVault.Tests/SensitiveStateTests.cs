using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using PasswordVault.ViewModels;
using Xunit;

public sealed class SensitiveStateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pv-sensitive-" + Guid.NewGuid().ToString("N"));
    private const string Password = "dummy master password only";
    public SensitiveStateTests() { Directory.CreateDirectory(_dir); FileSystem.AppDataDirectory = _dir; Preferences.Default.Clear(); MainThread.Pending.Clear(); }
    public void Dispose() { MainThread.Pending.Clear(); if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }
    private sealed class Clipboard : IClipboardService { public Task CopyAsync(IVaultSession session, long generation, Guid id, bool password) => Task.CompletedTask; public void ClearOwned() { } }
    private sealed class Clock : TimeProvider { private long _ticks; public override long TimestampFrequency => TimeSpan.TicksPerSecond; public override long GetTimestamp() => _ticks; public void Advance(TimeSpan time) => _ticks += time.Ticks; }

    [Fact]
    public async Task Background_draft_requires_successful_unlock_and_restores_across_repeated_switches()
    {
        var session = new VaultSession(); var clipboard = new Clipboard(); var background = new BackgroundDraftCoordinator();
        var service = new VaultService(new HybridVaultStorage(), session, clipboard); await service.CreateAsync(Password);
        var vm = new MainViewModel(service, session, clipboard, background); vm.AddCommand.Execute();
        vm.Username = "dummy user"; vm.Secret = "dummy draft password"; vm.Notes = "dummy note"; vm.SelectedCategory = vm.Categories.Single(c => c.Value == CredentialCategory.WiFi);
        background.NotifyBackgrounding();
        var field = typeof(BackgroundDraftCoordinator).GetField("_protectedDraft", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var protectedBytes = Assert.IsType<byte[]>(field.GetValue(background));
        Assert.False(protectedBytes.AsSpan().IndexOf(System.Text.Encoding.UTF8.GetBytes("dummy draft password")) >= 0);
        service.Lock(); Assert.Equal("", vm.Username); Assert.Equal("", vm.Secret); Assert.Equal("", vm.Notes);
        Assert.Throws<InvalidOperationException>(() => service.UnprotectDraft(protectedBytes, session.Generation)); MainThread.Drain();
        vm.MasterPassword = "wrong dummy password"; await vm.UnlockAsync(); Assert.True(vm.IsUnlock); Assert.Equal("", vm.Secret); Assert.NotNull(field.GetValue(background));
        vm.MasterPassword = Password; await vm.UnlockAsync(); Assert.True(vm.IsAdd);
        Assert.Equal("dummy user", vm.Username); Assert.Equal("dummy draft password", vm.Secret); Assert.Equal("dummy note", vm.Notes); Assert.Equal(CredentialCategory.WiFi, vm.SelectedCategory.Value); Assert.Null(field.GetValue(background));
        vm.Secret = "changed dummy password"; background.NotifyBackgrounding(); service.Lock(); MainThread.Drain();
        vm.MasterPassword = Password; await vm.UnlockAsync(); Assert.True(vm.IsAdd); Assert.Equal("changed dummy password", vm.Secret);
        vm.CancelCommand.Execute(); Assert.True(vm.IsDashboard); Assert.Equal("", vm.Secret); Assert.Null(field.GetValue(background)); service.Lock(); MainThread.Drain();
    }

    [Fact]
    public async Task Manual_lock_without_background_discards_form_and_fresh_viewmodel_has_no_draft()
    {
        var session = new VaultSession(); var clipboard = new Clipboard(); var background = new BackgroundDraftCoordinator();
        var service = new VaultService(new HybridVaultStorage(), session, clipboard); await service.CreateAsync(Password);
        var vm = new MainViewModel(service, session, clipboard, background); vm.AddCommand.Execute(); vm.Username = "dummy user"; vm.Secret = "dummy secret";
        service.Lock(); MainThread.Drain(); vm.MasterPassword = Password; await vm.UnlockAsync(); Assert.True(vm.IsDashboard); Assert.Equal("", vm.Secret);
        vm.AddCommand.Execute(); vm.Username = "dummy user"; background.NotifyBackgrounding(); service.Lock(); MainThread.Drain();
        var fresh = new MainViewModel(service, session, clipboard, new BackgroundDraftCoordinator()); fresh.MasterPassword = Password; await fresh.UnlockAsync();
        Assert.True(fresh.IsDashboard); Assert.Equal("", fresh.Username); service.Lock(); MainThread.Drain();
    }

    [Fact]
    public async Task Tampered_background_draft_is_not_restored()
    {
        var session = new VaultSession(); var clipboard = new Clipboard(); var background = new BackgroundDraftCoordinator();
        var service = new VaultService(new HybridVaultStorage(), session, clipboard); await service.CreateAsync(Password);
        var vm = new MainViewModel(service, session, clipboard, background); vm.AddCommand.Execute(); vm.Username = "dummy user"; vm.Secret = "dummy password";
        background.NotifyBackgrounding();
        var field = typeof(BackgroundDraftCoordinator).GetField("_protectedDraft", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!;
        var bytes = Assert.IsType<byte[]>(field.GetValue(background)); bytes[^1] ^= 1;
        service.Lock(); MainThread.Drain(); vm.MasterPassword = Password; await vm.UnlockAsync();
        Assert.True(vm.IsAdd); Assert.Equal("", vm.Secret); Assert.Contains("could not be restored", vm.Message); Assert.Null(field.GetValue(background));
        service.Lock(); MainThread.Drain();
    }

    [Fact]
    public async Task Recreated_page_restores_same_process_draft()
    {
        var session = new VaultSession(); var clipboard = new Clipboard(); var background = new BackgroundDraftCoordinator();
        var service = new VaultService(new HybridVaultStorage(), session, clipboard); await service.CreateAsync(Password);
        var oldPage = new MainViewModel(service, session, clipboard, background); oldPage.AddCommand.Execute(); oldPage.Username = "dummy user"; oldPage.Secret = "dummy password";
        background.NotifyBackgrounding(); service.Lock(); MainThread.Drain();
        var newPage = new MainViewModel(service, session, clipboard, background); newPage.MasterPassword = Password; await newPage.UnlockAsync();
        Assert.True(newPage.IsAdd); Assert.Equal("dummy user", newPage.Username); Assert.Equal("dummy password", newPage.Secret);
        service.Lock(); MainThread.Drain();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Background_during_save_restores_only_if_credential_did_not_commit(bool afterCommit)
    {
        var session = new VaultSession(); var clipboard = new Clipboard(); var background = new BackgroundDraftCoordinator();
        var storage = new HybridVaultStorage(); var service = new VaultService(storage, session, clipboard); await service.CreateAsync(Password);
        var vm = new MainViewModel(service, session, clipboard, background); vm.AddCommand.Execute(); vm.Username = "dummy user"; vm.Secret = "dummy password";
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Func<Task> pause = async () => { reached.SetResult(); await resume.Task; };
        if (afterCommit) storage.AfterSaveCommit = pause; else storage.BeforeSaveCommit = pause;
        var saving = vm.SaveAsync(); await reached.Task; Assert.False(vm.CanEditDraft); background.NotifyBackgrounding(); service.Lock(); MainThread.Drain(); resume.SetResult(); await saving; Assert.True(vm.CanEditDraft);
        storage.AfterSaveCommit = null; storage.BeforeSaveCommit = null;
        vm.MasterPassword = Password; await vm.UnlockAsync();
        if (afterCommit) { Assert.True(vm.IsDashboard); Assert.Single(session.Current!.Credentials); }
        else { Assert.True(vm.IsAdd); Assert.Empty(session.Current!.Credentials); Assert.Equal("dummy password", vm.Secret); }
        service.Lock(); MainThread.Drain();
    }

    [Fact]
    public void Dashboard_filter_sort_and_search_apply_together_without_searching_secrets()
    {
        var session = new VaultSession(); var clipboard = new Clipboard(); var service = new VaultService(new HybridVaultStorage(), session, clipboard);
        session.Start(new VaultDocument { Credentials = [
            new Credential { Category = CredentialCategory.Gmail, Username = "zoe", Password = "hiddenmatch", Notes = "hiddenmatch" },
            new Credential { Category = CredentialCategory.Gmail, Username = "Amy", Password = "dummy" },
            new Credential { Category = CredentialCategory.WiFi, Username = "alpha", Password = "dummy" }
        ] });
        var vm = new MainViewModel(service, session, clipboard);
        vm.SelectedFilter = vm.CategoryFilters.Single(c => c.Value == CredentialCategory.Gmail);
        Assert.Equal(new[] { "Amy", "zoe" }, vm.Credentials.Select(c => c.Username));
        vm.SelectedSort = vm.SortOptions.Single(s => s.Value == MainViewModel.SortOrder.UsernameDescending);
        Assert.Equal(new[] { "zoe", "Amy" }, vm.Credentials.Select(c => c.Username));
        vm.Search = "amy"; Assert.Equal("Amy", Assert.Single(vm.Credentials).Username);
        vm.Search = "hiddenmatch"; Assert.Empty(vm.Credentials);
        vm.Search = ""; vm.SelectedFilter = vm.CategoryFilters[0];
        vm.SelectedSort = vm.SortOptions.Single(s => s.Value == MainViewModel.SortOrder.Category);
        Assert.Equal(new[] { CredentialCategory.Gmail, CredentialCategory.Gmail, CredentialCategory.WiFi }, vm.Credentials.Select(c => c.Category));
        session.Lock(); MainThread.Drain();
        Assert.Empty(vm.Credentials); Assert.Null(vm.SelectedFilter.Value); Assert.Equal(MainViewModel.SortOrder.UsernameAscending, vm.SelectedSort.Value);
    }

    private sealed class DeferredClipboard : IClipboardService
    {
        public Action? Publish;
        public string? Value;
        public Task CopyAsync(IVaultSession session, long generation, Guid id, bool password)
        {
            Publish = () => session.TryAccess(generation, doc => { var item = doc.Credentials.FirstOrDefault(c => c.Id == id); if (item is not null) Value = password ? item.Password : item.Username; });
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task Page_actions_are_bound_to_original_session_and_credential()
    {
        var session = new VaultSession(); var clipboard = new DeferredClipboard(); var service = new VaultService(new HybridVaultStorage(), session, clipboard);
        await service.CreateAsync(Password);
        var item = new Credential { Title = "dummy", Username = "dummy user", Location = "dummy", Password = "dummy password" };
        await service.SaveCredentialAsync(item);
        var vm = new MainViewModel(service, session, clipboard); var old = session.Generation;
        Assert.True(vm.OpenDetails(item.Id)); await vm.CopyAsync(old, item.Id, true); clipboard.Publish!(); Assert.Equal("dummy password", clipboard.Value);
        clipboard.Value = null; await vm.CopyAsync(old, item.Id, true);
        service.Lock(); Assert.True(await service.UnlockAsync(Password)); Assert.True(vm.OpenDetails(item.Id)); vm.NewPassword = "changed dummy";
        clipboard.Publish!(); Assert.Null(clipboard.Value);
        Assert.Null(vm.SavePasswordForSession(old, item.Id)); Assert.Null(vm.DeleteForSession(old, item.Id));
        var current = session.Generation; await vm.SavePasswordForSession(current, item.Id)!;
        Assert.Equal("changed dummy", session.Current!.Credentials.Single().Password);
        Assert.True(await vm.DeleteForSession(current, item.Id)!); Assert.Empty(session.Current!.Credentials);
        service.Lock();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Lock_between_retrieval_and_publication_rejects_detail(bool manual)
    {
        var inner = new VaultSession(); var proxy = new SessionProxy(inner); var service = new VaultService(new HybridVaultStorage(), proxy, new Clipboard());
        var item = new Credential { Password = "dummy secret" }; inner.Start(new VaultDocument { Credentials = [item] });
        var vm = new MainViewModel(service, proxy, new Clipboard());
        proxy.BeforeAccess = () => { if (manual) service.Lock(); else inner.Lock(); };
        Assert.False(vm.OpenDetails(item.Id)); Assert.Null(vm.Selected); Assert.False(inner.IsUnlocked);
        MainThread.Drain(); Assert.Null(vm.Selected);
    }

    [Fact]
    public void Lock_clears_reveal_and_draft_and_old_dispatch_does_not_clear_new_session()
    {
        var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
        var first = new Credential { Password = "first dummy" }; session.Start(new VaultDocument { Credentials = [first] });
        var vm = new MainViewModel(service, session, new Clipboard());
        Assert.True(vm.OpenDetails(first.Id)); vm.Revealed = true; vm.NewPassword = "draft dummy";
        Assert.Equal("first dummy", vm.DisplayedPassword);
        session.Lock(); Assert.Null(vm.Selected); Assert.False(vm.Revealed); Assert.Equal("", vm.NewPassword);
        var second = new Credential { Password = "second dummy" }; session.Start(new VaultDocument { Credentials = [second] });
        Assert.True(vm.OpenDetails(second.Id)); vm.Revealed = true; vm.NewPassword = "new draft";
        MainThread.Drain(); Assert.Equal("second dummy", vm.DisplayedPassword); Assert.Equal("new draft", vm.NewPassword);
        session.Lock(); MainThread.Drain(); Assert.Null(vm.Selected); Assert.Equal("", vm.NewPassword);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Inactivity_before_or_after_commit_does_not_republish(bool afterCommit)
    {
        var clock = new Clock(); var session = new VaultSession(TimeSpan.FromSeconds(120), clock);
        var storage = new HybridVaultStorage(); var service = new VaultService(storage, session, new Clipboard());
        await service.CreateAsync(Password);
        var reached = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously); var resume = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Func<Task> pause = async () => { reached.SetResult(); await resume.Task; };
        if (afterCommit) storage.AfterSaveCommit = pause; else storage.BeforeSaveCommit = pause;
        var pending = service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "dummy" });
        await reached.Task; clock.Advance(TimeSpan.FromSeconds(120)); session.CheckExpiry(); Assert.False(session.IsUnlocked); resume.SetResult();
        if (afterCommit) await pending; else await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.Null(session.Current); storage.BeforeSaveCommit = null; storage.AfterSaveCommit = null;
        Assert.True(await service.UnlockAsync(Password)); Assert.Equal(afterCommit ? 1 : 0, session.Current!.Credentials.Count); service.Lock();
    }

    [Fact]
    public void Inactivity_during_retrieval_prevents_publication()
    {
        var clock = new Clock(); var inner = new VaultSession(TimeSpan.FromSeconds(120), clock); var proxy = new SessionProxy(inner);
        var service = new VaultService(new HybridVaultStorage(), proxy, new Clipboard()); var item = new Credential { Password = "dummy" };
        inner.Start(new VaultDocument { Credentials = [item] }); var vm = new MainViewModel(service, proxy, new Clipboard());
        proxy.BeforeAccess = () => { clock.Advance(TimeSpan.FromSeconds(120)); inner.CheckExpiry(); };
        Assert.False(vm.OpenDetails(item.Id)); Assert.Null(vm.Selected); MainThread.Drain(); Assert.False(inner.IsUnlocked);
    }

    [Fact]
    public void Mutation_publication_does_not_extend_inactivity_deadline()
    {
        var clock = new Clock(); var session = new VaultSession(TimeSpan.FromSeconds(120), clock);
        session.Start(new VaultDocument()); var generation = session.Generation;
        clock.Advance(TimeSpan.FromSeconds(119));
        Assert.True(session.TryReplace(new VaultDocument(), generation));
        clock.Advance(TimeSpan.FromSeconds(1)); session.CheckExpiry();
        Assert.False(session.IsUnlocked);
    }

    private sealed class SessionProxy(VaultSession inner) : IVaultSession
    {
        public Action? BeforeAccess { get; set; }
        public VaultDocument? Current => inner.Current; public bool IsUnlocked => inner.IsUnlocked; public long Generation => inner.Generation;
        public event EventHandler? Locked { add => inner.Locked += value; remove => inner.Locked -= value; }
        public void Start(VaultDocument d) => inner.Start(d); public bool TryStart(VaultDocument d, long g) => inner.TryStart(d, g);
        public bool TryReplace(VaultDocument d, long g) => inner.TryReplace(d, g);
        public bool TryAccess(long g, Action<VaultDocument> action) { BeforeAccess?.Invoke(); return inner.TryAccess(g, action); }
        public bool TryWhileLocked(long g, Action action) => inner.TryWhileLocked(g, action);
        public bool TryLock(long g) => inner.TryLock(g); public void Lock() => inner.Lock(); public void Touch() => inner.Touch();
    }
}
