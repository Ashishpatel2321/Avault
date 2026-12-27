using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Text.Json;
using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;

namespace PasswordVault.ViewModels;

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly IVaultService _vault;
    private readonly IVaultSession _session;
    private readonly IClipboardService _clipboard;
    private string _mode, _masterPassword = "", _confirmation = "", _message = "", _search = "", _title = "", _username = "", _secret = "", _location = "", _notes = "", _newPassword = "";
    private CredentialCategory _category = CredentialCategory.Website;
    private bool _acknowledged, _busy, _revealed, _editing;
    private CategoryFilter _selectedFilter = new(null, "All categories");
    private SortOrder _selectedSort = SortOrder.UsernameAscending;
    private Credential? _selected;
    private readonly BackgroundDraftCoordinator _background;
    private Guid _draftId = Guid.NewGuid();
    public event PropertyChangedEventHandler? PropertyChanged;
    public ObservableCollection<CredentialSummary> Credentials { get; } = [];
    public IReadOnlyList<CategoryOption> Categories { get; } = [new(CredentialCategory.Website, "Website"), new(CredentialCategory.Gmail, "Gmail"), new(CredentialCategory.Email, "Other Email"), new(CredentialCategory.MobileApplication, "Mobile Application"), new(CredentialCategory.SocialMedia, "Social Media"), new(CredentialCategory.WiFi, "Wi-Fi"), new(CredentialCategory.Other, "Other")];
    public IReadOnlyList<CategoryFilter> CategoryFilters => [new(null, "All categories"), .. Categories.Select(c => new CategoryFilter(c.Value, c.Name))];
    public IReadOnlyList<SortOption> SortOptions { get; } = [new(SortOrder.UsernameAscending, "User ID A–Z"), new(SortOrder.UsernameDescending, "User ID Z–A"), new(SortOrder.Category, "Category A–Z")];
    public CategoryFilter SelectedFilter { get => _selectedFilter; set { if (value is not null && value != _selectedFilter) { _selectedFilter = value; OnChanged(); Refresh(); } } }
    public SortOption SelectedSort { get => SortOptions.First(s => s.Value == _selectedSort); set { if (value is not null && value.Value != _selectedSort) { _selectedSort = value.Value; OnChanged(); Refresh(); } } }
    public CategoryOption SelectedCategory { get => Categories.First(c => c.Value == _category); set { if (value is not null) { _category = value.Value; OnChanged(); } } }
    public string Mode { get => _mode; private set { _mode = value; OnChanged(); OnChanged(nameof(IsWelcome)); OnChanged(nameof(IsSetup)); OnChanged(nameof(IsUnlock)); OnChanged(nameof(IsDashboard)); OnChanged(nameof(IsNotDashboard)); OnChanged(nameof(IsAdd)); OnChanged(nameof(IsSettings)); } }
    public bool IsWelcome => Mode == "Welcome"; public bool IsSetup => Mode == "Setup"; public bool IsUnlock => Mode == "Unlock"; public bool IsDashboard => Mode == "Dashboard"; public bool IsAdd => Mode == "Add";
    public bool IsSettings => Mode == "Settings";
    public bool IsNotDashboard => !IsDashboard;
    public bool CanEditDraft => !_busy;
    public string AppVersion => AppInfo.Current.VersionString;
    public bool CanUseBiometric => _vault.BiometricAvailable && _vault.BiometricConfigured;
    public bool CanEnableBiometric => _vault.BiometricAvailable && !_vault.BiometricConfigured;
    public bool CanDisableBiometric => _vault.BiometricConfigured;
    public string MasterPassword { get => _masterPassword; set => Set(ref _masterPassword, value ?? ""); } public string Confirmation { get => _confirmation; set => Set(ref _confirmation, value ?? ""); } public bool Acknowledged { get => _acknowledged; set => Set(ref _acknowledged, value); } public string Message { get => _message; set => Set(ref _message, value); }
    public string Search { get => _search; set { Set(ref _search, value ?? ""); Refresh(); } }
    public string EmptyMessage => string.IsNullOrWhiteSpace(Search) && _selectedFilter.Value is null ? "No credentials yet. Add your first one." : "No matching credentials found.";
    public string Title { get => _title; set => Set(ref _title, value ?? ""); } public string Username { get => _username; set => Set(ref _username, value ?? ""); } public string Secret { get => _secret; set => Set(ref _secret, value ?? ""); } public string Location { get => _location; set => Set(ref _location, value ?? ""); } public string Notes { get => _notes; set => Set(ref _notes, value ?? ""); }
    public Credential? Selected { get { Credential? result = null; _session.TryAccess(_session.Generation, _ => result = _selected); return result; } private set { _selected = value; OnChanged(); OnChanged(nameof(DisplayedPassword)); } }
    public string DisplayedPassword => Revealed ? Selected?.Password ?? "" : "••••••••";
    public bool Revealed { get { var result = false; _session.TryAccess(_session.Generation, _ => result = _revealed); return result; } set { if (value) _session.TryAccess(_session.Generation, _ => SetReveal(true)); else SetReveal(false); } }
    private void SetReveal(bool value) { Set(ref _revealed, value, nameof(Revealed)); OnChanged(nameof(DisplayedPassword)); OnChanged(nameof(RevealLabel)); OnChanged(nameof(RevealIcon)); }
    public string RevealLabel => Revealed ? "Hide password" : "Show password";
    public string RevealIcon => Revealed ? "eye_off.png" : "eye.png";
    public bool Editing { get => _editing; set { if (value) _session.TryAccess(_session.Generation, _ => SetEditing(true)); else SetEditing(false); } }
    private void SetEditing(bool value) { Set(ref _editing, value, nameof(Editing)); OnChanged(nameof(NotEditing)); }
    public bool NotEditing => !Editing;
    public string NewPassword { get { var result = ""; _session.TryAccess(_session.Generation, _ => result = _newPassword); return result; } set { var next = value ?? ""; if (next.Length == 0) Set(ref _newPassword, ""); else _session.TryAccess(_session.Generation, _ => Set(ref _newPassword, next)); } }
    public Command CreateVaultCommand { get; } public Command UnlockCommand { get; } public Command AddCommand { get; } public Command SaveCommand { get; } public Command CancelCommand { get; } public Command LockCommand { get; }
    public Command BiometricUnlockCommand { get; } public Command EnableBiometricCommand { get; } public Command DisableBiometricCommand { get; }
    public MainViewModel(IVaultService vault, IVaultSession session, IClipboardService clipboard)
        : this(vault, session, clipboard, null) { }
    public MainViewModel(IVaultService vault, IVaultSession session, IClipboardService clipboard, BackgroundDraftCoordinator? background)
    {
        _vault = vault; _session = session; _clipboard = clipboard; _background = background ?? new BackgroundDraftCoordinator(); _mode = vault.HasVault ? "Unlock" : "Welcome";
        var weakViewModel = new WeakReference<MainViewModel>(this);
        session.Locked += (_, _) => { if (weakViewModel.TryGetTarget(out var viewModel)) { var lockedGeneration = session.Generation; viewModel.ClearSensitiveBacking(); MainThread.BeginInvokeOnMainThread(() => session.TryWhileLocked(lockedGeneration, viewModel.LockUi)); } };
        _background.Register(this, CaptureBackgroundDraft);
        CreateVaultCommand = new Command(async () => await CreateAsync()); UnlockCommand = new Command(async () => await UnlockAsync()); AddCommand = new Command(() => { if (!_session.IsUnlocked) return; DiscardBackgroundDraft(); ClearDraft(); _draftId = Guid.NewGuid(); Mode = "Add"; }); SaveCommand = new Command(async () => await SaveAsync()); CancelCommand = new Command(() => { DiscardBackgroundDraft(); ClearDraft(); if (_session.IsUnlocked) Mode = "Dashboard"; }); LockCommand = new Command(_vault.Lock);
        BiometricUnlockCommand = new Command(async () => await UnlockWithBiometricAsync()); EnableBiometricCommand = new Command(async () => await ConfigureBiometricAsync(true)); DisableBiometricCommand = new Command(async () => await ConfigureBiometricAsync(false));
    }
    public void BeginSetup() { Message = ""; Mode = "Setup"; }
    public void OpenSettings() { if (_session.IsUnlocked) Mode = "Settings"; }
    public void CloseSettings() { if (_session.IsUnlocked) ShowDashboard(); }
    private async Task CreateAsync() { if (MasterPassword.Length < 16) { Message = "Use a master password of at least 16 characters."; return; } if (MasterPassword != Confirmation) { Message = "The master passwords do not match."; return; } if (!Acknowledged) { Message = "Confirm that you understand the password cannot be recovered."; return; } await RunAsync(async () => { await _vault.CreateAsync(MasterPassword); ClearAuth(); ShowDashboard(); }); }
    internal async Task UnlockAsync() { var generation = _session.Generation; await RunAsync(async () => { try { if (await _vault.UnlockAsync(MasterPassword)) { _session.TryAccess(generation, _ => RestoreDraftOrDashboard(generation)); } else if (_session.Generation == generation) { Message = "Unable to unlock the vault."; } } finally { if (_session.Generation == generation) ClearAuth(); } }); }
    internal async Task UnlockWithBiometricAsync() { var generation = _session.Generation; await RunAsync(async () => { if (await _vault.UnlockBiometricAsync()) _session.TryAccess(generation, _ => RestoreDraftOrDashboard(generation)); else if (_session.Generation == generation) Message = "Biometric unlock unavailable. Use your master password."; }); }
    private async Task ConfigureBiometricAsync(bool enable) { var generation = _session.Generation; await RunAsync(async () => { try { var success = await _vault.SetBiometricAsync(MasterPassword, enable); _session.TryAccess(generation, _ => { Message = success ? (enable ? "Biometric unlock enabled." : "Biometric unlock disabled.") : "Unable to change biometric settings. Use your master password."; OnChanged(nameof(CanUseBiometric)); OnChanged(nameof(CanEnableBiometric)); OnChanged(nameof(CanDisableBiometric)); }); } finally { if (_session.Generation == generation) ClearAuth(); } }); }
    internal async Task SaveAsync() { if (string.IsNullOrWhiteSpace(Secret) || string.IsNullOrWhiteSpace(Username)) { Message = "Enter a user ID and password."; return; } var generation = _session.Generation; await RunAsync(async () => { await _vault.SaveCredentialAsync(new Credential { Id = _draftId, Category = _category, Username = Username.Trim(), Password = Secret, Notes = string.IsNullOrWhiteSpace(Notes) ? null : Notes.Trim() }); _session.TryAccess(generation, _ => { DiscardBackgroundDraft(); ClearDraft(); ShowDashboard(); }); }); }
    private void CaptureBackgroundDraft()
    {
        if (!_background.IsCurrent(this) || !IsAdd || !_session.IsUnlocked) return;
        var generation = _session.Generation;
        byte[]? plaintext = null;
        try
        {
            if (_vault is not ITransientDraftProtection protection) throw new InvalidOperationException();
            plaintext = JsonSerializer.SerializeToUtf8Bytes(new Credential { Id = _draftId, Category = _category, Username = _username, Password = _secret, Notes = _notes });
            var encrypted = protection.ProtectDraft(plaintext, generation);
            _background.Store(this, encrypted);
        }
        catch { _background.MarkFailed(this); }
        finally { if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext); }
    }
    private void RestoreDraftOrDashboard(long generation)
    {
        var pending = _background.Take(this);
        if (pending.Bytes is null && !pending.Failed) { ShowDashboard(); return; }
        byte[]? plaintext = null;
        try
        {
            if (pending.Failed || pending.Bytes is null || _vault is not ITransientDraftProtection protection) throw new InvalidOperationException();
            plaintext = protection.UnprotectDraft(pending.Bytes, generation);
            var draft = JsonSerializer.Deserialize<Credential>(plaintext) ?? throw new InvalidOperationException();
            if (draft.Id == Guid.Empty || !Enum.IsDefined(draft.Category) || draft.Username is null || draft.Password is null) throw new InvalidOperationException();
            if (_session.Current!.Credentials.Any(c => c.Id == draft.Id)) { ShowDashboard(); return; }
            Username = draft.Username; Secret = draft.Password; Notes = draft.Notes ?? ""; _category = draft.Category;
            _draftId = draft.Id;
            OnChanged(nameof(SelectedCategory)); Mode = "Add";
            draft.Password = ""; draft.Notes = null;
        }
        catch { ClearDraft(); Mode = "Add"; Message = "Your unfinished entry could not be restored. Please enter it again."; }
        finally { if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext); if (pending.Bytes is not null) CryptographicOperations.ZeroMemory(pending.Bytes); }
    }
    private void DiscardBackgroundDraft() => _background.Clear(this);
    public bool OpenDetails(Guid id) { var generation = _session.Generation; var found = false; _session.TryAccess(generation, document => { var credential = document.Credentials.FirstOrDefault(c => c.Id == id); if (credential is null) return; Selected = credential; Revealed = false; Editing = false; NewPassword = ""; Message = ""; found = true; }); return found; }
    public void CloseDetails() { Selected = null; Revealed = false; Editing = false; NewPassword = ""; Message = ""; Refresh(); }
    public async Task CopyAsync(long generation, Guid id, bool password) { try { await _clipboard.CopyAsync(_session, generation, id, password); _session.TryAccess(generation, _ => Message = password ? "Password copied." : "Username copied."); } catch { _session.TryAccess(generation, _ => Message = "Unable to copy."); } }
    public Task? SavePasswordForSession(long generation, Guid id) { Task? operation = null; _session.TryAccess(generation, _ => { if (_selected?.Id == id) operation = SavePasswordAsync(); }); return operation; }
    public Task<bool>? DeleteForSession(long generation, Guid id) { Task<bool>? operation = null; _session.TryAccess(generation, _ => { if (_selected?.Id == id) operation = DeleteAsync(); }); return operation; }
    public async Task SavePasswordAsync() { if (!_session.IsUnlocked || Selected is null) return; if (string.IsNullOrWhiteSpace(NewPassword)) { Message = "Enter a password."; return; } var generation = _session.Generation; var original = Selected; var updated = new Credential { Id = original.Id, Title = original.Title, Category = original.Category, Username = original.Username, Location = original.Location, Notes = original.Notes, Password = NewPassword }; await RunAsync(async () => { await _vault.SaveCredentialAsync(updated); _session.TryAccess(generation, document => { Selected = document.Credentials.FirstOrDefault(c => c.Id == updated.Id); NewPassword = ""; Editing = false; Revealed = false; Refresh(); Message = "Password updated."; }); }); updated.Password = ""; updated.Notes = null; }
    public async Task<bool> DeleteAsync() { var generation = _session.Generation; Guid? id = null; _session.TryAccess(generation, _ => id = _selected?.Id); if (id is null) return false; try { await _vault.DeleteCredentialAsync(id.Value); return _session.TryAccess(generation, _ => CloseDetails()); } catch { _session.TryAccess(generation, _ => Message = "The operation could not be completed."); return false; } }
    private async Task RunAsync(Func<Task> action) { if (_busy) return; _busy = true; OnChanged(nameof(CanEditDraft)); Message = ""; try { await action(); } catch { Message = "The operation could not be completed."; } finally { _busy = false; OnChanged(nameof(CanEditDraft)); } }
    private void ShowDashboard() { if (!_session.IsUnlocked) return; Mode = "Dashboard"; Refresh(); }
    private void Refresh()
    {
        Credentials.Clear(); var source = _session.Current?.Credentials ?? [];
        var matches = source.Where(c => (_selectedFilter.Value is null || c.Category == _selectedFilter.Value) &&
            (string.IsNullOrWhiteSpace(Search) || CategoryName(c.Category).Contains(Search, StringComparison.OrdinalIgnoreCase) || (c.Location ?? "").Contains(Search, StringComparison.OrdinalIgnoreCase) || (c.Username ?? "").Contains(Search, StringComparison.OrdinalIgnoreCase)));
        var ordered = _selectedSort switch
        {
            SortOrder.UsernameDescending => matches.OrderByDescending(c => c.Username, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Id),
            SortOrder.Category => matches.OrderBy(c => CategoryName(c.Category), StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Username, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Id),
            _ => matches.OrderBy(c => c.Username, StringComparer.OrdinalIgnoreCase).ThenBy(c => c.Id)
        };
        foreach (var item in ordered) Credentials.Add(CredentialSummary.FromCredential(item)); OnChanged(nameof(EmptyMessage));
    }
    public string CategoryName(CredentialCategory category) => Categories.FirstOrDefault(c => c.Value == category)?.Name ?? "Other";
    public string CategoryIcon(CredentialCategory category) => category switch { CredentialCategory.Website => "🌐", CredentialCategory.Gmail or CredentialCategory.Email => "✉", CredentialCategory.MobileApplication => "▣", CredentialCategory.SocialMedia => "●", CredentialCategory.WiFi => "◉", _ => "◆" };
    private void LockUi() { Credentials.Clear(); ClearAuth(); ClearDraft(); OnChanged(nameof(Username)); OnChanged(nameof(Secret)); OnChanged(nameof(Notes)); CloseDetails(); Search = ""; SelectedFilter = CategoryFilters[0]; SelectedSort = SortOptions[0]; Mode = _vault.HasVault ? "Unlock" : "Welcome"; OnChanged(nameof(CanUseBiometric)); OnChanged(nameof(CanEnableBiometric)); OnChanged(nameof(CanDisableBiometric)); }
    private void ClearSensitiveBacking() { _selected = null; _revealed = false; _editing = false; _newPassword = ""; _masterPassword = ""; _confirmation = ""; _username = ""; _secret = ""; _notes = ""; }
    private void ClearAuth() { MasterPassword = ""; Confirmation = ""; Acknowledged = false; }
    private void ClearDraft() { Title = Username = Secret = Location = Notes = ""; _category = CredentialCategory.Website; OnChanged(nameof(SelectedCategory)); }
    private void Set<T>(ref T field, T value, [CallerMemberName] string? name = null) { if (EqualityComparer<T>.Default.Equals(field, value)) return; field = value; OnChanged(name); }
    private void OnChanged([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    public sealed record CategoryOption(CredentialCategory Value, string Name);
    public sealed record CategoryFilter(CredentialCategory? Value, string Name);
    public enum SortOrder { UsernameAscending, UsernameDescending, Category }
    public sealed record SortOption(SortOrder Value, string Name);
}
