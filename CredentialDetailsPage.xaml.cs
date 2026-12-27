using PasswordVault.Infrastructure;
using PasswordVault.ViewModels;
using Microsoft.Extensions.DependencyInjection;

namespace PasswordVault;

public partial class CredentialDetailsPage : ContentPage
{
    private readonly MainViewModel _viewModel;
    private readonly IVaultSession _session;
    private readonly long _generation;
    private readonly Guid _credentialId;
    public CredentialDetailsPage(MainViewModel viewModel)
    {
        _viewModel = viewModel;
        _session = MauiProgram.Services.GetRequiredService<IVaultSession>();
        _generation = _session.Generation;
        _credentialId = _viewModel.Selected?.Id ?? Guid.Empty;
        InitializeComponent();
        BindingContext = _viewModel;
        _session.Locked += OnLocked;
    }
    protected override void OnDisappearing() { KeyboardDismissal.Hide(); base.OnDisappearing(); _session.Locked -= OnLocked; _session.TryAccess(_generation, _ => _viewModel.CloseDetails()); }
    protected override async void OnAppearing() { base.OnAppearing(); if (!_session.IsUnlocked && Navigation.NavigationStack.Contains(this)) await Navigation.PopAsync(false); }
    private void OnLocked(object? sender, EventArgs e) { var generation = _session.Generation; MainThread.BeginInvokeOnMainThread(async () => { if (_session.Generation == generation && !_session.IsUnlocked && Navigation.NavigationStack.Contains(this)) await Navigation.PopAsync(false); }); }
    private bool IsCurrent => _session.Generation == _generation && _session.IsUnlocked;
    private async void OnCopyUsername(object? sender, EventArgs e) { await _viewModel.CopyAsync(_generation, _credentialId, false); }
    private async void OnCopyPassword(object? sender, EventArgs e) { await _viewModel.CopyAsync(_generation, _credentialId, true); }
    private void OnReveal(object? sender, EventArgs e) => _session.TryAccess(_generation, _ => _viewModel.Revealed = !_viewModel.Revealed);
    private void OnEdit(object? sender, EventArgs e) => _session.TryAccess(_generation, _ => { _viewModel.Revealed = false; _viewModel.Editing = true; });
    private void OnCancelEdit(object? sender, EventArgs e) { KeyboardDismissal.Hide(); _session.TryAccess(_generation, _ => { _viewModel.NewPassword = ""; _viewModel.Editing = false; }); }
    private void OnPasswordChanged(object? sender, TextChangedEventArgs e) => _session.TryAccess(_generation, _ => _viewModel.NewPassword = e.NewTextValue ?? "");
    private async void OnSavePassword(object? sender, EventArgs e) { var operation = _viewModel.SavePasswordForSession(_generation, _credentialId); if (operation is not null) { await operation; if (!_viewModel.Editing) KeyboardDismissal.Hide(); } }
    private async void OnDelete(object? sender, EventArgs e)
    {
        if (!IsCurrent || !await DisplayAlertAsync("Delete Credential?", "This credential will be permanently deleted. This action cannot be undone.", "Delete", "Cancel")) return;
        var operation = _viewModel.DeleteForSession(_generation, _credentialId);
        if (operation is not null && await operation && IsCurrent && Navigation.NavigationStack.Contains(this)) await Navigation.PopAsync();
    }
}
