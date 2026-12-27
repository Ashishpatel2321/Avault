using Microsoft.Extensions.DependencyInjection;
using PasswordVault.ViewModels;
using PasswordVault.Core.Models;

namespace PasswordVault;

public partial class MainPage : ContentPage
{
    public MainPage()
    {
        InitializeComponent();
        BindingContext = MauiProgram.Services.GetRequiredService<MainViewModel>();
        ((MainViewModel)BindingContext).PropertyChanged += OnViewModelChanged;
    }

    private void OnViewModelChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName != nameof(MainViewModel.Mode)) return;
        KeyboardDismissal.Hide();
        if (!((MainViewModel)BindingContext).IsDashboard) FilterPanel.IsVisible = false;
    }
    private void OnFilter(object? sender, EventArgs e) { KeyboardDismissal.Hide(); FilterPanel.IsVisible = !FilterPanel.IsVisible; }

    private void OnCreateVault(object? sender, EventArgs e) => ((MainViewModel)BindingContext).BeginSetup();
    private void OnSettings(object? sender, EventArgs e) => ((MainViewModel)BindingContext).OpenSettings();
    private void OnCloseSettings(object? sender, EventArgs e) => ((MainViewModel)BindingContext).CloseSettings();

    private async void OnCredentialSelected(object? sender, SelectionChangedEventArgs e)
    {
        if (sender is CollectionView list) list.SelectedItem = null;
        if (e.CurrentSelection.FirstOrDefault() is CredentialSummary credential && ((MainViewModel)BindingContext).OpenDetails(credential.Id))
        {
            KeyboardDismissal.Hide();
            await Navigation.PushAsync(new CredentialDetailsPage((MainViewModel)BindingContext));
        }
    }
}
