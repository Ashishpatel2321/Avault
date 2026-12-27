using Microsoft.Extensions.DependencyInjection;

using PasswordVault.Infrastructure;

namespace PasswordVault;

public partial class App : Application
{
	public App()
	{
		InitializeComponent();
	}

	protected override Window CreateWindow(IActivationState? activationState)
	{
		return new Window(new AppShell());
	}

	protected override void OnSleep()
	{
		try { MauiProgram.Services.GetRequiredService<BackgroundDraftCoordinator>().NotifyBackgrounding(); }
		finally { MauiProgram.Services.GetRequiredService<IVaultSession>().Lock(); }
		base.OnSleep();
	}
}
