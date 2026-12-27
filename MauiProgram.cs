using PasswordVault.Infrastructure;
using PasswordVault.ViewModels;

namespace PasswordVault;

public static class MauiProgram
{
	public static IServiceProvider Services { get; private set; } = null!;
	public static MauiApp CreateMauiApp()
	{
		var builder = MauiApp.CreateBuilder();
		builder
			.UseMauiApp<App>()
			.ConfigureFonts(fonts =>
			{
				fonts.AddFont("OpenSans-Regular.ttf", "OpenSansRegular");
				fonts.AddFont("OpenSans-Semibold.ttf", "OpenSansSemibold");
			});
		builder.Services.AddSingleton<IVaultStorage, HybridVaultStorage>();
		builder.Services.AddSingleton<IVaultService, VaultService>();
		builder.Services.AddSingleton<IVaultSession, VaultSession>();
		builder.Services.AddSingleton<BackgroundDraftCoordinator>();
		builder.Services.AddSingleton<IClipboardService, PasswordVault.Platforms.Android.SensitiveClipboardService>();
		builder.Services.AddSingleton<IBiometricKeyService, PasswordVault.Platforms.Android.AndroidBiometricKeyService>();
		builder.Services.AddTransient<MainViewModel>();

		var app = builder.Build();
		Services = app.Services;
		return app;
	}
}
