using Android.App;
using Android.Content.PM;
using Android.OS;
using Android.Views;

namespace PasswordVault;

[Activity(Theme = "@style/Maui.SplashTheme", MainLauncher = true, LaunchMode = LaunchMode.SingleTop, ConfigurationChanges = ConfigChanges.ScreenSize | ConfigChanges.Orientation | ConfigChanges.UiMode | ConfigChanges.ScreenLayout | ConfigChanges.SmallestScreenSize | ConfigChanges.Density)]
public class MainActivity : MauiAppCompatActivity
{
	public override bool DispatchTouchEvent(MotionEvent? e)
	{
		if (e?.ActionMasked == MotionEventActions.Down) MauiProgram.Services.GetService<PasswordVault.Infrastructure.IVaultSession>()?.Touch();
		return base.DispatchTouchEvent(e);
	}
	public override bool DispatchKeyEvent(KeyEvent? e)
	{
		if (e?.Action == KeyEventActions.Down) MauiProgram.Services.GetService<PasswordVault.Infrastructure.IVaultSession>()?.Touch();
		return base.DispatchKeyEvent(e);
	}
	protected override void OnCreate(Bundle? savedInstanceState)
	{
		base.OnCreate(savedInstanceState);
		Window?.SetFlags(WindowManagerFlags.Secure, WindowManagerFlags.Secure);
	}
}
