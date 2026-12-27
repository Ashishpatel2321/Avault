using Android.Content;
using Android.OS;
using PasswordVault.Infrastructure;

namespace PasswordVault.Platforms.Android;

public sealed class SensitiveClipboardService : IClipboardService
{
    private readonly ClipboardManager _clipboard = (ClipboardManager)global::Android.App.Application.Context.GetSystemService(Context.ClipboardService)!;
    public Task CopyAsync(IVaultSession session, long generation, Guid id, bool password) => MainThread.InvokeOnMainThreadAsync(() =>
        session.TryAccess(generation, document =>
        {
            var credential = document.Credentials.FirstOrDefault(c => c.Id == id);
            if (credential is null) return;
            var clip = ClipData.NewPlainText("credential", password ? credential.Password : credential.Username)!;
            if (Build.VERSION.SdkInt >= BuildVersionCodes.N)
            {
                var extras = new PersistableBundle();
                extras.PutBoolean("android.content.extra.IS_SENSITIVE", true);
                clip.Description!.Extras = extras;
            }
            _clipboard.PrimaryClip = clip;
        }));
}
