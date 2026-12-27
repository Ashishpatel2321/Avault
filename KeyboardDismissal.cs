namespace PasswordVault;

internal static class KeyboardDismissal
{
    public static void Hide()
    {
#if ANDROID
        var activity = Microsoft.Maui.ApplicationModel.Platform.CurrentActivity;
        var focused = activity?.CurrentFocus;
        if (focused is null) return;
        var input = activity?.GetSystemService(Android.Content.Context.InputMethodService) as Android.Views.InputMethods.InputMethodManager;
        input?.HideSoftInputFromWindow(focused.WindowToken, Android.Views.InputMethods.HideSoftInputFlags.None);
        focused.ClearFocus();
#endif
    }
}
