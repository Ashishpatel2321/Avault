using Android.Content;
using Android.Hardware.Biometrics;
using Android.OS;
using Android.Security.Keystore;
using Java.Security;
using Javax.Crypto;
using Javax.Crypto.Spec;
using PasswordVault.Infrastructure;

namespace PasswordVault.Platforms.Android;

public sealed class AndroidBiometricKeyService : IBiometricKeyService
{
    private const string Prefix = "passwordvault-biometric-";
    private static string Alias(byte[] id) => Prefix + Convert.ToHexString(id);
    private static KeyStore Store() { var store = KeyStore.GetInstance("AndroidKeyStore")!; store.Load(null); return store; }
    public bool IsAvailable
    {
        get
        {
            try { var manager = (BiometricManager?)global::Android.App.Application.Context.GetSystemService(Context.BiometricService); return manager?.CanAuthenticate((int)BiometricManagerAuthenticators.BiometricStrong) == BiometricCode.Success; }
            catch { return false; }
        }
    }
    public Task<byte[]> WrapAsync(byte[] id, byte[] aad, byte[] root, CancellationToken ct) => MainThread.InvokeOnMainThreadAsync(async () =>
    {
        var alias = Alias(id); var store = Store(); if (store.ContainsAlias(alias)) throw new InvalidOperationException("Key already exists.");
        var generator = KeyGenerator.GetInstance(KeyProperties.KeyAlgorithmAes, "AndroidKeyStore")!;
        var spec = new KeyGenParameterSpec.Builder(alias, KeyStorePurpose.Encrypt | KeyStorePurpose.Decrypt)
            .SetBlockModes(KeyProperties.BlockModeGcm).SetEncryptionPaddings(KeyProperties.EncryptionPaddingNone)
            .SetKeySize(256).SetUserAuthenticationRequired(true).SetUserAuthenticationParameters(0, (int)KeyPropertiesAuthType.BiometricStrong)
            .SetInvalidatedByBiometricEnrollment(true).SetRandomizedEncryptionRequired(true).Build();
        var created = false;
        try
        {
            generator.Init(spec); var key = generator.GenerateKey()!; created = true;
            var cipher = Cipher.GetInstance("AES/GCM/NoPadding")!; cipher.Init(CipherMode.EncryptMode, key);
            var iv = cipher.GetIV()!; if (iv.Length != 12) throw new InvalidOperationException("Unexpected nonce length.");
            var authorized = await AuthenticateAsync(cipher, ct); authorized.UpdateAAD(aad); var encrypted = authorized.DoFinal(root)!;
            if (encrypted.Length != 48) throw new InvalidOperationException("Unexpected envelope length.");
            return iv.Concat(encrypted).ToArray();
        }
        catch { if (created) DeleteKey(id); throw; }
    });
    public Task<byte[]> UnwrapAsync(byte[] id, byte[] aad, byte[] wrapped, CancellationToken ct) => MainThread.InvokeOnMainThreadAsync(async () =>
    {
        if (wrapped.Length != 60) throw new InvalidOperationException("Invalid envelope.");
        var key = Store().GetKey(Alias(id), null) ?? throw new InvalidOperationException("Biometric key unavailable.");
        var cipher = Cipher.GetInstance("AES/GCM/NoPadding")!; cipher.Init(CipherMode.DecryptMode, key, new GCMParameterSpec(128, wrapped[..12]));
        var authorized = await AuthenticateAsync(cipher, ct); authorized.UpdateAAD(aad); return authorized.DoFinal(wrapped[12..])!;
    });
    public void DeleteKey(byte[] id) { try { Store().DeleteEntry(Alias(id)); } catch { } }
    private static async Task<Cipher> AuthenticateAsync(Cipher cipher, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested(); var activity = Platform.CurrentActivity ?? throw new InvalidOperationException("No foreground activity.");
        var signal = new CancellationSignal(); var result = new TaskCompletionSource<Cipher>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var registration = ct.Register(() => { try { signal.Cancel(); } catch { } result.TrySetCanceled(ct); });
        var prompt = new BiometricPrompt.Builder(activity).SetTitle("Unlock vault").SetSubtitle("Authenticate with a strong biometric")
            .SetAllowedAuthenticators((int)BiometricManagerAuthenticators.BiometricStrong)
            .SetNegativeButton("Cancel", activity.MainExecutor!, new CancelListener(signal, result)).Build();
        prompt.Authenticate(new BiometricPrompt.CryptoObject(cipher), signal, activity.MainExecutor!, new Callback(result));
        return await result.Task;
    }
    private sealed class Callback(TaskCompletionSource<Cipher> completion) : BiometricPrompt.AuthenticationCallback
    {
        public override void OnAuthenticationSucceeded(BiometricPrompt.AuthenticationResult? result) { var cipher = result?.CryptoObject?.Cipher; if (cipher is null) completion.TrySetException(new InvalidOperationException("Missing authorized cipher.")); else completion.TrySetResult(cipher); }
        public override void OnAuthenticationError(BiometricErrorCode errorCode, Java.Lang.ICharSequence? errString) => completion.TrySetException(new System.OperationCanceledException("Biometric authentication was not completed."));
    }
    private sealed class CancelListener(CancellationSignal signal, TaskCompletionSource<Cipher> completion) : Java.Lang.Object, IDialogInterfaceOnClickListener
    {
        public void OnClick(IDialogInterface? dialog, int which) { signal.Cancel(); completion.TrySetException(new System.OperationCanceledException("Biometric authentication cancelled.")); }
    }
}
