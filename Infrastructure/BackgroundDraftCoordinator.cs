namespace PasswordVault.Infrastructure;

using System.Security.Cryptography;

// Process-scoped encrypted draft; the active view model supplies the pre-lock snapshot.
public sealed class BackgroundDraftCoordinator
{
    private readonly object _gate = new();
    private object? _owner;
    private Action? _capture;
    private byte[]? _protectedDraft;
    private bool _failed;

    public void Register(object owner, Action capture) { lock (_gate) { _owner = owner; _capture = capture; } }
    public void NotifyBackgrounding() { Action? capture; lock (_gate) capture = _capture; capture?.Invoke(); }
    public bool IsCurrent(object owner) { lock (_gate) return ReferenceEquals(_owner, owner); }
    public void Store(object owner, byte[] encrypted)
    {
        lock (_gate)
        {
            if (!ReferenceEquals(_owner, owner)) { CryptographicOperations.ZeroMemory(encrypted); return; }
            ClearCore(); _protectedDraft = encrypted;
        }
    }
    public void MarkFailed(object owner) { lock (_gate) { if (ReferenceEquals(_owner, owner)) { ClearCore(); _failed = true; } } }
    public (byte[]? Bytes, bool Failed) Take(object owner)
    {
        lock (_gate) { if (!ReferenceEquals(_owner, owner)) return (null, false); var result = (_protectedDraft, _failed); _protectedDraft = null; _failed = false; return result; }
    }
    public void Clear(object owner) { lock (_gate) { if (ReferenceEquals(_owner, owner)) ClearCore(); } }
    private void ClearCore() { if (_protectedDraft is not null) CryptographicOperations.ZeroMemory(_protectedDraft); _protectedDraft = null; _failed = false; }
}
