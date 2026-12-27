using PasswordVault.Core.Models;

namespace PasswordVault.Infrastructure;

public sealed class VaultSession : IVaultSession
{
    private readonly object _gate = new();
    private Timer? _timer;
    private long _generation;
    private long _lastActivity;
    private readonly TimeSpan _idleTimeout;
    private readonly TimeProvider _clock;
    public VaultSession() : this(TimeSpan.FromSeconds(120), TimeProvider.System) { }
    internal VaultSession(TimeSpan idleTimeout) : this(idleTimeout, TimeProvider.System) { }
    internal VaultSession(TimeSpan idleTimeout, TimeProvider clock) { if (idleTimeout <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(idleTimeout)); _idleTimeout = idleTimeout; _clock = clock; }
    public long Generation { get { lock (_gate) return _generation; } }
    private VaultDocument? _current;
    public VaultDocument? Current { get { lock (_gate) return _current; } private set => _current = value; }
    public bool IsUnlocked => Current is not null;
    public event EventHandler? Locked;

    public void Start(VaultDocument document)
    {
        lock (_gate) { Current = document; _lastActivity = _clock.GetTimestamp(); _timer ??= new Timer(_ => CheckExpiry()); _timer.Change(_idleTimeout, Timeout.InfiniteTimeSpan); }
    }
    public bool TryStart(VaultDocument document, long generation)
    {
        lock (_gate) { if (_generation != generation) return false; Start(document); return true; }
    }
    public bool TryReplace(VaultDocument document, long generation)
    {
        lock (_gate) { if (_generation != generation || Current is null) return false; Current = document; return true; }
    }
    public bool TryAccess(long generation, Action<VaultDocument> action)
    {
        lock (_gate) { if (_generation != generation || Current is null) return false; action(Current); return true; }
    }
    public bool TryWhileLocked(long generation, Action action)
    {
        lock (_gate) { if (_generation != generation || Current is not null) return false; action(); return true; }
    }
    public void Touch() { lock (_gate) { if (Current is not null) { _lastActivity = _clock.GetTimestamp(); _timer?.Change(_idleTimeout, Timeout.InfiniteTimeSpan); } } }
    internal void CheckExpiry()
    {
        lock (_gate)
        {
            if (Current is null) return;
            var remaining = _idleTimeout - _clock.GetElapsedTime(_lastActivity);
            if (remaining > TimeSpan.Zero) { _timer?.Change(remaining, Timeout.InfiniteTimeSpan); return; }
            Lock();
        }
    }
    public void Lock()
    {
        lock (_gate) { Clear(); Locked?.Invoke(this, EventArgs.Empty); }
    }
    public bool TryLock(long generation)
    {
        lock (_gate) { if (_generation != generation) return false; Clear(); Locked?.Invoke(this, EventArgs.Empty); return true; }
    }
    private void Clear() { _generation++; Current?.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; }); Current = null; _timer?.Change(Timeout.Infinite, Timeout.Infinite); }
}
