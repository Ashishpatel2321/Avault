// Desktop tests isolate the MAUI app-data location; production uses MAUI FileSystem.
internal static class FileSystem
{
    public static string AppDataDirectory { get; set; } = string.Empty;
}

internal sealed class Preferences
{
    private readonly Dictionary<string, object> _values = new();
    public static Preferences Default { get; } = new();
    public T Get<T>(string key, T fallback) => _values.TryGetValue(key, out var value) ? (T)value : fallback;
    public void Set<T>(string key, T value) where T : notnull => _values[key] = value;
    public void Remove(string key) => _values.Remove(key);
    public void Clear() => _values.Clear();
}

public sealed class Command(Action action) { public void Execute() => action(); }
internal static class MainThread
{
    public static readonly Queue<Action> Pending = new();
    public static void BeginInvokeOnMainThread(Action action) => Pending.Enqueue(action);
    public static void Drain() { while (Pending.TryDequeue(out var action)) action(); }
}
internal sealed class AppInfo { public static AppInfo Current { get; } = new(); public string VersionString => "test"; }
