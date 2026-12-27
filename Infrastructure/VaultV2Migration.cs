using System.Security.Cryptography;
using System.Text.Json;
using PasswordVault.Core.Models;

namespace PasswordVault.Infrastructure;

// Prototype for synthetic tests only. It deliberately retains v1 and is not a rollout coordinator.
internal static class VaultV2Migration
{
    private static readonly SemaphoreSlim Gate = new(1, 1);

    internal static async Task StageAndVerifyAsync(EncryptedVaultStorage legacy, string target, string password, CancellationToken ct = default, Func<string, Task>? fault = null, Action<string, string>? commit = null)
    {
        await Gate.WaitAsync(ct);
        string? stage = null;
        byte[]? bytes = null;
        VaultDocument? original = null;
        try
        {
            if (File.Exists(target)) throw new IOException("Destination already exists.");
            original = await legacy.UnlockForGenerationAsync(password, legacy.Generation, true, ct);
            bytes = await VaultV2Codec.CreateAsync(password, original, ct);
            var directory = Path.GetDirectoryName(Path.GetFullPath(target))!;
            Directory.CreateDirectory(directory);
            stage = Path.Combine(directory, ".vault-v2-" + Guid.NewGuid().ToString("N") + ".stage");
            await using (var stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await stream.WriteAsync(bytes, ct);
                await stream.FlushAsync(ct);
                stream.Flush(true);
            }
            if (fault is not null) await fault("staged");
            var staged = await ReadBoundedAsync(stage, ct);
            EnsureEquivalent(original, await VaultV2Codec.OpenAsync(password, staged, ct));
            ct.ThrowIfCancellationRequested();
            if (fault is not null) await fault("before-commit");
            // Never replace an existing destination. V1 is deliberately retained.
            if (commit is null) File.Move(stage, target); else commit(stage, target);
            stage = null;
            if (fault is not null) await fault("after-commit");
            var committed = await ReadBoundedAsync(target, ct);
            EnsureEquivalent(original, await VaultV2Codec.OpenAsync(password, committed, ct));
        }
        finally
        {
            legacy.Lock();
            if (original is not null) Clear(original);
            if (bytes is not null) CryptographicOperations.ZeroMemory(bytes);
            if (stage is not null && File.Exists(stage)) File.Delete(stage);
            Gate.Release();
        }
    }

    private static async Task<byte[]> ReadBoundedAsync(string path, CancellationToken ct)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        var length = stream.Length;
        if (length < 0 || length > VaultV2Codec.MaxBytes) throw new VaultAccessException();
        var bytes = new byte[checked((int)length)];
        try { await stream.ReadExactlyAsync(bytes, ct); }
        catch (EndOfStreamException) { throw new VaultAccessException(); }
        if (await stream.ReadAsync(new byte[1], ct) != 0) throw new VaultAccessException();
        return bytes;
    }

    private static void EnsureEquivalent(VaultDocument original, VaultDocument migrated)
    {
        var first = JsonSerializer.SerializeToUtf8Bytes(original);
        var second = JsonSerializer.SerializeToUtf8Bytes(migrated);
        try { if (!first.AsSpan().SequenceEqual(second)) throw new VaultAccessException(); }
        finally { CryptographicOperations.ZeroMemory(first); CryptographicOperations.ZeroMemory(second); Clear(migrated); }
    }

    private static void Clear(VaultDocument document) => document.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
}
