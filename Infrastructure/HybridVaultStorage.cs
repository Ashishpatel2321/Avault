using System.Security.Cryptography;
using PasswordVault.Core.Models;

namespace PasswordVault.Infrastructure;

internal sealed class VaultCommitUncertainException : IOException
{
    internal VaultCommitUncertainException() : base("Vault state must be reopened.") { }
}

// Dispatches existing v1 vaults to the legacy implementation; creates new vaults as v2.
public sealed class HybridVaultStorage : IVaultStorage
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, byte> ActiveStages = new(StringComparer.OrdinalIgnoreCase);
    private readonly EncryptedVaultStorage _legacy;
    private readonly string _path, _oldPath;
    public HybridVaultStorage() : this(Path.Combine(FileSystem.AppDataDirectory, "vault.pvlt"), DefaultPath()) { }
    internal HybridVaultStorage(string oldPath, string path) { _oldPath = oldPath; _path = path; _legacy = new EncryptedVaultStorage(oldPath); }
    private static string DefaultPath()
    {
#if ANDROID
        return Path.Combine(global::Android.App.Application.Context.NoBackupFilesDir!.AbsolutePath, "vault.pvlt");
#else
        return Path.Combine(FileSystem.AppDataDirectory, "vault.pvlt");
#endif
    }
    private readonly object _gate = new();
    private byte[]? _root, _hash;
    private string BackupPath => _path + ".backup";
    private string SaveStage => _path + ".save.stage";
    internal Action<string>? BeforePathProbe { get; set; }
    private bool _v1;
    private long _generation;
    internal Func<Task>? BeforeSaveCommit { get; set; }
    internal Func<Task>? AfterSaveCommit { get; set; }
    internal Func<Task>? AfterSaveCleanup { get; set; }
    internal long Generation { get { lock (_gate) return _generation; } }
    private bool Present(string path)
    {
        BeforePathProbe?.Invoke(path);
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException)
        {
            var parent = Path.GetDirectoryName(path);
            if (parent is not null && Present(parent) && !File.GetAttributes(parent).HasFlag(FileAttributes.Directory)) throw new IOException("Storage parent is not a directory.");
            return false;
        }
    }
    public bool Exists() => Present(_path) || Present(_oldPath) || Present(BackupPath) || HasOrphans();
    private bool HasOrphans()
    {
        var directory = Path.GetDirectoryName(_path)!;
        if (!Present(directory)) return false;
        return Directory.EnumerateFiles(directory, ".vault-v2-*.stage").Any(p => !ActiveStages.ContainsKey(p)) || Directory.EnumerateFiles(directory, "vault.pvlt.*.new").Any(p => !ActiveStages.ContainsKey(p)) || (Present(SaveStage) && !ActiveStages.ContainsKey(SaveStage));
    }
    public void Lock() { lock (_gate) { _generation++; if (_root is not null) CryptographicOperations.ZeroMemory(_root); _root = null; _hash = null; _v1 = false; _legacy.Lock(); } }
    // Drafts are process-local only; derive a separate key from the authenticated vault root.
    internal byte[] TransformDraft(byte[] input, bool protect)
    {
        const int saltLength = 32, nonceLength = 12, tagLength = 16;
        byte[]? key = null;
        byte[]? output = null;
        lock (_gate)
        {
            if (_root is null || _v1) throw new InvalidOperationException("Vault is not unlocked for temporary drafts.");
            if (!protect && input.Length < saltLength + nonceLength + tagLength) throw new CryptographicException("Invalid temporary draft.");
            var salt = protect ? RandomNumberGenerator.GetBytes(saltLength) : input.AsSpan(0, saltLength).ToArray();
            var nonce = protect ? RandomNumberGenerator.GetBytes(nonceLength) : input.AsSpan(saltLength, nonceLength).ToArray();
            try
            {
                key = HKDF.DeriveKey(HashAlgorithmName.SHA256, _root, 32, salt, "PasswordVault/transient-add-draft/v1"u8.ToArray());
                using var aes = new AesGcm(key, tagLength);
                if (protect)
                {
                    output = new byte[saltLength + nonceLength + input.Length + tagLength];
                    salt.CopyTo(output, 0); nonce.CopyTo(output, saltLength);
                    aes.Encrypt(nonce, input, output.AsSpan(saltLength + nonceLength, input.Length), output.AsSpan(saltLength + nonceLength + input.Length, tagLength));
                }
                else
                {
                    var length = input.Length - saltLength - nonceLength - tagLength;
                    output = new byte[length];
                    try { aes.Decrypt(nonce, input.AsSpan(saltLength + nonceLength, length), input.AsSpan(saltLength + nonceLength + length, tagLength), output); }
                    catch { CryptographicOperations.ZeroMemory(output); throw; }
                }
                return output;
            }
            finally { if (key is not null) CryptographicOperations.ZeroMemory(key); }
        }
    }
    public Task CreateAsync(string password, VaultDocument document, CancellationToken cancellationToken = default) => CreateForGenerationAsync(password, document, Generation, cancellationToken);
    internal async Task CreateForGenerationAsync(string password, VaultDocument document, long expectedGeneration, CancellationToken cancellationToken = default)
    {
        long generation; lock (_gate) { if (_generation != expectedGeneration) throw new OperationCanceledException(); if (Exists()) throw new IOException("Vault already exists."); generation = _generation; }
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var bytes = await VaultV2Codec.CreateAsync(password, document, cancellationToken);
        var (_, key) = await VaultV2Codec.OpenSessionAsync(password, bytes, cancellationToken);
        try { await CommitAsync(bytes, null, generation, cancellationToken); lock (_gate) { if (_generation != generation) throw new OperationCanceledException(); _root = key; key = Array.Empty<byte>(); _hash = SHA256.HashData(bytes); } }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
    public Task<VaultDocument> UnlockAsync(string password, CancellationToken cancellationToken = default) => UnlockForGenerationAsync(password, Generation, cancellationToken);
    internal async Task<VaultDocument> UnlockForGenerationAsync(string password, long expectedGeneration, CancellationToken cancellationToken = default)
    {
        long generation, legacyGeneration; lock (_gate) { generation = _generation; if (generation != expectedGeneration) throw new OperationCanceledException(); legacyGeneration = _legacy.Generation; }
        await RecoverOrphansAsync(password, generation, cancellationToken);
        if (!string.Equals(_oldPath, _path, StringComparison.OrdinalIgnoreCase) && Present(_oldPath))
        {
            if (Present(_path)) await RecoverTransferAsync(password, generation, cancellationToken);
            else await TransferAsync(password, generation, cancellationToken);
        }
        var bytes = await ReadAsync(cancellationToken);
        if (bytes.Length >= 5 && bytes.AsSpan(0, 5).SequenceEqual("PVLT2"u8))
        {
            var (document, key) = await VaultV2Codec.OpenSessionAsync(password, bytes, cancellationToken);
            lock (_gate) { if (_generation != generation) { CryptographicOperations.ZeroMemory(key); document.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; }); throw new OperationCanceledException(); } _root = key; _hash = SHA256.HashData(bytes); _v1 = false; }
            return document;
        }
        var legacyDocument = await _legacy.UnlockForGenerationAsync(password, legacyGeneration, cancellationToken);
        lock (_gate) { if (_generation != generation) { legacyDocument.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; }); throw new OperationCanceledException(); } _v1 = true; }
        return legacyDocument;
    }
    internal Func<Task>? BeforeTransferCommit { get; set; }
    internal Func<Task>? AfterTransferCommit { get; set; }
    private async Task RecoverOrphansAsync(string password, long generation, CancellationToken ct)
    {
        var directory = Path.GetDirectoryName(_path)!;
        if (!Present(directory)) return;
        var otherStages = Directory.EnumerateFiles(directory, ".vault-v2-*.stage").Concat(Directory.EnumerateFiles(directory, "vault.pvlt.*.new")).Where(p => !ActiveStages.ContainsKey(p)).ToArray();
        var activeSave = ActiveStages.ContainsKey(SaveStage) && Present(SaveStage);
        var hasStage = !activeSave && Present(SaveStage);
        var hasBackup = !activeSave && Present(BackupPath);
        if (!hasStage && !hasBackup && otherStages.Length == 0) return;
        var hasTarget = Present(_path);
        if (!hasTarget && !hasBackup && !hasStage && otherStages.Length != 0 && !string.Equals(_oldPath, _path, StringComparison.OrdinalIgnoreCase) && Present(_oldPath))
        {
            await RecoverTransferStagesAsync(password, generation, otherStages, ct);
            return;
        }
        if (!hasTarget && (!hasBackup || hasStage || otherStages.Length != 0)) throw new VaultAccessException();
        var canonical = await ReadBoundedAsync(hasTarget ? _path : BackupPath, ct);
        var document = await VaultV2Codec.OpenAsync(password, canonical, ct);
        document.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
        byte[]? backup = null;
        if (hasBackup && hasTarget)
        {
            backup = await ReadBoundedAsync(BackupPath, ct);
            if (!canonical.AsSpan().StartsWith(backup))
            {
                var previous = await VaultV2Codec.OpenAsync(password, backup, ct);
                previous.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
                if (backup.Length < 117 || canonical.Length < 117 || !backup.AsSpan(13, 16).SequenceEqual(canonical.AsSpan(13, 16))) throw new VaultAccessException();
                if (!backup.AsSpan(0, 117).SequenceEqual(canonical.AsSpan(0, 117)))
                {
                    var (oldDocument, oldRoot) = await VaultV2Codec.OpenSessionAsync(password, backup, ct);
                    try
                    {
                        var (newDocument, newRoot) = await VaultV2Codec.OpenSessionAsync(password, canonical, ct);
                        try { if (!CryptographicOperations.FixedTimeEquals(oldRoot, newRoot)) throw new VaultAccessException(); }
                        finally { CryptographicOperations.ZeroMemory(newRoot); newDocument.Credentials.ForEach(c => { c.Password = ""; c.Notes = null; }); }
                    }
                    finally { CryptographicOperations.ZeroMemory(oldRoot); oldDocument.Credentials.ForEach(c => { c.Password = ""; c.Notes = null; }); }
                }
                if (hasStage) throw new VaultAccessException();
            }
        }
        foreach (var stage in otherStages)
            if (!(await ReadBoundedAsync(stage, ct)).AsSpan().SequenceEqual(canonical)) throw new VaultAccessException();
        lock (_gate)
        {
            ct.ThrowIfCancellationRequested(); if (_generation != generation) throw new OperationCanceledException();
            if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(canonical), HashFile(hasTarget ? _path : BackupPath))) throw new VaultAccessException();
            if (backup is not null && !CryptographicOperations.FixedTimeEquals(SHA256.HashData(backup), HashFile(BackupPath))) throw new VaultAccessException();
            foreach (var stage in otherStages) if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(canonical), HashFile(stage))) throw new VaultAccessException();
            if (!hasTarget) { File.Move(BackupPath, _path); SyncDestinationDirectory(); }
            if (hasStage) File.Delete(SaveStage);
            foreach (var stage in otherStages) File.Delete(stage);
            if (hasBackup && hasTarget) File.Delete(BackupPath);
            SyncDestinationDirectory();
        }
    }
    private async Task RecoverTransferStagesAsync(string password, long generation, string[] stages, CancellationToken ct)
    {
        var original = await ReadBoundedAsync(_oldPath, ct);
        VaultDocument? source = null;
        var hashes = new List<byte[]>();
        try
        {
            var isV2 = original.AsSpan().StartsWith("PVLT2"u8);
            source = isV2 ? await VaultV2Codec.OpenAsync(password, original, ct) : await _legacy.UnlockForGenerationAsync(password, _legacy.Generation, true, ct);
            var sourceJson = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(source);
            try
            {
                foreach (var stage in stages)
                {
                    var bytes = await ReadBoundedAsync(stage, ct);
                    var candidate = await VaultV2Codec.OpenAsync(password, bytes, ct);
                    var candidateJson = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(candidate);
                    try { if (!sourceJson.AsSpan().SequenceEqual(candidateJson) || (isV2 && !original.AsSpan().SequenceEqual(bytes))) throw new VaultAccessException(); }
                    finally { CryptographicOperations.ZeroMemory(candidateJson); candidate.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; }); }
                    hashes.Add(SHA256.HashData(bytes));
                }
            }
            finally { CryptographicOperations.ZeroMemory(sourceJson); }
            lock (_gate)
            {
                ct.ThrowIfCancellationRequested(); if (_generation != generation || Present(_path)) throw new OperationCanceledException();
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(original), HashFile(_oldPath))) throw new VaultAccessException();
                for (var i = 0; i < stages.Length; i++) if (!CryptographicOperations.FixedTimeEquals(hashes[i], HashFile(stages[i]))) throw new VaultAccessException();
                foreach (var stage in stages) File.Delete(stage);
                SyncDestinationDirectory();
            }
        }
        finally { _legacy.Lock(); source?.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; }); }
    }
    private async Task RecoverTransferAsync(string password, long generation, CancellationToken ct)
    {
        var source = await ReadBoundedAsync(_oldPath, ct);
        var target = await ReadBoundedAsync(_path, ct);
        var targetDocument = await VaultV2Codec.OpenAsync(password, target, ct);
        VaultDocument? sourceDocument = null;
        try
        {
            if (source.AsSpan().StartsWith("PVLT2"u8))
            {
                if (!source.AsSpan().SequenceEqual(target)) throw new VaultAccessException();
            }
            else
            {
                sourceDocument = await _legacy.UnlockForGenerationAsync(password, _legacy.Generation, true, ct);
                var left = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(sourceDocument);
                var right = System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(targetDocument);
                try { if (!left.AsSpan().SequenceEqual(right)) throw new VaultAccessException(); }
                finally { CryptographicOperations.ZeroMemory(left); CryptographicOperations.ZeroMemory(right); }
            }
            SyncDestinationDirectory();
            lock (_gate)
            {
                ct.ThrowIfCancellationRequested();
                if (_generation != generation) throw new OperationCanceledException();
                if (!CryptographicOperations.FixedTimeEquals(SHA256.HashData(source), HashFile(_oldPath)) || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(target), HashFile(_path))) throw new VaultAccessException();
                File.Delete(_oldPath);
            }
        }
        finally
        {
            _legacy.Lock();
            targetDocument.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
            sourceDocument?.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
        }
    }
    private async Task TransferAsync(string password, long generation, CancellationToken ct)
    {
        var original = await ReadBoundedAsync(_oldPath, ct);
        var sourceHash = SHA256.HashData(original);
        byte[]? committedHash = null;
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        void Commit(string stage, string destination)
        {
            lock (_gate)
            {
                ct.ThrowIfCancellationRequested();
                if (_generation != generation) throw new OperationCanceledException();
                if (Present(destination) || !Present(_oldPath) || !CryptographicOperations.FixedTimeEquals(sourceHash, HashFile(_oldPath))) throw new VaultAccessException();
                committedHash = HashFile(stage);
                File.Move(stage, destination);
            }
        }
        if (original.AsSpan().StartsWith("PVLT2"u8))
        {
            var verified = await VaultV2Codec.OpenAsync(password, original, ct);
            verified.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
            var stage = _path + "." + Guid.NewGuid().ToString("N") + ".new";
            try
            {
                await using (var stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.Asynchronous | FileOptions.WriteThrough)) { await stream.WriteAsync(original, ct); await stream.FlushAsync(ct); stream.Flush(true); }
                var stagedBytes = await ReadBoundedAsync(stage, ct);
                if (!CryptographicOperations.FixedTimeEquals(sourceHash, SHA256.HashData(stagedBytes))) throw new VaultAccessException();
                var reopened = await VaultV2Codec.OpenAsync(password, stagedBytes, ct);
                reopened.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
                if (BeforeTransferCommit is not null) await BeforeTransferCommit();
                Commit(stage, _path);
            }
            finally { if (File.Exists(stage)) File.Delete(stage); }
        }
        else
        {
            await VaultV2Migration.StageAndVerifyAsync(_legacy, _path, password, ct,
                async step => { if (step == "before-commit" && BeforeTransferCommit is not null) await BeforeTransferCommit(); }, Commit);
        }
        if (AfterTransferCommit is not null) await AfterTransferCommit();
        var committed = await ReadBoundedAsync(_path, ct);
        if (committedHash is null || !CryptographicOperations.FixedTimeEquals(committedHash, SHA256.HashData(committed))) throw new VaultAccessException();
        var final = await VaultV2Codec.OpenAsync(password, committed, ct);
        final.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
        SyncDestinationDirectory();
        lock (_gate)
        {
            ct.ThrowIfCancellationRequested();
            if (_generation != generation) throw new OperationCanceledException();
            if (!Present(_oldPath) || !CryptographicOperations.FixedTimeEquals(sourceHash, HashFile(_oldPath)) || !CryptographicOperations.FixedTimeEquals(committedHash, HashFile(_path))) throw new VaultAccessException();
            File.Delete(_oldPath);
        }
    }
    private void SyncDestinationDirectory()
    {
#if ANDROID
        var descriptor = global::Android.Systems.Os.Open(Path.GetDirectoryName(_path)!, global::Android.Systems.OsConstants.ORdonly, 0);
        try { global::Android.Systems.Os.Fsync(descriptor); }
        finally { global::Android.Systems.Os.Close(descriptor); }
#endif
    }
    private static async Task<byte[]> ReadBoundedAsync(string path, CancellationToken ct)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        if (stream.Length > VaultV2Codec.MaxBytes) throw new VaultAccessException();
        var bytes = new byte[checked((int)stream.Length)];
        try { await stream.ReadExactlyAsync(bytes, ct); } catch (EndOfStreamException) { throw new VaultAccessException(); }
        if (await stream.ReadAsync(new byte[1], ct) != 0) throw new VaultAccessException();
        return bytes;
    }
    private static byte[] HashFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length > VaultV2Codec.MaxBytes) throw new VaultAccessException();
        return SHA256.HashData(stream);
    }
    public Task SaveAsync(VaultDocument document, CancellationToken cancellationToken = default) => SaveForGenerationAsync(document, Generation, cancellationToken);
    internal bool BiometricConfigured()
    {
        try
        {
            if (!Present(_path)) return false;
            using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (stream.Length > VaultV2Codec.MaxBytes || stream.Length < 13) return false;
            var prefix = new byte[13]; stream.ReadExactly(prefix);
            return prefix.AsSpan(0, 8).SequenceEqual("PVLT2\0\0\0"u8) && prefix[12] == 1;
        }
        catch (Exception ex) when (ex is IOException or VaultAccessException or UnauthorizedAccessException) { return false; }
    }
    internal async Task<VaultDocument> UnlockBiometricAsync(IBiometricKeyService biometric, long generation, CancellationToken ct)
    {
        lock (_gate) { if (_generation != generation || _root is not null) throw new OperationCanceledException(); }
        if (Present(BackupPath) || HasOrphans() || (!string.Equals(_oldPath, _path, StringComparison.OrdinalIgnoreCase) && Present(_oldPath))) throw new VaultAccessException();
        var bytes = await ReadAsync(ct); var (document, key) = await VaultV2Codec.OpenBiometricAsync(bytes, biometric, ct);
        lock (_gate)
        {
            if (_generation != generation || _root is not null || !CryptographicOperations.FixedTimeEquals(SHA256.HashData(bytes), HashFile(_path))) { CryptographicOperations.ZeroMemory(key); document.Credentials.ForEach(c => { c.Password = ""; c.Notes = null; }); throw new OperationCanceledException(); }
            _root = key; _hash = SHA256.HashData(bytes); _v1 = false;
        }
        return document;
    }
    internal async Task SetBiometricAsync(string password, IBiometricKeyService biometric, bool enabled, long generation, CancellationToken ct)
    {
        var previous = await ReadAsync(ct); byte[] root, expected;
        lock (_gate)
        {
            if (_generation != generation || _root is null || _hash is null || !CryptographicOperations.FixedTimeEquals(_hash, SHA256.HashData(previous))) throw new VaultAccessException();
            root = _root.ToArray(); expected = _hash.ToArray();
        }
        var oldId = VaultV2Codec.HasBiometric(previous) ? VaultV2Codec.BiometricId(previous) : null;
        var newId = enabled ? RandomNumberGenerator.GetBytes(16) : null;
        var uncertain = false;
        var keyCreated = false;
        var committed = false;
        try
        {
            var output = await VaultV2Codec.RewriteBiometricAsync(password, previous, root, biometric, newId, ct, () => keyCreated = true);
            try { await CommitAsync(output, expected, generation, ct); committed = true; }
            catch (VaultCommitUncertainException) { uncertain = true; throw; }
            lock (_gate) { if (_generation == generation) _hash = SHA256.HashData(output); }
            if (oldId is not null) { try { biometric.DeleteKey(oldId); } catch { } }
        }
        catch { if (!uncertain && !committed && keyCreated && newId is not null) biometric.DeleteKey(newId); throw; }
        finally { CryptographicOperations.ZeroMemory(root); }
    }
    internal async Task SaveForGenerationAsync(VaultDocument document, long expectedGeneration, CancellationToken cancellationToken = default)
    {
        long generation; bool v1; long legacyGeneration; lock (_gate) { generation = _generation; if (generation != expectedGeneration) throw new OperationCanceledException(); v1 = _v1; legacyGeneration = _legacy.Generation; }
        if (v1) { await _legacy.SaveForGenerationAsync(document, legacyGeneration, cancellationToken); return; }
        var previous = await ReadAsync(cancellationToken);
        byte[] output, expected;
        lock (_gate)
        {
            if (_generation != generation || _root is null || _hash is null || !CryptographicOperations.FixedTimeEquals(_hash, SHA256.HashData(previous))) throw new VaultAccessException();
            expected = _hash.ToArray(); output = VaultV2Codec.SaveSnapshot(previous, _root, document);
        }
        var outputHash = SHA256.HashData(output);
        await CommitAsync(output, expected, generation, cancellationToken);
        lock (_gate) { if (_generation == generation) _hash = outputHash; }
    }
    public Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    private async Task<byte[]> ReadAsync(CancellationToken ct)
    {
        await using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        if (stream.Length > VaultV2Codec.MaxBytes) throw new VaultAccessException();
        var result = new byte[checked((int)stream.Length)];
        try { await stream.ReadExactlyAsync(result, ct); } catch (EndOfStreamException) { throw new VaultAccessException(); }
        if (await stream.ReadAsync(new byte[1], ct) != 0) throw new VaultAccessException();
        return result;
    }
    private async Task CommitAsync(byte[] bytes, byte[]? expected, long generation, CancellationToken ct)
    {
        var stage = expected is null ? _path + "." + Guid.NewGuid().ToString("N") + ".new" : SaveStage;
        if (!ActiveStages.TryAdd(stage, 0)) throw new IOException("A vault transaction is already active.");
        var commitStarted = false;
        var backupCreated = false;
        var stageCreated = false;
        try
        {
          try
          {
            await using (var stream = new FileStream(stage, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.Asynchronous | FileOptions.WriteThrough)) { stageCreated = true; await stream.WriteAsync(bytes, ct); await stream.FlushAsync(ct); stream.Flush(true); }
            if (expected is not null && BeforeSaveCommit is not null) await BeforeSaveCommit();
            lock (_gate)
            {
                ct.ThrowIfCancellationRequested(); if (_generation != generation) throw new OperationCanceledException();
                if (expected is null) { commitStarted = true; File.Move(stage, _path); SyncDestinationDirectory(); }
                else
                {
                    if (_hash is null || !CryptographicOperations.FixedTimeEquals(_hash, expected) || !CryptographicOperations.FixedTimeEquals(HashFile(_path), expected) || Present(BackupPath)) throw new VaultAccessException();
                    using (var source = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read))
                    using (var backup = new FileStream(BackupPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { backupCreated = true; source.CopyTo(backup); backup.Flush(true); }
                    SyncDestinationDirectory();
                    ct.ThrowIfCancellationRequested();
                    commitStarted = true; File.Move(stage, _path, true); SyncDestinationDirectory();
                }
            }
            if (expected is not null && AfterSaveCommit is not null) await AfterSaveCommit();
            if (backupCreated)
            {
                lock (_gate) { if (_generation == generation && Present(BackupPath) && CryptographicOperations.FixedTimeEquals(HashFile(_path), SHA256.HashData(bytes))) { File.Delete(BackupPath); SyncDestinationDirectory(); } }
            }
          }
          finally { if (stageCreated && File.Exists(stage)) File.Delete(stage); if (!commitStarted && backupCreated && Present(BackupPath)) { File.Delete(BackupPath); SyncDestinationDirectory(); } }
          if (expected is not null && AfterSaveCleanup is not null) await AfterSaveCleanup();
        }
        catch (Exception) when (commitStarted) { throw new VaultCommitUncertainException(); }
        finally { ActiveStages.TryRemove(stage, out _); }
    }
}
