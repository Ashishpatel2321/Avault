using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Konscious.Security.Cryptography;
using PasswordVault.Core.Models;

namespace PasswordVault.Infrastructure;

public sealed class VaultAccessException : Exception
{
    public VaultAccessException() : base("The vault could not be opened.") { }
}

public sealed class EncryptedVaultStorage : IVaultStorage
{
    private const int SaltBytes = 16, NonceBytes = 12, KeyBytes = 32;
    private const int MemoryKiB = 65536, Iterations = 3, Parallelism = 2;
    private const long MaxFileBytes = 16 * 1024 * 1024;
    private const string Format = "PasswordVault/1";
    private readonly string _path;
    public EncryptedVaultStorage() : this(Path.Combine(FileSystem.AppDataDirectory, "vault.pvlt")) { }
    internal EncryptedVaultStorage(string path) { _path = path; }
    private byte[]? _vaultKey;
    private readonly object _keyGate = new();
    private byte[]? _fileHash;
    private long _generation;
    internal long Generation { get { lock (_keyGate) return _generation; } }

    public bool Exists() => File.Exists(_path);
    public void Lock() { lock (_keyGate) { _generation++; ClearKey(); _fileHash = null; } }

    public async Task CreateAsync(string masterPassword, VaultDocument document, CancellationToken cancellationToken = default)
    {
        if (Exists()) throw new InvalidOperationException("A vault already exists.");
        long generation;
        lock (_keyGate) generation = _generation;
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var passwordKey = await DeriveKeyAsync(masterPassword, salt, cancellationToken);
        lock (_keyGate)
        {
            if (_generation != generation) { CryptographicOperations.ZeroMemory(passwordKey); throw new OperationCanceledException(); }
            _vaultKey = RandomNumberGenerator.GetBytes(KeyBytes);
        }
        try { await WriteAsync(document, passwordKey, salt, cancellationToken); }
        catch { Lock(); throw; }
        finally { CryptographicOperations.ZeroMemory(passwordKey); }
    }

    public Task<VaultDocument> UnlockAsync(string masterPassword, CancellationToken cancellationToken = default) => UnlockForGenerationAsync(masterPassword, Generation, cancellationToken);
    internal Task<VaultDocument> UnlockForGenerationAsync(string masterPassword, long expectedGeneration, CancellationToken cancellationToken = default) => UnlockForGenerationAsync(masterPassword, expectedGeneration, false, cancellationToken);
    internal async Task<VaultDocument> UnlockForGenerationAsync(string masterPassword, long expectedGeneration, bool validateForMigration, CancellationToken cancellationToken = default)
    {
        long generation;
        lock (_keyGate) { generation = _generation; if (generation != expectedGeneration) throw new OperationCanceledException(); }
        try
        {
            var fileBytes = await ReadBoundedAsync(cancellationToken);
            var envelope = JsonSerializer.Deserialize<Envelope>(fileBytes) ?? throw new VaultAccessException();
            if (envelope.Format != Format || envelope.Salt is null || envelope.MemoryKiB != MemoryKiB || envelope.Iterations != Iterations || envelope.Parallelism != Parallelism || envelope.WrappedKey is null || envelope.WrappedKeyNonce is null || envelope.WrappedKeyTag is null || envelope.Ciphertext is null || envelope.DataNonce is null || envelope.DataTag is null) throw new VaultAccessException();
            if (Convert.FromBase64String(envelope.Salt).Length != SaltBytes) throw new VaultAccessException();
            var passwordKey = await DeriveKeyAsync(masterPassword, Convert.FromBase64String(envelope.Salt), cancellationToken);
            try
            {
                var key = Decrypt(passwordKey, envelope.WrappedKey!, envelope.WrappedKeyNonce!, envelope.WrappedKeyTag!, Encoding.UTF8.GetBytes(Format));
                try
                {
                    if (key.Length != KeyBytes) throw new VaultAccessException();
                    var json = Decrypt(key, envelope.Ciphertext!, envelope.DataNonce!, envelope.DataTag!, Encoding.UTF8.GetBytes(Format));
                    try
                    {
                        if (validateForMigration) { try { VaultV2Codec.ValidateJson(json); } catch (InvalidOperationException) { throw new VaultAccessException(); } }
                        var result = JsonSerializer.Deserialize<VaultDocument>(json) ?? throw new VaultAccessException();
                        lock (_keyGate)
                        {
                            if (_generation != generation)
                            {
                                result.Credentials.ForEach(c => { c.Password = string.Empty; c.Notes = null; });
                                throw new OperationCanceledException();
                            }
                            ClearKey();
                            _vaultKey = key;
                            key = Array.Empty<byte>();
                            _fileHash = SHA256.HashData(fileBytes);
                        }
                        return result;
                    }
                    finally { CryptographicOperations.ZeroMemory(json); }
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
            finally { CryptographicOperations.ZeroMemory(passwordKey); }
        }
        catch (CryptographicException) { throw new VaultAccessException(); }
        catch (FormatException) { throw new VaultAccessException(); }
        catch (JsonException) { throw new VaultAccessException(); }
        catch (ArgumentException) { throw new VaultAccessException(); }
    }

    public Task SaveAsync(VaultDocument document, CancellationToken cancellationToken = default) => SaveForGenerationAsync(document, Generation, cancellationToken);
    internal async Task SaveForGenerationAsync(VaultDocument document, long expectedGeneration, CancellationToken cancellationToken = default)
    {
        lock (_keyGate) { if (_generation != expectedGeneration || _vaultKey is null) throw new InvalidOperationException("Vault is locked."); }
        var currentBytes = await ReadBoundedAsync(cancellationToken);
        lock (_keyGate) { if (_generation != expectedGeneration || _fileHash is null || !CryptographicOperations.FixedTimeEquals(_fileHash, SHA256.HashData(currentBytes))) throw new VaultAccessException(); }
        var envelope = JsonSerializer.Deserialize<Envelope>(currentBytes) ?? throw new VaultAccessException();
        await WriteAsync(document, null, Convert.FromBase64String(envelope.Salt!), cancellationToken, envelope, expectedGeneration);
    }

    public async Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default)
    {
        if (_vaultKey is null) throw new InvalidOperationException("Vault is locked.");
        var document = await UnlockAsync(currentPassword, cancellationToken);
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var newPasswordKey = await DeriveKeyAsync(newPassword, salt, cancellationToken);
        try { await WriteAsync(document, newPasswordKey, salt, cancellationToken); }
        finally { CryptographicOperations.ZeroMemory(newPasswordKey); }
    }

    private async Task WriteAsync(VaultDocument document, byte[]? passwordKey, byte[] salt, CancellationToken ct, Envelope? prior = null, long? expectedGeneration = null)
    {
        Envelope output;
        long generation;
        lock (_keyGate)
        {
            if (_vaultKey is null || (expectedGeneration.HasValue && _generation != expectedGeneration.Value)) throw new InvalidOperationException("Vault is locked.");
            generation = _generation;
            var json = JsonSerializer.SerializeToUtf8Bytes(document);
            try
            {
                var dataNonce = RandomNumberGenerator.GetBytes(NonceBytes);
                var encrypted = Encrypt(_vaultKey, json, dataNonce, Encoding.UTF8.GetBytes(Format));
                if (passwordKey is null) output = prior! with { DataNonce = B64(dataNonce), Ciphertext = B64(encrypted.Ciphertext), DataTag = B64(encrypted.Tag) };
                else
                {
                    var wrapNonce = RandomNumberGenerator.GetBytes(NonceBytes);
                    var wrapped = Encrypt(passwordKey, _vaultKey, wrapNonce, Encoding.UTF8.GetBytes(Format));
                    output = new Envelope(Format, B64(salt), MemoryKiB, Iterations, Parallelism, B64(wrapNonce), B64(wrapped.Ciphertext), B64(wrapped.Tag), B64(dataNonce), B64(encrypted.Ciphertext), B64(encrypted.Tag));
                }
            }
            finally { CryptographicOperations.ZeroMemory(json); }
        }
        await PersistAsync(output, generation, ct);
    }

    private async Task PersistAsync(Envelope envelope, long generation, CancellationToken ct)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temporary = _path + "." + Guid.NewGuid().ToString("N") + ".new";
        var bytes = JsonSerializer.SerializeToUtf8Bytes(envelope);
        try
        {
            // An accepted write must remain readable by UnlockAsync after restart.
            if (bytes.LongLength > MaxFileBytes) throw new IOException("The vault exceeds the supported size.");
            await using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.Asynchronous | FileOptions.WriteThrough)) { await stream.WriteAsync(bytes, ct); await stream.FlushAsync(ct); stream.Flush(true); }
            lock (_keyGate)
            {
                ct.ThrowIfCancellationRequested();
                if (_generation != generation || _vaultKey is null) throw new OperationCanceledException();
                if (_fileHash is null) File.Move(temporary, _path); else File.Move(temporary, _path, true);
                _fileHash = SHA256.HashData(bytes);
            }
        }
        finally { CryptographicOperations.ZeroMemory(bytes); if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private async Task<byte[]> ReadBoundedAsync(CancellationToken ct)
    {
        await using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.Asynchronous);
        var length = stream.Length;
        if (length < 0 || length > MaxFileBytes) throw new VaultAccessException();
        var bytes = new byte[checked((int)length)];
        try { await stream.ReadExactlyAsync(bytes, ct); }
        catch (EndOfStreamException) { throw new VaultAccessException(); }
        if (await stream.ReadAsync(new byte[1], ct) != 0) throw new VaultAccessException();
        return bytes;
    }
    private static async Task<byte[]> DeriveKeyAsync(string password, byte[] salt, CancellationToken ct)
    {
        var passwordBytes = Encoding.UTF8.GetBytes(password);
        try { ct.ThrowIfCancellationRequested(); var argon = new Argon2id(passwordBytes) { Salt = salt, DegreeOfParallelism = Parallelism, Iterations = Iterations, MemorySize = MemoryKiB }; return await argon.GetBytesAsync(KeyBytes); }
        finally { CryptographicOperations.ZeroMemory(passwordBytes); }
    }
    private static (byte[] Ciphertext, byte[] Tag) Encrypt(byte[] key, byte[] plain, byte[] nonce, byte[] aad) { var cipher = new byte[plain.Length]; var tag = new byte[16]; using var aes = new AesGcm(key, 16); aes.Encrypt(nonce, plain, cipher, tag, aad); return (cipher, tag); }
    private static byte[] Decrypt(byte[] key, string cipher, string nonce, string tag, byte[] aad) { var c = Convert.FromBase64String(cipher); var plain = new byte[c.Length]; using var aes = new AesGcm(key, 16); aes.Decrypt(Convert.FromBase64String(nonce), c, Convert.FromBase64String(tag), plain, aad); return plain; }
    private void ClearKey() { lock (_keyGate) { if (_vaultKey is not null) CryptographicOperations.ZeroMemory(_vaultKey); _vaultKey = null; } }
    private static string B64(byte[] value) => Convert.ToBase64String(value);
    private sealed record Envelope(string Format, string? Salt, int MemoryKiB, int Iterations, int Parallelism, string? WrappedKeyNonce, string? WrappedKey, string? WrappedKeyTag, string? DataNonce, string? Ciphertext, string? DataTag);
}
