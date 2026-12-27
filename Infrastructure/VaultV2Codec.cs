using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Konscious.Security.Cryptography;
using PasswordVault.Core.Models;

namespace PasswordVault.Infrastructure;

// V2 supports its reserved optional biometric envelope as well as password-only files.
internal static class VaultV2Codec
{
    internal const int MaxBytes = 16 * 1024 * 1024;
    private const int PrefixLength = 69, HeaderLength = 165, TagLength = 16, KeyLength = 32;
    private static readonly byte[] Magic = [0x50, 0x56, 0x4c, 0x54, 0x32, 0, 0, 0];
    private static readonly byte[] PasswordDomain = Encoding.ASCII.GetBytes("PasswordVault/v2/password\0");
    private static readonly byte[] BiometricDomain = Encoding.ASCII.GetBytes("PasswordVault/v2/biometric\0");
    private static readonly byte[] SnapshotDomain = Encoding.ASCII.GetBytes("PasswordVault/v2/snapshot\0");
    private static readonly byte[] KeyDomain = Encoding.ASCII.GetBytes("PasswordVault/v2/data\0");

    internal static async Task<byte[]> CreateAsync(string password, VaultDocument document, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        ValidateDocument(document);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(document);
        byte[]? root = null, passwordKey = null, snapshotKey = null;
        try
        {
            if (plaintext.Length > MaxBytes - HeaderLength - TagLength) throw new IOException("Vault exceeds the supported size.");
            var header = new byte[HeaderLength];
            Magic.CopyTo(header, 0);
            header[8] = 2; header[9] = 1; header[10] = 1; header[11] = 1; header[12] = 0;
            RandomNumberGenerator.Fill(header.AsSpan(13, 16));
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(29, 4), 65536);
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(33, 4), 3);
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(37, 4), 2);
            RandomNumberGenerator.Fill(header.AsSpan(41, 16));
            RandomNumberGenerator.Fill(header.AsSpan(57, 12));
            root = RandomNumberGenerator.GetBytes(KeyLength);
            passwordKey = await DerivePasswordAsync(password, header.AsMemory(41, 16).ToArray(), ct);
            using (var aes = new AesGcm(passwordKey, TagLength))
                aes.Encrypt(header.AsSpan(57, 12), root, header.AsSpan(69, 32), header.AsSpan(101, 16), Join(PasswordDomain, header.AsSpan(0, PrefixLength)));
            RandomNumberGenerator.Fill(header.AsSpan(117, 32));
            RandomNumberGenerator.Fill(header.AsSpan(149, 12));
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(161, 4), checked((uint)plaintext.Length));
            snapshotKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, root, KeyLength, header.AsSpan(117, 32).ToArray(), Join(KeyDomain, header.AsSpan(13, 16)));
            var output = new byte[HeaderLength + plaintext.Length + TagLength];
            header.CopyTo(output, 0);
            using (var aes = new AesGcm(snapshotKey, TagLength))
                aes.Encrypt(header.AsSpan(149, 12), plaintext, output.AsSpan(HeaderLength, plaintext.Length), output.AsSpan(HeaderLength + plaintext.Length, TagLength), Join(SnapshotDomain, header));
            ct.ThrowIfCancellationRequested();
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            if (root is not null) CryptographicOperations.ZeroMemory(root);
            if (passwordKey is not null) CryptographicOperations.ZeroMemory(passwordKey);
            if (snapshotKey is not null) CryptographicOperations.ZeroMemory(snapshotKey);
        }
    }

    internal static async Task<VaultDocument> OpenAsync(string password, byte[] file, CancellationToken ct = default)
    {
        var (document, key) = await OpenSessionAsync(password, file, ct);
        CryptographicOperations.ZeroMemory(key);
        return document;
    }

    internal static async Task<(VaultDocument Document, byte[] Key)> OpenSessionAsync(string password, byte[] file, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        var headerLength = ValidateHeader(file);
        byte[]? passwordKey = null, root = null, snapshotKey = null, plaintext = null;
        try
        {
            passwordKey = await DerivePasswordAsync(password, file.AsMemory(41, 16).ToArray(), ct);
            root = new byte[KeyLength];
            using (var aes = new AesGcm(passwordKey, TagLength))
                aes.Decrypt(file.AsSpan(57, 12), file.AsSpan(69, 32), file.AsSpan(101, 16), root, Join(PasswordDomain, file.AsSpan(0, PrefixLength)));
            var document = OpenSnapshot(file, root, headerLength, ct);
            var sessionKey = root;
            root = null;
            return (document, sessionKey);
        }
        catch (CryptographicException) { throw new VaultAccessException(); }
        catch (JsonException) { throw new VaultAccessException(); }
        catch (ArgumentException) { throw new VaultAccessException(); }
        finally
        {
            if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext);
            if (root is not null) CryptographicOperations.ZeroMemory(root);
            if (passwordKey is not null) CryptographicOperations.ZeroMemory(passwordKey);
            if (snapshotKey is not null) CryptographicOperations.ZeroMemory(snapshotKey);
        }
    }

    private static int ValidateHeader(byte[] file)
    {
        if (file.Length < HeaderLength + TagLength || file.Length > MaxBytes || !file.AsSpan(0, 8).SequenceEqual(Magic) ||
            file[8] != 2 || file[9] != 1 || file[10] != 1 || file[11] != 1 || file[12] > 1 ||
            BinaryPrimitives.ReadUInt32BigEndian(file.AsSpan(29, 4)) != 65536 || BinaryPrimitives.ReadUInt32BigEndian(file.AsSpan(33, 4)) != 3 || BinaryPrimitives.ReadUInt32BigEndian(file.AsSpan(37, 4)) != 2) throw new VaultAccessException();
        var header = HeaderLength + (file[12] == 1 ? 76 : 0);
        if (file.Length < header + TagLength || BinaryPrimitives.ReadUInt32BigEndian(file.AsSpan(header - 4, 4)) != file.Length - header - TagLength) throw new VaultAccessException();
        return header;
    }

    internal static bool HasBiometric(byte[] file) => ValidateHeader(file) == HeaderLength + 76;
    internal static byte[] BiometricId(byte[] file) { if (!HasBiometric(file)) throw new VaultAccessException(); return file.AsSpan(117, 16).ToArray(); }
    private static byte[] BiometricAad(byte[] file) { var result = new byte[BiometricDomain.Length + PrefixLength + 16]; BiometricDomain.CopyTo(result, 0); file.AsSpan(0, PrefixLength).CopyTo(result.AsSpan(BiometricDomain.Length)); file.AsSpan(117, 16).CopyTo(result.AsSpan(BiometricDomain.Length + PrefixLength)); return result; }

    internal static async Task<(VaultDocument Document, byte[] Key)> OpenBiometricAsync(byte[] file, IBiometricKeyService biometric, CancellationToken ct)
    {
        var header = ValidateHeader(file); if (header == HeaderLength) throw new VaultAccessException();
        var root = await biometric.UnwrapAsync(BiometricId(file), BiometricAad(file), file.AsSpan(133, 60).ToArray(), ct);
        try { var document = OpenSnapshot(file, root, header, ct); var result = root; root = Array.Empty<byte>(); return (document, result); }
        finally { CryptographicOperations.ZeroMemory(root); }
    }

    internal static async Task<byte[]> RewriteBiometricAsync(string password, byte[] file, byte[] expectedRoot, IBiometricKeyService biometric, byte[]? newId, CancellationToken ct, Action? keyCreated = null)
    {
        var (document, root) = await OpenSessionAsync(password, file, ct);
        byte[]? passwordKey = null, snapshotKey = null, plaintext = null;
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(root, expectedRoot)) throw new VaultAccessException();
            var headerLength = HeaderLength + (newId is null ? 0 : 76);
            if (newId is not null && newId.Length != 16) throw new VaultAccessException();
            var header = new byte[headerLength]; file.AsSpan(0, PrefixLength).CopyTo(header); header[12] = newId is null ? (byte)0 : (byte)1;
            RandomNumberGenerator.Fill(header.AsSpan(57, 12));
            passwordKey = await DerivePasswordAsync(password, header.AsMemory(41, 16).ToArray(), ct);
            using (var aes = new AesGcm(passwordKey, TagLength)) aes.Encrypt(header.AsSpan(57, 12), root, header.AsSpan(69, 32), header.AsSpan(101, 16), Join(PasswordDomain, header.AsSpan(0, PrefixLength)));
            if (newId is not null)
            {
                newId.CopyTo(header, 117);
                var wrapped = await biometric.WrapAsync(newId, BiometricAad(header), root, ct);
                keyCreated?.Invoke();
                if (wrapped.Length != 60) throw new VaultAccessException();
                wrapped.CopyTo(header, 133);
            }
            plaintext = JsonSerializer.SerializeToUtf8Bytes(document);
            if (plaintext.Length > MaxBytes - headerLength - TagLength) throw new IOException("Vault exceeds the supported size.");
            var salt = headerLength - 48; RandomNumberGenerator.Fill(header.AsSpan(salt, 32)); RandomNumberGenerator.Fill(header.AsSpan(salt + 32, 12));
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(headerLength - 4, 4), checked((uint)plaintext.Length));
            snapshotKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, root, KeyLength, header.AsSpan(salt, 32).ToArray(), Join(KeyDomain, header.AsSpan(13, 16)));
            var output = new byte[headerLength + plaintext.Length + TagLength]; header.CopyTo(output, 0);
            using (var aes = new AesGcm(snapshotKey, TagLength)) aes.Encrypt(header.AsSpan(salt + 32, 12), plaintext, output.AsSpan(headerLength, plaintext.Length), output.AsSpan(headerLength + plaintext.Length, TagLength), Join(SnapshotDomain, header));
            ct.ThrowIfCancellationRequested(); return output;
        }
        finally { CryptographicOperations.ZeroMemory(root); if (passwordKey is not null) CryptographicOperations.ZeroMemory(passwordKey); if (snapshotKey is not null) CryptographicOperations.ZeroMemory(snapshotKey); if (plaintext is not null) CryptographicOperations.ZeroMemory(plaintext); document.Credentials.ForEach(c => { c.Password = ""; c.Notes = null; }); }
    }

    internal static VaultDocument OpenSnapshot(byte[] file, byte[] root, int headerLength, CancellationToken ct = default)
    {
        if (headerLength != ValidateHeader(file) || root.Length != KeyLength) throw new VaultAccessException();
        var salt = headerLength - 48; var plaintext = new byte[file.Length - headerLength - TagLength];
        var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, root, KeyLength, file.AsSpan(salt, 32).ToArray(), Join(KeyDomain, file.AsSpan(13, 16)));
        try
        {
            using (var aes = new AesGcm(key, TagLength)) aes.Decrypt(file.AsSpan(salt + 32, 12), file.AsSpan(headerLength, plaintext.Length), file.AsSpan(headerLength + plaintext.Length, TagLength), plaintext, Join(SnapshotDomain, file.AsSpan(0, headerLength)));
            ct.ThrowIfCancellationRequested(); ValidateJson(plaintext);
            var document = JsonSerializer.Deserialize<VaultDocument>(plaintext) ?? throw new VaultAccessException(); ValidateDocument(document); return document;
        }
        catch (Exception ex) when (ex is CryptographicException or JsonException or ArgumentException or InvalidOperationException) { throw new VaultAccessException(); }
        finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(plaintext); }
    }

    internal static void ValidateJson(byte[] payload)
    {
        // All v2 files produced by the serializer have these root members. Reject ambiguous duplicate keys.
        _ = new UTF8Encoding(false, true).GetCharCount(payload);
        using var parsed = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 16 });
        if (parsed.RootElement.ValueKind != JsonValueKind.Object) throw new VaultAccessException();
        CheckDuplicates(parsed.RootElement);
        if (!parsed.RootElement.TryGetProperty("Credentials", out var records) || records.ValueKind != JsonValueKind.Array ||
            !parsed.RootElement.TryGetProperty("Settings", out var settings) || settings.ValueKind != JsonValueKind.Object)
            throw new VaultAccessException();
        RequireProperties(parsed.RootElement, ["Credentials", "Settings"]);
        RequireProperties(settings, ["BiometricEnabled", "Theme"]);
        if (settings.GetProperty("BiometricEnabled").ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw new VaultAccessException();
        CheckString(settings.GetProperty("Theme"));
        foreach (var record in records.EnumerateArray())
        {
            if (record.ValueKind != JsonValueKind.Object) throw new VaultAccessException();
            RequireProperties(record, ["Id", "Title", "Category", "Username", "Password", "Location", "Notes"]);
            if (record.GetProperty("Id").ValueKind != JsonValueKind.String || !Guid.TryParse(record.GetProperty("Id").GetString(), out var id) || id == Guid.Empty) throw new VaultAccessException();
            if (record.GetProperty("Category").ValueKind != JsonValueKind.Number || !record.GetProperty("Category").TryGetInt32(out var category) || !Enum.IsDefined((CredentialCategory)category)) throw new VaultAccessException();
            foreach (var field in new[] { "Title", "Username", "Password", "Location" }) CheckString(record.GetProperty(field));
            if (record.GetProperty("Notes").ValueKind != JsonValueKind.Null) CheckString(record.GetProperty("Notes"));
        }
    }
    private static void RequireProperties(JsonElement element, string[] expected)
    {
        var remaining = new HashSet<string>(expected, StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject()) if (!remaining.Remove(property.Name)) throw new VaultAccessException();
        if (remaining.Count != 0) throw new VaultAccessException();
    }
    private static void CheckString(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.String) throw new VaultAccessException();
        _ = new UTF8Encoding(false, true).GetByteCount(element.GetString()!);
    }
    private static void CheckDuplicates(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in element.EnumerateObject()) { if (!names.Add(property.Name)) throw new VaultAccessException(); CheckDuplicates(property.Value); }
        }
        else if (element.ValueKind == JsonValueKind.Array) foreach (var child in element.EnumerateArray()) CheckDuplicates(child);
    }

    internal static byte[] SaveSnapshot(byte[] previous, byte[] root, VaultDocument document)
    {
        var headerLength = ValidateHeader(previous);
        if (root.Length != KeyLength) throw new VaultAccessException();
        ValidateDocument(document);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(document);
        byte[]? key = null;
        try
        {
            if (plaintext.Length > MaxBytes - headerLength - TagLength) throw new IOException("Vault exceeds the supported size.");
            var header = previous.AsSpan(0, headerLength).ToArray(); var salt = headerLength - 48;
            RandomNumberGenerator.Fill(header.AsSpan(salt, 32));
            RandomNumberGenerator.Fill(header.AsSpan(salt + 32, 12));
            BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(headerLength - 4, 4), checked((uint)plaintext.Length));
            key = HKDF.DeriveKey(HashAlgorithmName.SHA256, root, KeyLength, header.AsSpan(salt, 32).ToArray(), Join(KeyDomain, header.AsSpan(13, 16)));
            var output = new byte[headerLength + plaintext.Length + TagLength];
            header.CopyTo(output, 0);
            using var aes = new AesGcm(key, TagLength);
            aes.Encrypt(header.AsSpan(salt + 32, 12), plaintext, output.AsSpan(headerLength, plaintext.Length), output.AsSpan(headerLength + plaintext.Length, TagLength), Join(SnapshotDomain, header));
            return output;
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); if (key is not null) CryptographicOperations.ZeroMemory(key); }
    }

    private static void ValidateDocument(VaultDocument document)
    {
        if (document.Credentials is null || document.Settings is null || document.Settings.Theme is null) throw new VaultAccessException();
        var utf8 = new UTF8Encoding(false, true);
        var ids = new HashSet<Guid>();
        try
        {
            _ = utf8.GetByteCount(document.Settings.Theme);
            foreach (var credential in document.Credentials)
            {
                if (credential is null || credential.Id == Guid.Empty || !ids.Add(credential.Id) || !Enum.IsDefined(credential.Category) || credential.Title is null || credential.Username is null || credential.Password is null || credential.Location is null) throw new VaultAccessException();
                _ = utf8.GetByteCount(credential.Title); _ = utf8.GetByteCount(credential.Username);
                _ = utf8.GetByteCount(credential.Password); _ = utf8.GetByteCount(credential.Location);
                if (credential.Notes is not null) _ = utf8.GetByteCount(credential.Notes);
            }
        }
        catch (EncoderFallbackException) { throw new VaultAccessException(); }
    }

    private static async Task<byte[]> DerivePasswordAsync(string password, byte[] salt, CancellationToken ct)
    {
        var bytes = Encoding.UTF8.GetBytes(password);
        try
        {
            ct.ThrowIfCancellationRequested();
            using var argon = new Argon2id(bytes) { Salt = salt, MemorySize = 65536, Iterations = 3, DegreeOfParallelism = 2 };
            var derived = await argon.GetBytesAsync(KeyLength);
            if (ct.IsCancellationRequested) { CryptographicOperations.ZeroMemory(derived); ct.ThrowIfCancellationRequested(); }
            return derived;
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private static byte[] Join(byte[] domain, ReadOnlySpan<byte> suffix)
    {
        var result = new byte[domain.Length + suffix.Length];
        domain.CopyTo(result, 0); suffix.CopyTo(result.AsSpan(domain.Length)); return result;
    }
}
