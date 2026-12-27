using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using Xunit;

public sealed class AuthenticatedPayloadTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "pv-malformed-" + Guid.NewGuid().ToString("N"));
    private const string Password = "dummy master password only";
    private string Pathname => Path.Combine(_dir, "vault.pvlt");
    public AuthenticatedPayloadTests() { Directory.CreateDirectory(_dir); FileSystem.AppDataDirectory = _dir; Preferences.Default.Clear(); }
    public void Dispose() { if (Directory.Exists(_dir)) Directory.Delete(_dir, true); }
    private sealed class Clipboard : IClipboardService { public Task CopyAsync(IVaultSession session, long generation, Guid id, bool password) => Task.CompletedTask; public void ClearOwned() { } }

    [Theory]
    [InlineData("json")][InlineData("utf8")][InlineData("unicode")][InlineData("root")][InlineData("missing")][InlineData("type")][InlineData("duplicate")][InlineData("unknown")][InlineData("null")][InlineData("emptyid")][InlineData("invalidid")][InlineData("duplicateid")][InlineData("category")][InlineData("depth")]
    public async Task Authenticated_invalid_payload_is_not_opened_or_overwritten(string test)
    {
        const string id = "11111111-1111-1111-1111-111111111111";
        var record = "{\"Id\":\"" + id + "\",\"Title\":\"dummy\",\"Category\":0,\"Username\":\"dummy\",\"Password\":\"dummy\",\"Location\":\"dummy\",\"Notes\":null}";
        var json = "{\"Credentials\":[" + record + "],\"Settings\":{\"BiometricEnabled\":false,\"Theme\":\"System\"}}";
        json = test switch
        {
            "json" => "{", "root" => "[]", "missing" => "{\"Credentials\":[]}",
            "type" => json.Replace("\"Category\":0", "\"Category\":\"0\""),
            "duplicate" => json.Replace("\"Title\":\"dummy\"", "\"Title\":\"dummy\",\"Title\":\"other\""),
            "unknown" => json.Replace("\"Title\":\"dummy\"", "\"Title\":\"dummy\",\"Extra\":1"),
            "null" => json.Replace("\"Username\":\"dummy\"", "\"Username\":null"),
            "emptyid" => json.Replace(id, Guid.Empty.ToString()), "invalidid" => json.Replace(id, "bad-id"),
            "duplicateid" => json.Replace(record, record + "," + record), "category" => json.Replace("\"Category\":0", "\"Category\":999"),
            "unicode" => json.Replace("\"Username\":\"dummy\"", "\"Username\":\"\\uD800\""),
            "depth" => new string('[', 20) + new string(']', 20), _ => json
        };
        var plaintext = test == "utf8" ? new byte[] { 0xff } : Encoding.UTF8.GetBytes(json);
        var file = await VaultV2Codec.CreateAsync(Password, new VaultDocument());
        var (_, root) = await VaultV2Codec.OpenSessionAsync(Password, file);
        try
        {
            var header = file[..165]; BinaryPrimitives.WriteUInt32BigEndian(header.AsSpan(161, 4), (uint)plaintext.Length);
            var info = Encoding.ASCII.GetBytes("PasswordVault/v2/data\0").Concat(header[13..29]).ToArray();
            var key = HKDF.DeriveKey(HashAlgorithmName.SHA256, root, 32, header[117..149], info);
            var aad = Encoding.ASCII.GetBytes("PasswordVault/v2/snapshot\0").Concat(header).ToArray();
            var output = new byte[165 + plaintext.Length + 16]; header.CopyTo(output, 0);
            using (var aes = new AesGcm(key, 16)) aes.Encrypt(header.AsSpan(149, 12), plaintext, output.AsSpan(165, plaintext.Length), output.AsSpan(165 + plaintext.Length, 16), aad);
            CryptographicOperations.ZeroMemory(key);
            await File.WriteAllBytesAsync(Pathname, output);
            var session = new VaultSession(); var service = new VaultService(new HybridVaultStorage(), session, new Clipboard());
            Assert.True(service.HasVault); Assert.False(await service.UnlockAsync(Password)); Assert.False(session.IsUnlocked);
            Assert.Equal(output, await File.ReadAllBytesAsync(Pathname));
        }
        finally { CryptographicOperations.ZeroMemory(root); CryptographicOperations.ZeroMemory(plaintext); }
    }
}
