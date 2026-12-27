using System.Security.Cryptography;
using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using Xunit;

public sealed class VaultV2Tests
{
    private const string Password = "dummy master password only";

    [Fact]
    public void Hkdf_sha256_rfc5869_test_case_1()
    {
        var ikm = Enumerable.Repeat((byte)0x0b, 22).ToArray();
        var salt = Convert.FromHexString("000102030405060708090A0B0C");
        var info = Convert.FromHexString("F0F1F2F3F4F5F6F7F8F9");
        var actual = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 42, salt, info);
        Assert.Equal("3CB25F25FAACD57A90434F64D0362F2A2D2D0A90CF1A5A4C5DB02D56ECC4C5BF34007208D5B887185865", Convert.ToHexString(actual));
    }

    [Fact]
    public async Task Password_only_v2_roundtrip_preserves_dummy_records_and_rejects_wrong_password()
    {
        var original = new VaultDocument { Credentials = [new Credential { Title = "dummy", Username = "例", Password = "dummy secret", Notes = "test" }] };
        var file = await VaultV2Codec.CreateAsync(Password, original);
        Assert.DoesNotContain("dummy secret", System.Text.Encoding.UTF8.GetString(file));
        var opened = await VaultV2Codec.OpenAsync(Password, file);
        var item = Assert.Single(opened.Credentials);
        Assert.Equal(original.Credentials[0].Id, item.Id);
        Assert.Equal("例", item.Username);
        Assert.Equal("dummy secret", item.Password);
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Codec.OpenAsync("wrong password", file));
    }

    [Theory]
    [InlineData(13)]  // vault ID binds both wrapping and snapshot
    [InlineData(69)]  // wrapped key
    [InlineData(101)] // wrapper tag
    [InlineData(117)] // snapshot salt
    [InlineData(149)] // snapshot nonce
    [InlineData(165)] // ciphertext
    public async Task Modification_of_v2_authenticated_components_is_rejected(int index)
    {
        var file = await VaultV2Codec.CreateAsync(Password, new VaultDocument());
        file[index] ^= 1;
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Codec.OpenAsync(Password, file));
    }

    [Fact]
    public async Task Truncated_unsupported_and_oversized_v2_inputs_are_rejected()
    {
        var file = await VaultV2Codec.CreateAsync(Password, new VaultDocument());
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Codec.OpenAsync(Password, file[..^1]));
        var unknown = (byte[])file.Clone(); unknown[8] = 3;
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Codec.OpenAsync(Password, unknown));
        var excessive = (byte[])file.Clone(); excessive[29] = 0xff;
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Codec.OpenAsync(Password, excessive));
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Codec.OpenAsync(Password, new byte[VaultV2Codec.MaxBytes + 1]));
        var biometricFlag = (byte[])file.Clone(); biometricFlag[12] = 1;
        await Assert.ThrowsAsync<VaultAccessException>(() => VaultV2Codec.OpenAsync(Password, biometricFlag));
    }

    [Fact]
    public async Task Independent_v2_creations_use_distinct_random_identifiers_and_salts()
    {
        var first = await VaultV2Codec.CreateAsync(Password, new VaultDocument());
        var second = await VaultV2Codec.CreateAsync(Password, new VaultDocument());
        Assert.False(first.AsSpan(13, 16).SequenceEqual(second.AsSpan(13, 16)));
        Assert.False(first.AsSpan(41, 16).SequenceEqual(second.AsSpan(41, 16)));
        Assert.False(first.AsSpan(117, 32).SequenceEqual(second.AsSpan(117, 32)));
    }
}
