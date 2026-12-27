using System.Text.Json.Nodes;
using PasswordVault.Core.Models;
using PasswordVault.Infrastructure;
using Xunit;
using Xunit.Abstractions;
using System.Diagnostics;
using System.Security.Cryptography;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

public sealed class VaultTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "PasswordVault-tests-" + Guid.NewGuid().ToString("N"));
    private const string Master = "dummy master password for tests";
    private string VaultPath => Path.Combine(_directory, "vault.pvlt");

    private readonly ITestOutputHelper _output;
    public VaultTests(ITestOutputHelper output) { _output = output; Directory.CreateDirectory(_directory); FileSystem.AppDataDirectory = _directory; Preferences.Default.Clear(); }
    public void Dispose() { if (Directory.Exists(_directory)) Directory.Delete(_directory, true); }

    [Fact]
    public async Task Encrypted_roundtrip_survives_restart_and_rejects_wrong_password()
    {
        var original = new VaultDocument { Credentials = [new Credential { Title = "Dummy site", Username = "dummy user", Password = "dummy secret" }] };
        var writer = new EncryptedVaultStorage();
        await writer.CreateAsync(Master, original);
        Assert.DoesNotContain("dummy secret", await File.ReadAllTextAsync(VaultPath));
        writer.Lock();
        var reader = new EncryptedVaultStorage();
        await Assert.ThrowsAsync<VaultAccessException>(() => reader.UnlockAsync("wrong dummy password"));
        var restored = await reader.UnlockAsync(Master);
        Assert.Equal("dummy secret", Assert.Single(restored.Credentials).Password);
        reader.Lock();
    }

    [Fact]
    public void Aes256_gcm_empty_message_known_answer()
    {
        var key = new byte[32];
        var nonce = new byte[12];
        var tag = new byte[16];
        using var cipher = new AesGcm(key, 16);
        cipher.Encrypt(nonce, Array.Empty<byte>(), Array.Empty<byte>(), tag);
        Assert.Equal("530F8AFBC74536B9A963B4F1C4CB738B", Convert.ToHexString(tag));
    }

    [Fact]
    public void Argon2id_rfc9106_section_5_3_known_answer()
    {
        using var argon = new Konscious.Security.Cryptography.Argon2id(Enumerable.Repeat((byte)1, 32).ToArray())
        {
            Salt = Enumerable.Repeat((byte)2, 16).ToArray(), KnownSecret = Enumerable.Repeat((byte)3, 8).ToArray(),
            AssociatedData = Enumerable.Repeat((byte)4, 12).ToArray(), MemorySize = 32, Iterations = 3, DegreeOfParallelism = 4
        };
        Assert.Equal("0D640DF58D78766C08C037A34A8B53C9D01EF0452D75B65EB52520E96B01E659", Convert.ToHexString(argon.GetBytes(32)));
    }

    [Fact]
    public void Aes256_gcm_nist_nonempty_aad_known_answer()
    {
        var key = Convert.FromHexString("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        var nonce = Convert.FromHexString("cafebabefacedbaddecaf888");
        var aad = Convert.FromHexString("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        var plaintext = Convert.FromHexString("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        var ciphertext = new byte[plaintext.Length]; var tag = new byte[16];
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
        Assert.Equal("522DC1F099567D07F47F37A32A84427D643A8CDCBFE5C0C97598A2BD2555D1AA8CB08E48590DBB3DA7B08B1056828838C5F61E6393BA7A0ABCC9F662", Convert.ToHexString(ciphertext));
        Assert.Equal("76FC6ECE0F4E1768CDDF8853BB2D551B", Convert.ToHexString(tag));
        aad[0] ^= 1;
        Assert.Throws<AuthenticationTagMismatchException>(() => aes.Decrypt(nonce, ciphertext, tag, new byte[plaintext.Length], aad));
    }

    [Fact]
    public async Task Locked_session_rejects_credential_mutations()
    {
        var service = new VaultService(new FakeAuthenticationStorage(), new VaultSession(), new TestClipboard());
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.SaveCredentialAsync(new Credential { Password = "dummy" }));
        await Assert.ThrowsAsync<InvalidOperationException>(() => service.DeleteCredentialAsync(Guid.NewGuid()));
    }

    [Fact]
    public void Dashboard_projection_contains_only_approved_metadata()
    {
        var credential = new Credential { Title = "dummy title", Location = "dummy site", Username = "dummy user", Password = "dummy secret", Notes = "dummy note" };
        var summary = CredentialSummary.FromCredential(credential);
        var json = System.Text.Json.JsonSerializer.Serialize(summary);
        Assert.DoesNotContain("dummy secret", json);
        Assert.DoesNotContain("dummy note", json);
        Assert.Equal("dummy note", summary.Notes);
        Assert.Null(typeof(CredentialSummary).GetProperty("Password"));
        Assert.Equal(credential.Id, summary.Id);
    }

    [Fact]
    public void Background_and_manual_lock_do_not_clear_clipboard()
    {
        var clipboard = new TestClipboard();
        var session = new VaultSession();
        var service = new VaultService(new FakeAuthenticationStorage(), session, clipboard);
        session.Start(new VaultDocument());
        session.Lock();
        Assert.False(session.IsUnlocked);
        Assert.Equal(0, clipboard.Clears);
        session.Start(new VaultDocument());
        service.Lock();
        Assert.False(session.IsUnlocked);
        Assert.Equal(0, clipboard.Clears);
    }

    [Fact]
    public async Task Failed_save_clears_candidate_without_changing_live_session()
    {
        var storage = new FailingSaveStorage();
        var session = new VaultSession();
        var service = new VaultService(storage, session, new TestClipboard());
        var original = new VaultDocument { Credentials = [new Credential { Password = "original dummy", Notes = "note" }] };
        session.Start(original);
        await Assert.ThrowsAsync<IOException>(() => service.SaveCredentialAsync(new Credential { Title = "dummy", Username = "dummy", Location = "dummy", Password = "new dummy" }));
        Assert.Same(original, session.Current);
        Assert.Equal("original dummy", original.Credentials[0].Password);
        Assert.All(storage.Candidate!.Credentials, c => Assert.Equal("", c.Password));
        service.Lock();
    }

    private sealed class FailingSaveStorage : IVaultStorage
    {
        public VaultDocument? Candidate { get; private set; }
        public bool Exists() => true;
        public Task SaveAsync(VaultDocument document, CancellationToken cancellationToken = default) { Candidate = document; return Task.FromException(new IOException()); }
        public Task<VaultDocument> UnlockAsync(string password, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task CreateAsync(string password, VaultDocument document, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void Lock() { }
    }

    [Fact]
    public async Task Tampering_is_rejected_and_never_overwritten()
    {
        var storage = new EncryptedVaultStorage();
        await storage.CreateAsync(Master, new VaultDocument());
        storage.Lock();
        var json = JsonNode.Parse(await File.ReadAllTextAsync(VaultPath))!;
        var ciphertext = Convert.FromBase64String(json["Ciphertext"]!.GetValue<string>());
        ciphertext[0] ^= 1;
        json["Ciphertext"] = Convert.ToBase64String(ciphertext);
        var tampered = json.ToJsonString();
        await File.WriteAllTextAsync(VaultPath, tampered);
        await Assert.ThrowsAsync<VaultAccessException>(() => storage.UnlockAsync(Master));
        Assert.Equal(tampered, await File.ReadAllTextAsync(VaultPath));
    }

    [Theory]
    [InlineData("WrappedKey")]
    [InlineData("WrappedKeyTag")]
    [InlineData("DataTag")]
    [InlineData("Salt")]
    public async Task Tampering_with_key_tag_or_salt_is_rejected(string field)
    {
        var storage = new EncryptedVaultStorage();
        await storage.CreateAsync(Master, new VaultDocument());
        storage.Lock();
        var json = JsonNode.Parse(await File.ReadAllTextAsync(VaultPath))!;
        var bytes = Convert.FromBase64String(json[field]!.GetValue<string>());
        bytes[0] ^= 1;
        json[field] = Convert.ToBase64String(bytes);
        var corrupted = json.ToJsonString();
        await File.WriteAllTextAsync(VaultPath, corrupted);
        await Assert.ThrowsAsync<VaultAccessException>(() => storage.UnlockAsync(Master));
        Assert.Equal(corrupted, await File.ReadAllTextAsync(VaultPath));
    }

    [Fact]
    public async Task Cancelled_save_preserves_previous_file()
    {
        var storage = new EncryptedVaultStorage();
        await storage.CreateAsync(Master, new VaultDocument());
        var before = await File.ReadAllBytesAsync(VaultPath);
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => storage.SaveAsync(new VaultDocument(), cancellation.Token));
        Assert.Equal(before, await File.ReadAllBytesAsync(VaultPath));
        storage.Lock();
        Assert.Empty((await new EncryptedVaultStorage().UnlockAsync(Master)).Credentials);
    }

    [Fact]
    public async Task Oversized_save_preserves_readable_previous_vault()
    {
        var storage = new EncryptedVaultStorage();
        await storage.CreateAsync(Master, new VaultDocument { Credentials = [new Credential { Title = "original", Password = "dummy" }] });
        var original = await File.ReadAllBytesAsync(VaultPath);
        var oversized = new VaultDocument { Credentials = [new Credential { Title = "large", Notes = new string('x', 13 * 1024 * 1024) }] };
        await Assert.ThrowsAsync<IOException>(() => storage.SaveAsync(oversized));
        Assert.Equal(original, await File.ReadAllBytesAsync(VaultPath));
        storage.Lock();
        var reopened = await new EncryptedVaultStorage().UnlockAsync(Master);
        Assert.Equal("original", Assert.Single(reopened.Credentials).Title);
    }

    [Fact]
    public void Lock_clears_session_and_invalidates_pending_unlock_generation()
    {
        var session = new VaultSession();
        var generation = session.Generation;
        var document = new VaultDocument { Credentials = [new Credential { Password = "dummy secret", Notes = "dummy note" }] };
        session.Start(document);
        session.Lock();
        Assert.False(session.IsUnlocked);
        Assert.Equal(string.Empty, document.Credentials[0].Password);
        Assert.Null(document.Credentials[0].Notes);
        Assert.False(session.TryStart(new VaultDocument(), generation));
    }

    [Fact]
    public async Task Credential_add_password_edit_and_delete_persist_across_restart()
    {
        var storage = new EncryptedVaultStorage();
        var session = new VaultSession();
        var service = new VaultService(storage, session, new TestClipboard());
        await service.CreateAsync(Master);
        var credential = new Credential { Title = "Dummy", Username = "dummy user", Location = "dummy", Password = "dummy old" };
        await service.SaveCredentialAsync(credential);
        credential.Password = "dummy new";
        await service.SaveCredentialAsync(credential);
        service.Lock();
        var next = new VaultService(new EncryptedVaultStorage(), new VaultSession(), new TestClipboard());
        Assert.True(await next.UnlockAsync(Master));
        var persisted = await new EncryptedVaultStorage().UnlockAsync(Master);
        Assert.Equal("dummy new", Assert.Single(persisted.Credentials).Password);
        await next.DeleteCredentialAsync(credential.Id);
        next.Lock();
        Assert.Empty((await new EncryptedVaultStorage().UnlockAsync(Master)).Credentials);
    }

    [Fact]
    public async Task Fifth_failure_delays_further_attempts_across_service_instances()
    {
        var storage = new EncryptedVaultStorage();
        await storage.CreateAsync(Master, new VaultDocument());
        storage.Lock();
        var service = new VaultService(storage, new VaultSession(), new TestClipboard());
        for (var i = 0; i < 5; i++) Assert.False(await service.UnlockAsync("wrong dummy password"));
        var next = new VaultService(new EncryptedVaultStorage(), new VaultSession(), new TestClipboard());
        Assert.False(await next.UnlockAsync(Master));
        Assert.Equal(5, Preferences.Default.Get("vault.failedAttempts", 0));
    }

    [Fact]
    public async Task Retry_delays_progress_and_success_resets_counter()
    {
        var session = new VaultSession();
        var clock = new FakeClock();
        var service = new VaultService(new FakeAuthenticationStorage(), session, new TestClipboard(), clock);
        int[] expected = [30, 60, 120, 240, 300, 300];
        for (var attempt = 1; attempt <= 10; attempt++)
        {
            Assert.False(await service.UnlockAsync("wrong"));
            if (attempt >= 5)
            {
                Assert.False(await service.UnlockAsync(Master));
                clock.Advance(TimeSpan.FromSeconds(expected[attempt - 5]));
            }
        }
        Assert.True(await service.UnlockAsync(Master));
        Assert.Equal(0, Preferences.Default.Get("vault.failedAttempts", 0));
        session.Lock();
    }

    [Fact]
    public async Task Restart_or_reboot_restarts_bounded_monotonic_delay()
    {
        Preferences.Default.Set("vault.failedAttempts", 9);
        var clock = new FakeClock();
        var service = new VaultService(new FakeAuthenticationStorage(), new VaultSession(), new TestClipboard(), clock);
        clock.Advance(TimeSpan.FromSeconds(299));
        Assert.False(await service.UnlockAsync(Master));
        // A new process and a reset monotonic clock must not bypass the delay.
        var restartedClock = new FakeClock();
        var restarted = new VaultService(new FakeAuthenticationStorage(), new VaultSession(), new TestClipboard(), restartedClock);
        Assert.False(await restarted.UnlockAsync(Master));
        restartedClock.Advance(TimeSpan.FromSeconds(300));
        Assert.True(await restarted.UnlockAsync(Master));
    }

    [Fact]
    public async Task Pending_fifth_attempt_is_recorded_before_key_derivation()
    {
        Preferences.Default.Set("vault.failedAttempts", 4);
        var storage = new DelayedStorage();
        var session = new VaultSession();
        var pendingService = new VaultService(storage, session, new TestClipboard(), new FakeClock());
        var pending = pendingService.UnlockAsync("dummy password");
        await storage.Started.Task;
        Assert.Equal(5, Preferences.Default.Get("vault.failedAttempts", 0));
        var afterRestart = new VaultService(new FakeAuthenticationStorage(), new VaultSession(), new TestClipboard(), new FakeClock());
        Assert.False(await afterRestart.UnlockAsync(Master));
        session.Lock();
        storage.Complete.SetResult();
        Assert.False(await pending);
    }

    private sealed class FakeClock : TimeProvider
    {
        private long _ticks;
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public override long GetTimestamp() => _ticks;
        public void Advance(TimeSpan amount) => _ticks += amount.Ticks;
    }

    private sealed class FakeAuthenticationStorage : IVaultStorage
    {
        public bool Exists() => true;
        public Task<VaultDocument> UnlockAsync(string password, CancellationToken cancellationToken = default) => password == Master ? Task.FromResult(new VaultDocument()) : Task.FromException<VaultDocument>(new VaultAccessException());
        public Task CreateAsync(string password, VaultDocument document, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task SaveAsync(VaultDocument document, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void Lock() { }
    }

    [Theory]
    [InlineData("Format")]
    [InlineData("MemoryKiB")]
    [InlineData("DataNonce")]
    public async Task Malformed_metadata_is_rejected_without_overwriting(string field)
    {
        var storage = new EncryptedVaultStorage();
        await storage.CreateAsync(Master, new VaultDocument());
        storage.Lock();
        var json = JsonNode.Parse(await File.ReadAllTextAsync(VaultPath))!;
        if (field == "Format") json[field] = "PasswordVault/999";
        else if (field == "MemoryKiB") json[field] = int.MaxValue;
        else json[field] = Convert.ToBase64String(new byte[1]);
        var malformed = json.ToJsonString();
        await File.WriteAllTextAsync(VaultPath, malformed);
        await Assert.ThrowsAsync<VaultAccessException>(() => storage.UnlockAsync(Master));
        Assert.Equal(malformed, await File.ReadAllTextAsync(VaultPath));
    }

    [Fact]
    public async Task Repeated_saves_use_distinct_data_nonces()
    {
        var storage = new EncryptedVaultStorage();
        await storage.CreateAsync(Master, new VaultDocument());
        var nonces = new HashSet<string>();
        for (var i = 0; i < 20; i++)
        {
            var json = JsonNode.Parse(await File.ReadAllTextAsync(VaultPath))!;
            Assert.True(nonces.Add(json["DataNonce"]!.GetValue<string>()));
            await storage.SaveAsync(new VaultDocument());
        }
    }

    [Fact]
    public async Task Unlock_completing_after_lock_cannot_start_session()
    {
        var storage = new DelayedStorage();
        var session = new VaultSession();
        var service = new VaultService(storage, session, new TestClipboard());
        var pending = service.UnlockAsync(Master);
        await storage.Started.Task;
        session.Lock();
        storage.Complete.SetResult();
        Assert.False(await pending);
        Assert.False(session.IsUnlocked);
    }
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Manual_or_background_lock_invalidates_inflight_unlock(bool manual)
    {
        var storage = new DelayedStorage(); var session = new VaultSession(); var service = new VaultService(storage, session, new TestClipboard());
        var pending = service.UnlockAsync(Master); await storage.Started.Task;
        if (manual) service.Lock(); else session.Lock();
        // Foreground return alone does not authenticate.
        Assert.False(session.IsUnlocked); storage.Complete.SetResult();
        Assert.False(await pending); Assert.Null(session.Current);
    }

    [Fact]
    public async Task Older_authentication_result_does_not_lock_a_newer_session()
    {
        var storage = new DelayedStorage(); var session = new VaultSession();
        var service = new VaultService(storage, session, new TestClipboard());
        var pending = service.UnlockAsync(Master); await storage.Started.Task;
        session.Lock();
        var newer = new VaultDocument { Credentials = [new Credential { Password = "new session dummy" }] };
        session.Start(newer); storage.Complete.SetResult();
        Assert.False(await pending); Assert.True(session.IsUnlocked); Assert.Same(newer, session.Current);
        Assert.Equal(1, storage.LockCalls); session.Lock();
    }

    [Fact]
    public async Task Inactivity_locks_session_and_clears_password()
    {
        var session = new VaultSession(TimeSpan.FromMilliseconds(100));
        var locked = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        session.Locked += (_, _) => locked.TrySetResult();
        var doc = new VaultDocument { Credentials = [new Credential { Password = "dummy secret" }] };
        session.Start(doc);
        await locked.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(session.IsUnlocked);
        Assert.Equal("", doc.Credentials[0].Password);
    }

    [Fact]
    public async Task Concurrent_unlock_requests_do_not_both_authenticate()
    {
        var storage = new DelayedStorage();
        var session = new VaultSession();
        var service = new VaultService(storage, session, new TestClipboard());
        var first = service.UnlockAsync(Master);
        await storage.Started.Task;
        var second = service.UnlockAsync(Master);
        storage.Complete.SetResult();
        Assert.True(await first);
        Assert.False(await second);
        Assert.Equal(1, storage.Calls);
        session.Lock();
    }

    [Theory]
    [InlineData(10)]
    [InlineData(100)]
    [InlineData(500)]
    [InlineData(1000)]
    public async Task Synthetic_vault_desktop_timings(int count)
    {
        var document = new VaultDocument { Credentials = Enumerable.Range(0, count).Select(i => new Credential { Title = $"Dummy {i}", Location = $"site{i}.invalid", Username = $"user{i}", Password = "dummy-only" }).ToList() };
        var storage = new EncryptedVaultStorage();
        var clock = Stopwatch.StartNew();
        await storage.CreateAsync(Master, document);
        var create = clock.ElapsedMilliseconds;
        clock.Restart();
        await storage.SaveAsync(document);
        var save = clock.ElapsedMilliseconds;
        storage.Lock();
        clock.Restart();
        var restored = await new EncryptedVaultStorage().UnlockAsync(Master);
        var unlock = clock.ElapsedMilliseconds;
        clock.Restart();
        var found = restored.Credentials.Count(c => c.Username.Contains("user", StringComparison.OrdinalIgnoreCase));
        var searchMs = clock.Elapsed.TotalMilliseconds;
        Assert.Equal(count, found);
        _output.WriteLine($"desktop count={count} create_ms={create} save_ms={save} unlock_ms={unlock} linear_search_ms={searchMs:F3}");
    }

    private sealed class DelayedStorage : IVaultStorage
    {
        public int LockCalls { get; private set; }
        public int Calls { get; private set; }
        public TaskCompletionSource Started { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource Complete { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public bool Exists() => true;
        public async Task<VaultDocument> UnlockAsync(string password, CancellationToken cancellationToken = default) { Calls++; Started.TrySetResult(); await Complete.Task; return new VaultDocument(); }
        public Task CreateAsync(string password, VaultDocument document, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task SaveAsync(VaultDocument document, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task ChangeMasterPasswordAsync(string currentPassword, string newPassword, CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public void Lock() { LockCalls++; }
    }

    private sealed class TestClipboard : IClipboardService
    {
        public int Clears { get; private set; }
        public Task CopyAsync(IVaultSession session, long generation, Guid id, bool password) => Task.CompletedTask;
        public void ClearOwned() { Clears++; }
    }
}
