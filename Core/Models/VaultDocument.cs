namespace PasswordVault.Core.Models;

public sealed class VaultDocument
{
    public List<Credential> Credentials { get; set; } = [];
    public VaultSettings Settings { get; set; } = new();
}

public sealed class VaultSettings
{
    public bool BiometricEnabled { get; set; }
    public string Theme { get; set; } = "System";
}
