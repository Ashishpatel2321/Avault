namespace PasswordVault.Core.Models;

public sealed class Credential
{
    public Guid Id { get; init; } = Guid.NewGuid();
    public string Title { get; set; } = string.Empty;
    public CredentialCategory Category { get; set; } = CredentialCategory.Website;
    public string Username { get; set; } = string.Empty;
    public string Password { get; set; } = string.Empty;
    public string Location { get; set; } = string.Empty;
    public string? Notes { get; set; }
    [System.Text.Json.Serialization.JsonIgnore]
    public string CategoryLabel => Category.DisplayName();
    [System.Text.Json.Serialization.JsonIgnore]
    public string CategoryIcon => Category switch
    {
        CredentialCategory.Website => "🌐", CredentialCategory.Gmail or CredentialCategory.Email => "✉",
        CredentialCategory.MobileApplication => "▣", CredentialCategory.SocialMedia => "♙",
        CredentialCategory.WiFi => "⌁", _ => "◆"
    };
}

// Numeric values are persisted in existing vaults; do not renumber them.
public enum CredentialCategory { Website = 0, Email = 1, MobileApplication = 2, SocialMedia = 3, WiFi = 4, Other = 5, Gmail = 6 }

public static class CredentialCategoryExtensions
{
    public static string DisplayName(this CredentialCategory category) => category switch
    {
        CredentialCategory.Email => "Other Email", CredentialCategory.MobileApplication => "Mobile Application",
        CredentialCategory.SocialMedia => "Social Media", CredentialCategory.WiFi => "Wi-Fi",
        _ => category.ToString()
    };
}
