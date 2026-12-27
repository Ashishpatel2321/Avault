using System.Text.Json.Serialization;

namespace PasswordVault.Core.Models;

// Dashboard items contain no password or reference to the source record.
public sealed record CredentialSummary(Guid Id, CredentialCategory Category, string Location, string Username)
{
    [JsonIgnore] public string? Notes { get; init; }
    [JsonIgnore] public string CategoryLabel => Category.DisplayName();
    [JsonIgnore] public string CategoryIcon => Category switch
    {
        CredentialCategory.Website => "category_website.png", CredentialCategory.Gmail => "category_gmail.png",
        CredentialCategory.Email => "category_email.png", CredentialCategory.MobileApplication => "category_app.png",
        CredentialCategory.SocialMedia => "category_social.png", CredentialCategory.WiFi => "category_wifi.png", _ => "category_other.png"
    };

    public static CredentialSummary FromCredential(Credential credential) =>
        new(credential.Id, credential.Category, credential.Location, credential.Username) { Notes = credential.Notes };
}
