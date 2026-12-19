namespace AspNetCoreAuthSample.Data;

// One sign-in attempt for a known account. Attempts for unknown email addresses can't be attributed to a user,
// so they aren't recorded.
public sealed class SignInEvent
{
    public long Id { get; set; }
    public required string UserId { get; set; }
    // Stored as UTC DateTime because SQLite can't sort DateTimeOffset values in queries.
    public DateTime OccurredAt { get; set; }
    public SignInOutcome Outcome { get; set; }
    public SignInMethod Method { get; set; }
    public required string Client { get; set; }
}

public enum SignInOutcome
{
    Succeeded,
    WrongPassword,
    WrongAuthenticatorCode,
    WrongRecoveryCode,
    LockedOut,
    NotAllowed,
    Denied
}

public enum SignInMethod
{
    Password,
    PasswordAndAuthenticator,
    RecoveryCode,
    Passkey,
    ExternalLogin,
    BrowserFlow,
    DeviceFlow
}
