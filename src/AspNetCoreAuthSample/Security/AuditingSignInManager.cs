using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AspNetCoreAuthSample.Security;

// Records each interactive sign-in attempt for a known account: the web pages and the Identity API's bearer token
// login both use these methods. Step-up verification uses separate checks, so it isn't recorded as a sign-in.
//
// A web sign-in with a user-verified passkey is also a fresh account security verification, so it issues the account
// security grant for the new session. Password-based sign-ins don't count even with an authenticator code: a phishing
// proxy can relay both and steal the new session, while a passkey only works on this site's origin.
internal sealed class AuditingSignInManager(
    UserManager<ApplicationUser> userManager,
    IHttpContextAccessor contextAccessor,
    IUserClaimsPrincipalFactory<ApplicationUser> claimsFactory,
    IOptions<IdentityOptions> optionsAccessor,
    ILogger<SignInManager<ApplicationUser>> logger,
    IAuthenticationSchemeProvider schemes,
    IUserConfirmation<ApplicationUser> confirmation,
    SignInActivity activity)
    : SignInManager<ApplicationUser>(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes,
        confirmation)
{
    private ApplicationUser? passkeyUser;

    public override async Task<SignInResult> PasswordSignInAsync(ApplicationUser user, string password,
        bool isPersistent, bool lockoutOnFailure)
    {
        var result = await base.PasswordSignInAsync(user, password, isPersistent, lockoutOnFailure);
        // A correct password that still needs a second factor is recorded when the second step finishes.
        await RecordAsync(user, result, SignInOutcome.WrongPassword, SignInMethod.Password);
        return result;
    }

    public override async Task<SignInResult> TwoFactorAuthenticatorSignInAsync(string code, bool isPersistent,
        bool rememberClient)
    {
        var user = await GetTwoFactorAuthenticationUserAsync();
        var result = await base.TwoFactorAuthenticatorSignInAsync(code, isPersistent, rememberClient);
        await RecordAsync(user, result, SignInOutcome.WrongAuthenticatorCode, SignInMethod.PasswordAndAuthenticator);
        return result;
    }

    public override async Task<SignInResult> TwoFactorRecoveryCodeSignInAsync(string recoveryCode)
    {
        var user = await GetTwoFactorAuthenticationUserAsync();
        var result = await base.TwoFactorRecoveryCodeSignInAsync(recoveryCode);
        await RecordAsync(user, result, SignInOutcome.WrongRecoveryCode, SignInMethod.RecoveryCode);
        return result;
    }

    public override async Task<PasskeyAssertionResult<ApplicationUser>> PerformPasskeyAssertionAsync(
        string credentialJson)
    {
        var result = await base.PerformPasskeyAssertionAsync(credentialJson);
        passkeyUser = result.Succeeded ? result.User : null;
        return result;
    }

    public override async Task<SignInResult> PasskeySignInAsync(string credentialJson)
    {
        passkeyUser = null;
        var result = await base.PasskeySignInAsync(credentialJson);
        // Only a verified passkey identifies the account; failed assertions aren't recorded, because attributing
        // them would rely on an unverified credential ID. A verified passkey blocked by lockout is still recorded.
        await RecordAsync(passkeyUser, result, SignInOutcome.NotAllowed, SignInMethod.Passkey);
        // Passkeys require user verification (see AddStepUpAuthentication), so a passkey sign-in is two
        // phishing-resistant factors. Only cookie sign-ins get the grant, and it's bound to the new session.
        if (result.Succeeded && passkeyUser is not null && AuthenticationScheme == IdentityConstants.ApplicationScheme)
        {
            // StepUpGrants depends on SignInManager, so resolve it per request rather than injecting it.
            await Context.RequestServices.GetRequiredService<StepUpGrants>().IssueFreshSignInAsync(Context, passkeyUser);
        }
        return result;
    }

    public override async Task<SignInResult> ExternalLoginSignInAsync(string loginProvider, string providerKey,
        bool isPersistent, bool bypassTwoFactor)
    {
        var result = await base.ExternalLoginSignInAsync(loginProvider, providerKey, isPersistent, bypassTwoFactor);
        await RecordAsync(await UserManager.FindByLoginAsync(loginProvider, providerKey), result,
            SignInOutcome.NotAllowed, SignInMethod.ExternalLogin);
        return result;
    }

    private async Task RecordAsync(ApplicationUser? user, SignInResult result, SignInOutcome failure,
        SignInMethod method)
    {
        SignInOutcome? outcome = result.Succeeded ? SignInOutcome.Succeeded
            : result.IsLockedOut ? SignInOutcome.LockedOut
            : result.IsNotAllowed ? SignInOutcome.NotAllowed
            : result.RequiresTwoFactor ? null
            : failure;
        if (user is not null && outcome is { } value)
        {
            var client = AuthenticationScheme == IdentityConstants.BearerScheme
                ? SignInActivity.IdentityApiClient
                : SignInActivity.WebClient;
            await activity.RecordAsync(await UserManager.GetUserIdAsync(user), value, method, client);
        }
    }
}
