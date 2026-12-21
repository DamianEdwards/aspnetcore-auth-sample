# Feedback for ASP.NET Core

This document tracks problems this sample found in ASP.NET Core, ASP.NET Core Identity, and the project templates that ship with them. Each entry says where the problem is, how the sample works around it, and what we think should change upstream. Problems that are specific to this sample are tracked as issues in this repository instead.

Keep it current as the sample grows: add an entry when you work around framework or template behavior, link the upstream issue once one is filed, and update the status when a fix ships.

Template entries refer to the Blazor Web App template with Individual Accounts (`dotnet new blazor -au Individual`), checked against .NET SDK 11.0.101. The Razor Pages default UI in `Microsoft.AspNetCore.Identity.UI` may have the same problems but hasn't been checked.

**Status values:** *Worked around* (the sample fixes or avoids it), *Open* (the sample is still affected), *Fixed upstream*.

## Project templates

### Personal data download includes the authenticator key

- **Status:** Worked around
- **Where:** `Components/Account/IdentityComponentsEndpointRouteBuilderExtensions.cs`, the `/Account/Manage/DownloadPersonalData` endpoint
- **Problem:** The download adds `"Authenticator Key"` to the exported JSON. That key is the TOTP secret: anyone who has it can generate valid authenticator codes indefinitely. The endpoint needs only a signed-in session and doesn't send `Cache-Control: no-store`, so a stolen or relayed session can copy the user's second factor.
- **Sample workaround:** Leaves the key out, requires recent re-verification for the download, and sends `no-store`.
- **Suggested change:** Remove the authenticator key, and any other credential material, from the export. Treat the export as sensitive: require recent authentication and mark it `no-store`.
- **Upstream issue:** Not filed yet

### Web sign-in doesn't count failed passwords toward lockout

- **Status:** Worked around
- **Where:** `Components/Account/Pages/Login.razor` calls `PasswordSignInAsync(..., lockoutOnFailure: false)`
- **Problem:** The sign-in form allows unlimited password guessing, even though lockout is configured. `MapIdentityApi`'s `/login` does count failures, so an app that uses both lets the API lock users out of the web app while the web form itself never locks.
- **Sample workaround:** Sets `lockoutOnFailure: true`.
- **Suggested change:** Default to `lockoutOnFailure: true` in the template, matching `MapIdentityApi`.
- **Upstream issue:** Not filed yet

### Account deletion doesn't verify accounts that have no password

- **Status:** Worked around
- **Where:** `Components/Account/Pages/Manage/DeletePersonalData.razor`
- **Problem:** The page asks for the current password only if the account has one. Passkey-only and external-login accounts can be deleted from any signed-in session with no proof at all. For accounts with a password, the password is the only check, even when MFA is on.
- **Sample workaround:** Requires a fresh, single-use verification (a passkey, or the password plus an authenticator code when MFA is on) and drops the password field.
- **Suggested change:** Verify every account before deletion, using whatever factors it has. This needs the re-authentication primitive described in [No built-in re-authentication](#no-built-in-re-authentication-step-up).
- **Upstream issue:** Not filed yet

### Off-site return URLs cause a 500 error

- **Status:** Open (tracked in this repository as #10)
- **Where:** `Components/Account/IdentityRedirectManager.cs` and the `/Account/Logout` endpoint
- **Problem:** A `ReturnUrl` such as `https://evil.example/` or `//evil.example/` makes sign-in fail with a 500 error and a blank page, and the user isn't signed in. Sign-out throws `InvalidOperationException: The supplied URL is not local`, which the Development error page shows. It isn't an open redirect, but a crafted link breaks sign-in for whoever follows it.
- **Suggested change:** Check return URLs with `IsLocalUrl` and fall back to the home page instead of throwing.
- **Upstream issue:** Not filed yet

### Disabling 2FA keeps the old authenticator key

- **Status:** Open (tracked in this repository as #9)
- **Where:** `Components/Account/Pages/Manage/Disable2fa.razor`; the page text says the key is kept
- **Problem:** After 2FA is turned off and back on, the previously enrolled authenticator app works again. If the user turned off 2FA because the app was lost or compromised, the old app regains access.
- **Suggested change:** Reset the authenticator key when 2FA is disabled, or require enrolling a new key to turn it back on.
- **Upstream issue:** Not filed yet

### Creating the first authenticator key changes the security stamp

- **Status:** Worked around
- **Where:** `Components/Account/Pages/Manage/EnableAuthenticator.razor` calls `UserManager.ResetAuthenticatorKeyAsync` when the user has no key yet
- **Problem:** `ResetAuthenticatorKeyAsync` also updates the security stamp. Opening the setup page therefore invalidates anything bound to the stamp, such as a re-authentication the user has just completed to reach that page. An unconfirmed setup key isn't a credential, so the stamp doesn't need to change until MFA is turned on.
- **Sample workaround:** Writes the first key through `IUserAuthenticatorKeyStore<TUser>.SetAuthenticatorKeyAsync` and `UpdateAsync`, which leave the stamp unchanged.
- **Suggested change:** Add a `UserManager` API that creates a pending authenticator key without changing the stamp, and change the stamp only when the key is confirmed and MFA is enabled. See also [Replacing an authenticator isn't atomic](#replacing-an-authenticator-isnt-atomic).
- **Upstream issue:** Not filed yet

### Minor usability problems

- **Status:** Open (tracked in this repository as #14)
- **Problems:**
  - Signing in to an unconfirmed account with the correct password says only "Invalid login attempt.", with no hint to confirm the email address.
  - "Remember me" (a persistent sign-in cookie) and "Remember this machine" (skips the authenticator code on this browser for 14 days) sound alike.
  - With the template's no-op email sender, the reset, resend, and email-change pages say "Please check your email" although nothing is sent, and an invalid confirmation link shows "Not Found".
  - Deleting a passkey happens immediately with no confirmation, and naming a new passkey uses a generic **Continue** button.
  - After deleting the account, the user lands on the sign-in page with no confirmation.
- **Upstream issue:** Not filed yet

## ASP.NET Core Identity

### No built-in re-authentication (step-up)

- **Status:** Worked around
- **Problem:** Identity has no way to ask a signed-in user to prove who they are again before a sensitive action, or to record when they last did. Every app that protects account changes beyond "is signed in" has to build this itself.
- **Sample workaround:**
  - `Security/StepUpAuthentication.cs`: authorization policies, requirements, and server-side grants bound to the session, security stamp, and MFA state.
  - `Components/Account/Pages/Manage/StepUp.razor`: the verification page.
  - `Components/Account/Shared/VerifyIdentityForm.razor`: the shared verification form.

  It supports a freshness-based grant (five minutes for the account security pages) and single-use grants for one operation (password change, account deletion).
- **Suggested change:** Add a re-authentication primitive to Identity:
  - a verification step that records when and how the user verified;
  - authorization requirements that check it, both freshness (like OpenID Connect `max_age`) and single-use operations;
  - template pages that use it for credential changes, data export, and deletion.
- **Upstream issue:** Not filed yet

### Sign-in results don't say which method was used

- **Status:** Worked around
- **Problem:** `SignInResult` doesn't say whether the user signed in with a password, a password and authenticator code, a recovery code, a passkey, or an external login, and Identity raises no event for sign-in attempts. Recording sign-in history, or treating a fresh passkey sign-in as re-verification, means overriding several `SignInManager` methods. `PasskeySignInAsync` doesn't return the user either, so the sample also overrides `PerformPasskeyAssertionAsync` to capture it.
- **Sample workaround:** `Security/AuditingSignInManager.cs` overrides each sign-in method to record the attempt and its method, and to issue a re-verification grant after a passkey sign-in.
- **Suggested change:** Add a sign-in event or hook that carries the user (when known), the method, the result, and the authentication scheme. Record the method in the issued principal, for example as standard `amr` values.
- **Upstream issue:** Not filed yet

### Authenticator codes can be reused

- **Status:** Open (tracked in this repository as #5)
- **Problem:** The authenticator token provider accepts the same TOTP code more than once within its time window; in testing, one code completed two separate sign-ins. NIST SP 800-63B requires each one-time password to be accepted only once.
- **Suggested change:** Track the last accepted time step per user and reject codes at or before it.
- **Upstream issue:** Not filed yet

### Sessions outlive a password change

- **Status:** Open (tracked in this repository as #11)
- **Problem:** After a password change, other browser sessions stay signed in until the next security stamp check (every 30 minutes by default), and `MapIdentityApi` bearer access tokens stay valid until they expire, because they can't be revoked. Changing the password is a user's main remedy after a suspected compromise.
- **Suggested change:** Offer a way to end a user's other sessions immediately, such as a "sign out everywhere" API, and support revoking `MapIdentityApi` tokens.
- **Upstream issue:** Not filed yet

### Replacing an authenticator isn't atomic

- **Status:** Worked around
- **Problem:** The only `UserManager` way to set a new authenticator key, `ResetAuthenticatorKeyAsync`, replaces the current key immediately. A user replacing a lost or old authenticator loses the working one before they've confirmed the new one.
- **Sample workaround:** `Components/Account/Pages/Manage/ReplaceAuthenticator.razor` stages the new key, writes it through `IUserAuthenticatorKeyStore<TUser>` inside a database transaction, verifies a code from the new app, and rolls back if verification fails.
- **Suggested change:** Add `UserManager` APIs to stage a new authenticator key and commit it only after a code from it is verified.
- **Upstream issue:** Not filed yet

### `MapIdentityApi` maps every endpoint and accepts every login mode

- **Status:** Worked around
- **Where:** `MapIdentityApi<TUser>()`
- **Problem:** It maps every endpoint (register, email confirmation, password reset, 2FA management, and account info) with no way to choose a subset. Its `/login` accepts cookie modes (`useCookies`, `useSessionCookies`) and recovery codes. An app that wants only bearer tokens for a client has to block the rest itself.
- **Sample workaround:** `Security/ConsoleAuthenticationEndpoints.cs` adds an endpoint filter that returns 404 for everything except `/login` and `/refresh`, and rejects cookie modes, requests that carry cookies, and recovery codes.
- **Suggested change:** Let apps choose which endpoints to map and which login modes to accept.
- **Upstream issue:** Not filed yet

### `MapIdentityApi` bearer tokens can't support step-up or revocation

- **Status:** Open (documented in the README)
- **Problem:** The tokens are opaque and proprietary. They carry no claim saying when or how the user authenticated, there's no way to request a stronger authentication level, and they can't be revoked. The sample uses OpenIddict for console flows that need step-up (RFC 9470) and revocation (RFC 7009).
- **Suggested change:** Document these limits and point to a standards-based authorization server for these scenarios, or add authentication time and method claims and a revocation endpoint.
- **Upstream issue:** Not filed yet

## ASP.NET Core

### Blazor enhanced navigation keeps the first page's `Referrer-Policy`, which can break passkeys

- **Status:** Worked around
- **Problem:** Enhanced navigation doesn't load a new document, so the `Referrer-Policy` of the first page the user loaded stays in effect. If that policy is `no-referrer`, Chromium sends `Origin: null` on form posts. By default, Identity's passkey check requires the request's `Origin` header to match the credential's origin, so the assertion fails with "The authenticator response had an invalid origin." Whether it fails depends on which page the user loaded first, which makes it hard to diagnose.
- **Sample workaround:** Every page that sets a referrer policy uses `same-origin` instead of `no-referrer` (`Security/StepUpAuthentication.cs`). Setting `IdentityPasskeyOptions.ValidateOrigin` to check the credential's origin against the app's own origins would be an alternative.
- **Suggested change:** Document how enhanced navigation interacts with per-page response headers. Consider having the default passkey origin check compare the credential's origin with the app's configured origins instead of relying on the `Origin` header.
- **Upstream issue:** Not filed yet

### No security headers or rate limits by default

- **Status:** Open (tracked in this repository as #13)
- **Problem:** Neither the framework nor the template sets `X-Content-Type-Options: nosniff` or a site-wide `Referrer-Policy`, or marks account management pages `no-store`. The sign-in and Identity API endpoints have no rate limiting by default.
- **Suggested change:** Add these to the template, or provide a simple opt-in for a baseline of security headers and for rate limits on Identity endpoints.
- **Upstream issue:** Not filed yet
