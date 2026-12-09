# Advanced ASP.NET Core Authentication Samples

Practical examples of authentication and authorization in ASP.NET Core. The first sample is a .NET 11 Blazor Web App based on the built-in **Individual Accounts** template. It uses ASP.NET Core Identity, SQLite, and server-rendered account pages. The [token examples](#planned-token-samples) are planned, not implemented.

## Step-up authentication

Signing in establishes a session. **Step-up authentication** asks for fresh proof before that session can access a sensitive resource or perform a sensitive action. The sample separates two decisions: which credentials the user must verify, and what that verification authorizes.

| Pattern | Example | What the policy grants |
| --- | --- | --- |
| **Freshness-based step-up authentication** (recent reauthentication) | Manage two-factor authentication, including authenticator settings and recovery codes | Access to MFA management for five minutes after verification. Using the grant does not extend it. |
| **Operation-bound step-up authentication** (transaction-specific reauthentication) | Change your password | Access to one password-change attempt, identified by a server-generated operation ID. The grant expires after five minutes or is consumed by the first valid-form submission that attempts the password change, even if Identity rejects the change. |
| **Single-factor step-up** (choice of authenticator code or password) | View recent sign-in activity | Access to sign-in activity for five minutes. This grant does not unlock MFA management or password changes. |

MFA management and password changes ask for the current password and, if authenticator MFA is enabled, a valid authenticator code. Sign-in activity defaults to an authenticator code when MFA is enabled, but users with a password can explicitly choose **Use password instead**. Without MFA, it prompts for the current password. A missing or incorrect code never switches methods automatically. Either method gives fresh proof of one factor in an existing session, not fresh MFA. Changing the password or changing MFA settings in a way that changes the security stamp or MFA-enabled state invalidates existing grants.

**Credential management** (passkeys, email, external logins, and setting an initial password) has a separate five-minute policy. It accepts either a fresh, user-verified assertion from an enrolled passkey, or the password plus an authenticator code if MFA is enabled. A passkey used to sign in is not itself sufficient, and a passkey assertion does not satisfy any of the three policies above. A passkey-only account can use the credential policy to set up its first authenticator or add a password.

**Lost authenticator:** Sign in with your password and an unused recovery code. That opens a five-minute, session-bound flow to replace the authenticator, not to disable MFA or unlock other credential changes. The old authenticator remains active until a code verifies the new one. Successful replacement rotates the recovery codes and invalidates the recovery grant.

## Run the sample

Install the [.NET 11 SDK](https://dotnet.microsoft.com/download). If you don't already have the EF Core CLI, install it to initialize the local SQLite database:

```sh
dotnet tool install --global dotnet-ef --version 11.0.1
dotnet ef database update --project src/AspNetCoreAuthSample
dotnet dev-certs https --trust
dotnet run --project src/AspNetCoreAuthSample --launch-profile https
```

Open the HTTPS address printed by the app. Register a test account, follow the template's on-screen confirmation link, and sign in.

1. Open your account settings and select **Two-factor authentication**. Verify your identity, then select **Set up authenticator app**. Scan the QR code or enter the setup key manually, then enter the code from your authenticator app to finish enrollment. The QR code is generated locally; the setup key is not sent to a third-party service. Revisit MFA settings: you'll now need a password **and** an authenticator code.
2. Select **Password**. This asks you to verify again even if the MFA-management grant is still valid. Submit a password change; revisiting the original form URL starts a new verification. To see the timeout without changing the password, open a verified password-change form and wait five minutes before refreshing it.
3. Select **Recent sign-in activity**. With MFA enabled, enter an authenticator code or select **Use password instead** to switch prompts. With MFA off, only the password prompt is available. The page shows up to 10 successful sign-ins over the past seven days, newest first. It records timestamps only, not IP addresses or device details. Cookie refresh and step-up verification don't count as new sign-ins.

## How it works

[`StepUpAuthentication.cs`](src/AspNetCoreAuthSample/Security/StepUpAuthentication.cs) registers the ASP.NET Core authorization policies. The static server-rendered Identity pages enforce those policies on incoming requests. An authenticated GET without a suitable grant goes to the corresponding verification page; a POST without a grant is rejected rather than saved or replayed.

The result handler delegates URL generation to [`AccountStepUpChallenge`](src/AspNetCoreAuthSample/Security/AccountStepUpChallenge.cs). The failed requirement supplies the verification purpose. Pages that need a non-default return destination declare a `[StepUpDestination]` attribute, and the verification page maps that identifier to a known local route.

Protected pages declare an authorization policy rather than embedding their own verification form. The shared [`VerifyIdentityForm`](src/AspNetCoreAuthSample/Components/Account/Shared/VerifyIdentityForm.razor) renders and binds the password, authenticator code, and passkey inputs selected by its caller, then sends the submission to its `OnVerify` callback. Its parameters control the UI only; they do not grant access.

[`StepUp.razor`](src/AspNetCoreAuthSample/Components/Account/Pages/Manage/StepUp.razor) selects and enforces the factor requirements on the server, verifies credentials with Identity, and counts failed verification attempts toward Identity lockout. It issues a server-side grant bound to the current sign-in session and the account's security stamp and MFA state. It does not create a new login session or use Identity's remembered-browser cookie to skip the authenticator check. The password-change handler claims the operation grant atomically just before calling Identity's normal password-change API; the new password is never included in the grant or retained during step-up.

**Scope:** This is a single-instance sample. Grants, passkey challenges, and sign-in activity are held in memory and are lost on restart. A multi-instance deployment needs shared state with atomic consumption, as well as shared Data Protection keys. The activity page is not an audit log. Grants are bound to the sign-in ticket, not to a device; a copied active ticket is not a separate session. Users without a working authenticator or an unused recovery code need a separate recovery process. The password-change grant authorizes a specific attempt, not an approved payload; a payment or transfer approval would also need to bind the exact amount, beneficiary, and other material details. The template's on-screen email confirmation is for local demos only.

For the terminology, see [OAuth step-up authentication and freshness (RFC 9470)](https://www.rfc-editor.org/rfc/rfc9470.html) and the [OWASP Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html). The sample implements local Identity policies, not the OAuth protocol.

## Integration tests

Run the integration tests from the repository root. The passkey test uses Playwright Chromium with a virtual authenticator; it doesn't need passkey hardware.

```sh
dotnet build
pwsh -File tests/AspNetCoreAuthSample.Tests/bin/Debug/net11.0/playwright.ps1 install chromium
dotnet test --no-build
```

## Planned token samples

The token samples will use a small client and a protected API to compare three ways to authenticate requests. They'll run separately from the Blazor app so each sample's issuer, credentials, and API trust settings are clear.

### ASP.NET Core Identity bearer tokens

Tracked in [#1](https://github.com/DamianEdwards/aspnetcore-auth-sample/issues/1).

Start with a .NET client that signs in through [`MapIdentityApi`](https://learn.microsoft.com/aspnet/core/security/authentication/identity-api-authorization), calls a protected API, and refreshes an expired access token. Show what succeeds with a valid token and what the API returns when the token is missing or expired.

This is the baseline: anyone presenting a valid bearer token can use it. Identity's built-in tokens are opaque, proprietary tokens, not JWTs. The built-in endpoints are not an OAuth authorization server, so the next two samples will use an authorization server that supports the relevant standard rather than extending `MapIdentityApi` into one.

### Key-bound tokens with DPoP

Tracked in [#2](https://github.com/DamianEdwards/aspnetcore-auth-sample/issues/2).

Use a native .NET client and an OAuth authorization server that supports [Demonstrating Proof of Possession (DPoP), RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html). The server binds the access token to the client's public key; the client signs a fresh proof when calling the API. The API accepts the bound token with a valid proof from the matching key and rejects it when the proof is missing or uses a different key.

Call these tokens **key-bound**, not device-bound: DPoP proves possession of a key, not that it lives on a particular physical device. Hardware-backed, non-exportable key storage could be a separate example.

### Certificate-bound tokens with mutual TLS

Tracked in [#3](https://github.com/DamianEdwards/aspnetcore-auth-sample/issues/3).

Use a service client and an OAuth authorization server that supports [mutual TLS and certificate-bound access tokens, RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html). The authorization server binds the token to the client certificate, and the API checks that the certificate presented on the TLS connection matches the token binding. Demonstrate acceptance with the matching certificate and rejection without it or with a different certificate.

This is the service-to-service comparison: DPoP proves possession at the HTTP layer, while mutual TLS proves it at the transport layer. The sample should explain which component validates the certificate, especially if a proxy terminates TLS.
