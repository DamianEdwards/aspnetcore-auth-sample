# Advanced ASP.NET Core Authentication Samples

Practical examples of authentication and authorization in ASP.NET Core. The sample is a .NET 11 Blazor Web App based on the built-in **Individual Accounts** template. It uses ASP.NET Core Identity, SQLite, and server-rendered account pages. A [console client](#console-client) signs in to the same app with OpenID Connect flows through OpenIddict, or with Identity's built-in bearer tokens.

Where the sample changes or works around ASP.NET Core, Identity, or template behavior, [Feedback for ASP.NET Core](docs/aspnetcore-feedback.md) records what we think should change upstream.

## Step-up authentication

Signing in establishes a session. **Step-up authentication** asks for fresh proof before that session can access a sensitive resource or perform a sensitive action. The sample separates two decisions: which credentials the user must verify, and what that verification authorizes.

| Pattern | Example | What the policy grants |
| --- | --- | --- |
| **Freshness-based step-up authentication** (recent reauthentication) | **Account security:** view recent sign-in activity, manage two-factor authentication (authenticator settings and recovery codes), manage sign-in credentials (passkeys, email, external logins, and setting an initial password), and download your personal data | Access to all of these pages for five minutes after one verification. Using the grant does not extend it. |
| **Operation-bound step-up authentication** (transaction-specific reauthentication) | Change your password, or delete your account | Access to one password-change or account-deletion attempt, identified by a server-generated operation ID. The grant expires after five minutes or is consumed by the first valid-form submission that attempts the operation, even if Identity rejects the change. The account security grant doesn't cover either. |

All policies accept the same verification: a fresh, user-verified assertion from an enrolled passkey, or the current password plus, if authenticator MFA is enabled, a valid authenticator code. A user-verified passkey is accepted on its own because it's phishing-resistant and already combines two factors: the device and its PIN or biometric. Without MFA or a passkey, the password alone is accepted. Changing the password or changing MFA settings in a way that changes the security stamp or MFA-enabled state invalidates existing grants.

**A passkey sign-in counts as account security verification** for its first five minutes. Right after signing in with a passkey, the account security pages open without asking again, and a console client that requests step-up while the browser is signed out needs only one sign-in. Password sign-ins don't count, even with an authenticator code: a phishing proxy can relay a password and a code to the real site and steal the session as soon as sign-in finishes, so asking again before account changes keeps that stolen session from adding its own passkey or changing the email. A passkey only works on this site's origin, so it can't be relayed that way. Recovery-code, external, and Identity API sign-ins don't count either, and password changes and account deletion always need their own verification.

One broad grant keeps prompts to a minimum: you verify once and can move between the account security pages. The tradeoff is that a stolen session with a fresh grant can reach all of them for up to five minutes; the password change and account deletion show how to bind a riskier action to its own verification.

**Personal data:** The template's personal data download included the authenticator key, the secret that generates your authenticator codes. That key is a credential rather than personal data, so the sample leaves it out. The download also requires account security verification and isn't cached. Deleting your account replaces the template's password check with an operation-bound verification, so accounts without a password, such as passkey-only accounts, also have to prove who they are.

**Lockout:** Failed passwords on the web sign-in page count toward Identity lockout (five failures lock the account for five minutes), as they do for the Identity API login and step-up verification. The template doesn't count them, which allows unlimited password guessing on the web form.

**Lost authenticator:** Sign in with your password and an unused recovery code. That opens a five-minute, session-bound flow to replace the authenticator, not to disable MFA or unlock other credential changes. The old authenticator remains active until a code verifies the new one. Successful replacement rotates the recovery codes and invalidates the recovery grant.

## Run the sample

Install the [.NET 11 SDK](https://dotnet.microsoft.com/download). If you don't already have the EF Core CLI, install it to initialize the local SQLite database:

```sh
dotnet tool install --global dotnet-ef --version 11.0.1
dotnet ef database update --project src/AspNetCoreAuthSample
dotnet dev-certs https --trust
dotnet run --project src/AspNetCoreAuthSample --launch-profile https
```

Open the HTTPS address printed by the app. Register a test account, follow the template's on-screen confirmation link, and sign in. If you already have a local database, rerun `dotnet ef database update` after pulling changes that add migrations, such as the OpenIddict tables, and then restart the app.

1. Open your account settings and select **Two-factor authentication**. If you signed in with a passkey within the last five minutes, it opens directly; otherwise verify your identity. Then select **Set up authenticator app**. Scan the QR code or enter the setup key manually, then enter the code from your authenticator app to finish enrollment. The QR code is generated locally; the setup key is not sent to a third-party service. Enabling MFA changes the security stamp, so your next verification needs a password **and** an authenticator code. Select **Passkeys** to add a passkey; you can then verify with it instead.
2. Select **Password**. This asks you to verify again even if the account security grant is still valid. Submit a password change; revisiting the original form URL starts a new verification. To see the timeout without changing the password, open a verified password-change form and wait five minutes before refreshing it.
3. Select **Recent sign-in activity**. If you verified for another account security page within the last five minutes, it opens without asking again. The page shows up to 50 sign-in attempts from the past 30 days, newest first: the time, the result (including wrong passwords or codes, lockouts, and denied approvals), the method, and the client (the web app, the Identity API, or the console client). It doesn't record IP addresses or device details. Attempts with an email address that has no account aren't shown. Neither are passkey attempts that fail verification, because only a verified passkey identifies the account. Cookie refresh, token refresh, and step-up verification don't count as sign-ins.

## How it works

[`StepUpAuthentication.cs`](src/AspNetCoreAuthSample/Security/StepUpAuthentication.cs) registers the ASP.NET Core authorization policies. The static server-rendered Identity pages enforce those policies on incoming requests. An authenticated GET without a suitable grant goes to the corresponding verification page; a POST without a grant is rejected rather than saved or replayed.

The result handler delegates URL generation to [`AccountStepUpChallenge`](src/AspNetCoreAuthSample/Security/AccountStepUpChallenge.cs). The failed requirement supplies the verification purpose. Pages that need a non-default return destination declare a `[StepUpDestination]` attribute, and the verification page maps that identifier to a known local route.

Protected pages declare an authorization policy rather than embedding their own verification form. The shared [`VerifyIdentityForm`](src/AspNetCoreAuthSample/Components/Account/Shared/VerifyIdentityForm.razor) renders and binds the password, authenticator code, and passkey inputs selected by its caller, then sends the submission to its `OnVerify` callback. Its parameters control the UI only; they do not grant access.

[`StepUp.razor`](src/AspNetCoreAuthSample/Components/Account/Pages/Manage/StepUp.razor) selects and enforces the factor requirements on the server, verifies credentials with Identity, and counts failed verification attempts toward Identity lockout. It issues a server-side grant bound to the current sign-in session and the account's security stamp and MFA state. It does not create a new login session or use Identity's remembered-browser cookie to skip the authenticator check. The password-change and account-deletion handlers claim their operation grant atomically just before calling Identity; the new password is never included in the grant or retained during step-up.

**Scope:** This is a single-instance sample. Grants and passkey challenges are held in memory and are lost on restart; sign-in activity is stored in the database. A multi-instance deployment needs shared state with atomic consumption, as well as shared Data Protection keys. The activity page is not a tamper-proof audit log. Grants are bound to the sign-in ticket, not to a device; a copied active ticket is not a separate session. Users without a working authenticator or an unused recovery code need a separate recovery process. The password-change grant authorizes a specific attempt, not an approved payload; a payment or transfer approval would also need to bind the exact amount, beneficiary, and other material details. The template's on-screen email confirmation is for local demos only.

For the terminology, see [OAuth step-up authentication and freshness (RFC 9470)](https://www.rfc-editor.org/rfc/rfc9470.html) and the [OWASP Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html). The web pages implement local Identity policies; the console client's step-up uses the RFC 9470 challenge (see [Step-up from the console client](#step-up-from-the-console-client)).

## Integration tests

Run the integration tests from the repository root. The passkey test uses Playwright Chromium with a virtual authenticator; it doesn't need passkey hardware.

```sh
dotnet build
pwsh -File tests/AspNetCoreAuthSample.Tests/bin/Debug/net11.0/playwright.ps1 install chromium
dotnet test --no-build
```

## Console client

Tracked in [#1](https://github.com/DamianEdwards/aspnetcore-auth-sample/issues/1).

The console client signs in to the same app in one of three ways and then calls a protected API. With the HTTPS server running and a confirmed account, run these from the repository root:

```sh
dotnet run --project src/AspNetCoreAuthSample.Client -- login
dotnet run --project src/AspNetCoreAuthSample.Client -- auth status
dotnet run --project src/AspNetCoreAuthSample.Client -- hello
dotnet run --project src/AspNetCoreAuthSample.Client -- auth login-history
dotnet run --project src/AspNetCoreAuthSample.Client -- mfa status
dotnet run --project src/AspNetCoreAuthSample.Client -- mfa reset-recovery-codes
dotnet run --project src/AspNetCoreAuthSample.Client -- credentials list
dotnet run --project src/AspNetCoreAuthSample.Client -- logout
```

`login` prompts you to choose a flow. To skip the prompt, pass `--flow browser`, `--flow device`, or `--flow password`.

| Flow | Standard | How you sign in |
| --- | --- | --- |
| `browser` (default) | OAuth 2.0 authorization code flow with PKCE for native apps ([RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html), [RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html)) | The client opens your browser. Sign in if needed, then approve the request. The browser redirects to a temporary `http://127.0.0.1:<port>/callback` listener in the client. |
| `device` | OAuth 2.0 device authorization grant ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)) | The client shows a code and the `/connect/verify` URL. Sign in on any device, confirm that the code matches, and approve. The client polls until you approve, deny, or the code expires. |
| `password` | ASP.NET Core Identity API ([`MapIdentityApi`](https://learn.microsoft.com/aspnet/core/security/authentication/identity-api-authorization)) | The client prompts for your email and password without echoing them, and for an authenticator code if required. |

**Which flow to use:** Prefer `browser` on a machine with a browser, and `device` where the client can't open one, such as over SSH or on a TV-style device. Both keep your password in the browser, so MFA, passkeys, lockout, and any future sign-in policy apply unchanged. The `password` flow is included for comparison: the client handles your password, can't use passkeys or external logins, and resembles the OAuth password grant, which [current OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html) says not to use.

**When to move from the Identity API endpoints to OAuth:** The built-in Identity API endpoints suit simple first-party clients that only need to sign in and call your API. Move to OAuth 2.0 and OpenID Connect, as the `browser` and `device` flows here do, once you need any of these:

- Step-up authentication for sensitive operations. Identity API tokens can't carry or request it.
- Server-side revocation of individual sessions. Identity API tokens can't be revoked.
- Sender-constrained tokens, such as DPoP or mutual TLS.
- Third-party clients, user consent, or scopes.
- Sign-in with passkeys, external providers, or any future sign-in policy, without changing the client.

The executable is named `client`. Run `client --help` or `client login --help` to see the available commands and options. It defaults to `https://localhost:7183`; set `AUTH_SAMPLE_URL` to use a different trusted HTTPS origin. Use the web app for registration, passkeys, and account recovery. If you register during a browser or device sign-in, the confirmation page links back to that sign-in.

### How the console client works

The `browser` and `device` flows use [OpenIddict](https://documentation.openiddict.com/) as an OpenID Connect server in the same app ([`OidcAuthentication.cs`](src/AspNetCoreAuthSample/Security/OidcAuthentication.cs)). Sign-in happens through the existing Identity pages. The client is registered at startup as a public native client, `auth-sample-cli`, that must use PKCE. Its loopback redirect URI matches any port.

The `/api/hello`, `/api/auth/status`, `/api/auth/login-history`, and `/api/account/*` endpoints ([`ConsoleAuthenticationEndpoints.cs`](src/AspNetCoreAuthSample/Security/ConsoleAuthenticationEndpoints.cs)) accept Identity bearer tokens or OpenIddict access tokens, not browser cookies. `hello` calls `/api/hello`, the API counterpart of the web app's **Auth Required** page: it requires only a valid access token from any flow, never asks for step-up, and returns your user name. Status checks the session with the server, and every command tries one refresh if the access token has expired or is rejected. Each flow refreshes through its own endpoint, and OpenIddict issues a new refresh token each time. Refresh fails after the account's security stamp changes (for example, after a password change) or while the account is locked out. History returns the same sign-in activity as the web page, with stable identifiers for the result and method, and requires the same account security step-up as the web page (see [Step-up from the console client](#step-up-from-the-console-client)).

Sign-in activity ([`SignInActivity.cs`](src/AspNetCoreAuthSample/Security/SignInActivity.cs)) is recorded by a custom `SignInManager` ([`AuditingSignInManager.cs`](src/AspNetCoreAuthSample/Security/AuditingSignInManager.cs)) for web and Identity API sign-ins, which both call it, and by the OpenIddict endpoints for the `browser` and `device` flows. A console sign-in succeeds when the client first redeems its authorization or device code; approving or denying on the approval page and a redemption blocked by lockout are recorded too. A browser or device sign-in usually also adds a web app entry, because you sign in to the site to approve it.

`logout` deletes the local session. For the `browser` and `device` flows, it first revokes the refresh and access tokens at OpenIddict's `/connect/revoke` endpoint ([RFC 7009](https://www.rfc-editor.org/rfc/rfc7009.html)); if revocation fails, the local session is kept so you can try again. The API checks each OpenIddict access token's database entry, so a revoked token stops working immediately rather than when it expires. Identity API tokens from the `password` flow can't be revoked: after `logout`, a copied access token stays valid until it expires, and a copied refresh token works until it expires or the account's security stamp changes.

In the client, each flow is in its own file under [`Flows`](src/AspNetCoreAuthSample.Client/Flows): `BrowserFlow`, `LoopbackCallbackListener`, `DeviceCodeFlow`, `PasswordFlow`, `StepUpChallenge`, and `OpenIdConnect` for the shared refresh and revocation requests. [`SampleClient.cs`](src/AspNetCoreAuthSample.Client/SampleClient.cs) chooses a flow, stores the session, calls the API, and handles refresh and step-up; [`SampleClient.Account.cs`](src/AspNetCoreAuthSample.Client/SampleClient.Account.cs) has the account management commands. [`ConsoleUi.cs`](src/AspNetCoreAuthSample.Client/ConsoleUi.cs) handles all terminal input and output with [Spectre.Console](https://spectreconsole.net/): prompts, tables, and a spinner while waiting for the browser. The flows call it instead of using Spectre.Console directly, and [System.CommandLine](https://learn.microsoft.com/dotnet/standard/commandline/) parses the commands. JSON uses the System.Text.Json source generator, and Spectre.Console is trimming- and AOT-compatible, so the client is ready for trimming and native AOT.

### Step-up from the console client

Commands that read or change sensitive account data require the web app's account security verification within the last five minutes (`acr` value `urn:aspnetcore-auth-sample:step-up:account-security`): a passkey, or the password plus an authenticator code if MFA is on.

| Command | API |
| --- | --- |
| `auth login-history` | `GET /api/auth/login-history` |
| `mfa status`, `mfa reset-recovery-codes` | `GET /api/account/mfa`, `POST /api/account/mfa/recovery-codes` |
| `credentials list` | `GET /api/account/credentials` |

The API and client use [OAuth 2.0 Step-Up Authentication Challenge (RFC 9470)](https://www.rfc-editor.org/rfc/rfc9470.html), and the server reuses the web step-up page ([`OidcStepUp.cs`](src/AspNetCoreAuthSample/Security/OidcStepUp.cs)):

1. If the access token doesn't show a recent verification for the endpoint's policy, the API returns `401` with `WWW-Authenticate: Bearer error="insufficient_user_authentication", acr_values="<policy acr>", max_age=300`.
2. The client prints "This command requires you to verify your identity again" and signs in again with the session's flow, adding `acr_values` and `max_age` to the authorization or device request.
3. Instead of the usual approval page, the server shows a combined **Verify and approve sign-in** page: the step-up page for that policy, which also shows the app, the access it asks for, and (for the device flow) the code. Verifying approves the sign-in in one step, and a **Deny** button denies it. If you verified for account security in the web app within the last five minutes, that verification counts and you see the normal approval page instead. The same applies when the browser wasn't signed in: signing in with a passkey (see [Step-up authentication](#step-up-authentication)) takes you straight to the approval page, so you only sign in once.
4. The new access token carries `acr` and `auth_time` claims. The client saves the new session, revokes the old tokens, and retries the request once.

As on the web, one verification authorizes any number of calls to these commands for five minutes, and using it doesn't extend it: `auth login-history`, `mfa status`, `mfa reset-recovery-codes` and `credentials list` in a row prompt once. The API accepts a stepped-up token only while the account's security stamp is unchanged and the account isn't locked out. Refreshing a token drops the step-up claims, so a refresh can't extend it. `mfa reset-recovery-codes` asks for confirmation (or pass `--yes`) and prints the new codes once. Setting up or replacing an authenticator app, turning off MFA, and adding or removing passkeys stay in the web app, which can show QR codes and use WebAuthn.

The `password` flow deliberately doesn't support step-up. Identity API bearer tokens are opaque and proprietary: there's no standard way to request a stronger authentication level, no claims recording when or how you verified, and no way to reissue a token with them. Adding step-up would mean inventing a custom token protocol and having the client collect passwords and authenticator codes again mid-session. The client explains this and asks you to sign in with `--flow browser` or `--flow device`. Password changes, which the web app authorizes per operation, have no console command yet.

### Security measures

- **Browser flow:** The client sends a fresh PKCE `S256` challenge and `state`, and accepts only a response with its `state` and this server's issuer (`iss`, [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)). The server requires PKCE and accepts only `S256`, not `plain` ([RFC 9700 §2.1.1](https://www.rfc-editor.org/rfc/rfc9700.html#section-2.1.1)). Any other request to its loopback port is ignored. The server shows an approval page for every request, even when you're already signed in, because any local app could present this public client ID with its own loopback listener ([RFC 8252 §8.6](https://www.rfc-editor.org/rfc/rfc8252.html#section-8.6)). It never issues tokens silently: `prompt=none` returns `consent_required`.
- **Device flow:** Approval requires a signed-in user and shows the client name and code, because a device code can be phished: approve only a sign-in you started. The client polls no faster than the server allows and backs off on `slow_down`.
- **Approval pages:** Approve and deny requests must come from the same site, checked with ASP.NET Core's built-in CSRF protection (Fetch Metadata and `Origin`). The pages can't be framed by other sites (`X-Frame-Options` and `frame-ancestors`), which prevents clickjacking, and aren't cached.
- **Combined verify-and-approve page:** The authorization or device endpoint records the pending sign-in server-side ([`OidcApprovals.cs`](src/AspNetCoreAuthSample/Security/OidcApprovals.cs)) and passes the step-up page only a random ID, so the page shows details from the server rather than the URL and returns only to that sign-in. The decision is valid for five minutes, only in the browser session and for the user that started the sign-in, only for that exact request (all its parameters, or the device code), and can be used once. A denial doesn't count as verification.
- **Step-up requests:** When an app asks for step-up, the combined and approval pages say what the elevated access allows (for example, generating new recovery codes) and for how long, so a phished device code doesn't silently grant it. Clients can request only the freshness-based account security policy, not password changes, and the API rechecks the security stamp and lockout on every call.
- **Password flow:** The server accepts only Identity's login and refresh endpoints for bearer tokens; the other Identity API endpoints return 404. Login rejects cookie modes, requests that carry cookies, and recovery codes, which stay in the web app. Failed passwords count toward lockout.
- **Client and API:** The client requires an HTTPS server origin, never follows redirects or stores cookies, and sends tokens only to that origin. The server marks token and API responses `Cache-Control: no-store`.
- **Terminal output:** Spectre.Console treats text in square brackets as formatting, so text from the server, such as app and passkey names and error messages, is always escaped or shown as plain text. A passkey named `[red]` can't change the output or crash the client.

### Not production-ready

This is a local demo. Identity API tokens are opaque and proprietary; OpenIddict tokens are encrypted JWTs that only this app can read. A production deployment would also need:

- Persistent signing and encryption certificates. OpenIddict uses development certificates, which it creates in your user certificate store, and the app refuses to start outside Development without persistent certificates.
- Protected token storage. The client stores one session in `AspNetCoreAuthSample/client-session.json` under your local application data directory. The file is not encrypted or bound to the device, so anyone who obtains a valid token can use it until it expires or is revoked. Use the OS credential store, and consider sender-constrained tokens such as [DPoP](#key-bound-tokens-with-dpop).
- Rate limits on the token, device, verification, and Identity login endpoints. Lockout limits password guessing per account, and device user codes are long random values, but nothing limits request volume.
- Stronger checks before approving a device for sign-ins that don't request step-up.

To remove the local session, run `client logout`.

## Planned token samples

The following samples will run separately from the Blazor app, using authorization servers that support the relevant standards.

### Key-bound tokens with DPoP

Tracked in [#2](https://github.com/DamianEdwards/aspnetcore-auth-sample/issues/2).

Use a native .NET client and an OAuth authorization server that supports [Demonstrating Proof of Possession (DPoP), RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html). The server binds the access token to the client's public key; the client signs a fresh proof when calling the API. The API accepts the bound token with a valid proof from the matching key and rejects it when the proof is missing or uses a different key.

Call these tokens **key-bound**, not device-bound: DPoP proves possession of a key, not that it lives on a particular physical device. Hardware-backed, non-exportable key storage could be a separate example.

### Certificate-bound tokens with mutual TLS

Tracked in [#3](https://github.com/DamianEdwards/aspnetcore-auth-sample/issues/3).

Use a service client and an OAuth authorization server that supports [mutual TLS and certificate-bound access tokens, RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html). The authorization server binds the token to the client certificate, and the API checks that the certificate presented on the TLS connection matches the token binding. Demonstrate acceptance with the matching certificate and rejection without it or with a different certificate.

This is the service-to-service comparison: DPoP proves possession at the HTTP layer, while mutual TLS proves it at the transport layer. The sample should explain which component validates the certificate, especially if a proxy terminates TLS.
