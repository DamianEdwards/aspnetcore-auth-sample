# ASP.NET Core Identity authorization samples

A .NET 11 Blazor Web App based on the built-in **Individual Accounts** template. It demonstrates **step-up authentication**: signing in is enough to use the app, but sensitive account actions require you to prove your identity again.

| Pattern | Example | What the policy grants |
| --- | --- | --- |
| **Freshness-based step-up authentication** (recent reauthentication) | Manage two-factor authentication, including authenticator settings and recovery codes | Access to MFA management for five minutes after verification. Using the grant does not extend it. |
| **Operation-bound step-up authentication** (transaction-specific reauthentication) | Change your password | Access to one password-change attempt, identified by a server-generated operation ID. The grant expires after five minutes or is consumed by the first valid-form submission that attempts the password change, even if Identity rejects the change. |

Both flows ask for the current password and, if authenticator MFA is enabled, a valid authenticator code. A remembered browser, a recovery code, or a passkey used for the original sign-in does not count as step-up verification. Changing the password or changing MFA settings in a way that changes the security stamp or MFA-enabled state invalidates existing grants.

## Run the sample

Install the [.NET 11 SDK](https://dotnet.microsoft.com/download). If you don't already have the EF Core CLI, install it to initialize the local SQLite database:

```sh
dotnet tool install --global dotnet-ef --version 11.0.1
dotnet ef database update
dotnet dev-certs https --trust
dotnet run --launch-profile https
```

Open the HTTPS address printed by the app. Register a test account, follow the template's on-screen confirmation link, and sign in.

1. Open your account settings and select **Two-factor authentication**. Verify your identity, then visit **Set up authenticator app** and return to the overview. Until the five-minute window expires, both pages use the same grant. Finish enrollment, then revisit MFA settings: you'll now need a password **and** an authenticator code.
2. Select **Password**. This asks you to verify again even if the MFA-management grant is still valid. Submit a password change; revisiting the original form URL starts a new verification. To see the timeout without changing the password, open a verified password-change form and wait five minutes before refreshing it.

## How it works

[`StepUpAuthentication.cs`](Security/StepUpAuthentication.cs) registers two ASP.NET Core authorization policies. The static server-rendered Identity pages use those policies on both GET and POST. An authenticated GET without a suitable grant goes to the corresponding verification page; a POST without a grant is rejected rather than saved or replayed.

[`StepUp.razor`](Components/Account/Pages/Manage/StepUp.razor) verifies credentials with Identity and counts failed verification attempts toward Identity lockout. It issues a server-side grant bound to the current sign-in session and the account's security stamp and MFA state. It does not create a new login session or use Identity's remembered-browser cookie to skip the authenticator check. The password-change handler claims the operation grant atomically just before calling Identity's normal password-change API; the new password is never included in the grant or retained during step-up.

**Scope:** This is a single-instance sample. Grants are held in memory and are lost on restart. A multi-instance deployment needs a shared store with atomic consumption, as well as shared Data Protection keys. Grants are bound to the sign-in ticket, not to a device; a copied active ticket is not a separate session. Passwordless step-up, account recovery, and other account-management actions are outside these examples. The password-change grant authorizes a specific attempt, not an approved payload; a payment or transfer approval would also need to bind the exact amount, beneficiary, and other material details. The template's on-screen email confirmation is for local demos only.

For the terminology, see [OAuth step-up authentication and freshness (RFC 9470)](https://www.rfc-editor.org/rfc/rfc9470.html) and the [OWASP Transaction Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html). The sample implements local Identity policies, not the OAuth protocol.
