using System.Security.Claims;
using AspNetCoreAuthSample.Data;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http.HttpResults;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AspNetCoreAuthSample.Security;

internal static class OidcAuthentication
{
    internal const string ConsoleClientId = "auth-sample-cli";
    internal const string ConsentPath = "/connect/consent";
    internal const string VerificationPath = "/connect/verify";
    internal const string VerificationDecisionPath = "/connect/verify/decision";

    internal static void AddOidcAuthentication(this IServiceCollection services, IHostEnvironment environment)
    {
        services.AddOpenIddict()
            .AddCore(options => options.UseEntityFrameworkCore().UseDbContext<ApplicationDbContext>())
            .AddServer(options =>
            {
                options.SetAuthorizationEndpointUris("connect/authorize")
                    .SetDeviceAuthorizationEndpointUris("connect/device")
                    .SetEndUserVerificationEndpointUris(VerificationPath.TrimStart('/'),
                        VerificationDecisionPath.TrimStart('/'))
                    .SetTokenEndpointUris("connect/token")
                    .SetRevocationEndpointUris("connect/revoke");

                options.AllowAuthorizationCodeFlow()
                    .RequireProofKeyForCodeExchange()
                    .AllowDeviceAuthorizationFlow()
                    .AllowRefreshTokenFlow();
                // Accept only S256 PKCE challenges. "plain" sends the verifier itself, so it adds nothing if the
                // authorization request is observed (RFC 9700 §2.1.1).
                options.Configure(server => server.CodeChallengeMethods.Remove(CodeChallengeMethods.Plain));
                options.RegisterScopes(Scopes.OpenId, Scopes.Profile, Scopes.OfflineAccess);
                OidcStepUp.CarryDeviceStepUpRequests(options);

                if (!environment.IsDevelopment())
                {
                    throw new InvalidOperationException(
                        "Configure persistent OpenIddict signing and encryption certificates before running outside Development.");
                }
                options.AddDevelopmentEncryptionCertificate()
                    .AddDevelopmentSigningCertificate();

                options.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableEndUserVerificationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough();
            })
            .AddValidation(options =>
            {
                options.UseLocalServer();
                // Check each access token's database entry so revoked tokens (client logout) stop working
                // immediately instead of when they expire. This costs one lookup per API request.
                options.EnableTokenEntryValidation();
                options.UseAspNetCore();
            });

        services.AddHostedService<ConsoleClientRegistration>();
        services.AddScoped<OidcApprovals>();
    }

    internal static void MapOidcEndpoints(this WebApplication app)
    {
        var connect = app.MapGroup("/connect")
            .WithMetadata(new SkipStatusCodePagesAttribute());
        connect.AddEndpointFilter(async (context, next) =>
        {
            context.HttpContext.Response.Headers.CacheControl = "no-store";
            return await next(context);
        });

        connect.MapMethods("/authorize", [HttpMethods.Get, HttpMethods.Post], AuthorizeAsync)
            // OpenIddict reads the approval form before endpoint filters run; validate explicitly in the handler.
            .DisableAntiforgery();
        connect.MapPost("/token", ExchangeAsync);
        connect.MapMethods("/verify/decision", [HttpMethods.Get, HttpMethods.Post], DecideDeviceRequestAsync)
            .RequireAuthorization()
            // OpenIddict reads this form before endpoint filters run; validate explicitly in the handler.
            .DisableAntiforgery();
    }

    // Approval pages must not be cached, and must not be framed by another site to trick the user into clicking
    // Approve (clickjacking).
    internal static void SetApprovalPageHeaders(HttpResponse response)
    {
        response.Headers.CacheControl = "no-store";
        response.Headers.XFrameOptions = "DENY";
        response.Headers.ContentSecurityPolicy = "frame-ancestors 'none'";
    }

    private static async Task<IResult> AuthorizeAsync(HttpContext context, ICsrfProtection csrf,
        UserManager<ApplicationUser> users, SignInManager<ApplicationUser> signIn, SignInActivity activity,
        IOpenIddictApplicationManager applications, StepUpGrants grants, OidcApprovals approvals, TimeProvider clock)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");
        var result = await context.AuthenticateAsync(IdentityConstants.ApplicationScheme);
        var user = result.Succeeded ? await users.GetUserAsync(result.Principal) : null;
        if (user is null)
        {
            if (request.HasPromptValue(PromptValues.None))
            {
                return Forbid(Errors.LoginRequired, "The user is not signed in.");
            }

            // Sign in with the existing Identity pages, including MFA and passkeys, then resume this request.
            return TypedResults.Challenge(new AuthenticationProperties
            {
                RedirectUri = context.Request.PathBase + context.Request.Path + context.Request.QueryString
            }, [IdentityConstants.ApplicationScheme]);
        }

        // A native client can't prove its identity: any local app can use this client ID with its own loopback
        // listener. So every request needs the user's explicit approval, never silent issuance (RFC 8252 §8.6).
        if (request.HasPromptValue(PromptValues.None))
        {
            return Forbid(Errors.ConsentRequired, "The user must approve the sign-in.");
        }
        var isDecision = HttpMethods.IsPost(context.Request.Method);
        if (isDecision && !(await csrf.ValidateAsync(context)).IsAllowed)
        {
            return TypedResults.BadRequest();
        }

        // The request's own parameters, without this sample's approval and decision fields.
        var parameters = (isDecision
                ? context.Request.Form.Where(field => field.Key != "decision")
                : context.Request.Query.AsEnumerable())
            .Where(parameter => parameter.Key != OidcApprovals.ApprovalParameter)
            .ToList();

        // A decision the user made on the combined verify-and-approve step-up page for exactly this request.
        OidcApprovals.Decision? combinedDecision = null;
        if (!isDecision && context.Request.Query.ContainsKey(OidcApprovals.ApprovalParameter))
        {
            combinedDecision = await approvals.ClaimAsync(context, context.Request.Query[OidcApprovals.ApprovalParameter],
                user.Id, OidcApprovals.AuthorizationTarget(parameters));
            if (combinedDecision == OidcApprovals.Decision.Denied)
            {
                return await DenyAsync();
            }
        }

        // A client that asks for step-up (acr_values) gets it through the web app's step-up page, which also asks
        // the user to approve the sign-in and then returns here. A verification older than max_age doesn't count.
        OidcStepUp.Verification? verification = null;
        if (OidcStepUp.GetPurpose(request.GetAcrValues()) is { } purpose)
        {
            var verifiedAt = await grants.GetVerificationTimeAsync(context, purpose);
            if (verifiedAt is null ||
                request.MaxAge is { } maxAge && clock.GetUtcNow() - verifiedAt > TimeSpan.FromSeconds(maxAge))
            {
                return TypedResults.LocalRedirect(await approvals.BeginAsync(context, user.Id,
                    new(await GetClientNameAsync(applications, request.ClientId), purpose, UserCode: null),
                    OidcApprovals.AuthorizationTarget(parameters), "/connect/authorize" + QueryString.Create(parameters)));
            }
            verification = new(purpose, verifiedAt.Value);
        }

        if (!isDecision)
        {
            if (combinedDecision == OidcApprovals.Decision.Approved)
            {
                return await SignInAsync();
            }

            // OpenIddict has already validated the client and redirect URI. The approval page posts the same
            // parameters back here with the user's decision.
            return TypedResults.LocalRedirect($"~{ConsentPath}{QueryString.Create(parameters)}");
        }
        if ((string?)request["decision"] != "approve")
        {
            return await DenyAsync();
        }

        return await SignInAsync();

        async Task<IResult> SignInAsync() =>
            TypedResults.SignIn(await CreatePrincipalAsync(signIn, user, request.GetScopes(), verification),
                authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);

        async Task<IResult> DenyAsync()
        {
            await activity.RecordAsync(user.Id, SignInOutcome.Denied, SignInMethod.BrowserFlow,
                await GetClientNameAsync(applications, request.ClientId));
            return Forbid(Errors.AccessDenied, "The user denied the sign-in.");
        }
    }

    private static async Task<IResult> ExchangeAsync(HttpContext context, SignInManager<ApplicationUser> signIn,
        SignInActivity activity, IOpenIddictApplicationManager applications)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");
        if (!request.IsAuthorizationCodeGrantType() && !request.IsDeviceCodeGrantType() &&
            !request.IsRefreshTokenGrantType())
        {
            return Forbid(Errors.UnsupportedGrantType, "The grant type is not supported.");
        }

        // Reject the grant if the account changed (for example, a password reset), is locked out, or can no
        // longer sign in.
        var result = await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        var user = result.Principal is { } principal ? await signIn.ValidateSecurityStampAsync(principal) : null;
        SignInOutcome outcome = user is null ? SignInOutcome.NotAllowed
            : await signIn.UserManager.IsLockedOutAsync(user) ? SignInOutcome.LockedOut
            : !await signIn.CanSignInAsync(user) ? SignInOutcome.NotAllowed
            : SignInOutcome.Succeeded;

        // The first token issuance completes a sign-in; refreshes continue an existing one and aren't recorded.
        if (user is not null && !request.IsRefreshTokenGrantType())
        {
            await activity.RecordAsync(user.Id, outcome,
                request.IsDeviceCodeGrantType() ? SignInMethod.DeviceFlow : SignInMethod.BrowserFlow,
                await GetClientNameAsync(applications, request.ClientId));
        }
        if (outcome != SignInOutcome.Succeeded)
        {
            return Forbid(Errors.InvalidGrant, "The token is no longer valid.");
        }

        // Authorization and device codes carry the user's step-up verification into the first tokens; refreshes drop it.
        var verification = request.IsRefreshTokenGrantType() ? null : OidcStepUp.Read(result.Principal!);
        return TypedResults.SignIn(
            await CreatePrincipalAsync(signIn, user!, result.Principal!.GetScopes(), verification),
            authenticationScheme: OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<IResult> DecideDeviceRequestAsync(HttpContext context, ICsrfProtection csrf,
        UserManager<ApplicationUser> users, SignInManager<ApplicationUser> signIn, SignInActivity activity,
        IOpenIddictApplicationManager applications, StepUpGrants grants, OidcApprovals approvals)
    {
        // POST is the approval page's form. GET resumes after the combined verify-and-approve step-up page and only
        // acts on a decision recorded there, which is unguessable, single-use, and bound to this session.
        var isPost = HttpMethods.IsPost(context.Request.Method);
        if (isPost && !(await csrf.ValidateAsync(context)).IsAllowed)
        {
            return TypedResults.BadRequest();
        }

        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");
        var userCode = request.UserCode ?? "";
        var result = await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
        if (string.IsNullOrEmpty(result.Principal?.GetClaim(Claims.ClientId)))
        {
            return TypedResults.LocalRedirect($"~{VerificationPath}?status=invalid");
        }

        if (await users.GetUserAsync(context.User) is not { } user)
        {
            return TypedResults.Challenge(authenticationSchemes: [IdentityConstants.ApplicationScheme]);
        }

        bool approved;
        if (isPost)
        {
            approved = context.Request.Form["decision"] == "approve";
        }
        else if (await approvals.ClaimAsync(context, context.Request.Query[OidcApprovals.ApprovalParameter], user.Id,
            OidcApprovals.DeviceTarget(userCode)) is { } combinedDecision)
        {
            approved = combinedDecision == OidcApprovals.Decision.Approved;
        }
        else
        {
            return TypedResults.LocalRedirect($"~{VerificationPath}?user_code={Uri.EscapeDataString(userCode)}");
        }

        var clientName = await GetClientNameAsync(applications, result.Principal.GetClaim(Claims.ClientId));
        if (!approved)
        {
            await activity.RecordAsync(user.Id, SignInOutcome.Denied, SignInMethod.DeviceFlow, clientName);
            return TypedResults.Forbid(new AuthenticationProperties { RedirectUri = $"{VerificationPath}?status=denied" },
                [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
        }

        // The verification page already sent the user through step-up if the device asked for it; check again in
        // case that verification has since expired.
        OidcStepUp.Verification? verification = null;
        if (OidcStepUp.GetRequestedPurpose(result.Principal) is { } purpose)
        {
            if (await grants.GetVerificationTimeAsync(context, purpose) is not { } verifiedAt)
            {
                return TypedResults.LocalRedirect(await BeginDeviceApprovalAsync(context, approvals, user.Id,
                    new(clientName, purpose, userCode)));
            }
            verification = new(purpose, verifiedAt);
        }

        return TypedResults.SignIn(
            await CreatePrincipalAsync(signIn, user, result.Principal.GetScopes(), verification),
            new AuthenticationProperties { RedirectUri = $"{VerificationPath}?status=approved" },
            OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    // Sends the user to the combined verify-and-approve step-up page for a device sign-in.
    internal static Task<string> BeginDeviceApprovalAsync(HttpContext context, OidcApprovals approvals, string userId,
        OidcApprovals.PendingSignIn signIn) =>
        approvals.BeginAsync(context, userId, signIn, OidcApprovals.DeviceTarget(signIn.UserCode!),
            $"{VerificationDecisionPath}?user_code={Uri.EscapeDataString(signIn.UserCode!)}");

    private static async Task<string> GetClientNameAsync(IOpenIddictApplicationManager applications, string? clientId) =>
        clientId is { Length: > 0 } && await applications.FindByClientIdAsync(clientId) is { } application
            ? await applications.GetLocalizedDisplayNameAsync(application) ?? clientId
            : clientId ?? "Unknown client";

    private static async Task<ClaimsPrincipal> CreatePrincipalAsync(SignInManager<ApplicationUser> signIn,
        ApplicationUser user, IEnumerable<string> scopes, OidcStepUp.Verification? verification = null)
    {
        // Keep Identity's user ID and security stamp claims for token refresh checks. They have no
        // destination, so OpenIddict stores them only in codes and refresh tokens, not access tokens.
        var principal = await signIn.CreateUserPrincipalAsync(user);
        var identity = new ClaimsIdentity(principal.Claims, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme,
            Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, await signIn.UserManager.GetUserIdAsync(user))
            .SetClaim(Claims.Name, await signIn.UserManager.GetUserNameAsync(user));
        identity.SetScopes(scopes);
        if (verification is not null)
        {
            OidcStepUp.AddClaims(identity, verification);
        }
        var securityStamp = signIn.Options.ClaimsIdentity.SecurityStampClaimType;
        identity.SetDestinations(claim => claim.Type switch
        {
            Claims.Subject => [Destinations.AccessToken, Destinations.IdentityToken],
            Claims.Name when identity.HasScope(Scopes.Profile) => [Destinations.AccessToken, Destinations.IdentityToken],
            OidcStepUp.AcrClaim or OidcStepUp.AuthTimeClaim => [Destinations.AccessToken, Destinations.IdentityToken],
            // A stepped-up access token carries the stamp so the API can reject it after a password or MFA change.
            // Access tokens are encrypted, so only this app can read it.
            _ when claim.Type == securityStamp && verification is not null => [Destinations.AccessToken],
            _ => []
        });
        return new ClaimsPrincipal(identity);
    }

    private static ForbidHttpResult Forbid(string error, string description) =>
        TypedResults.Forbid(new AuthenticationProperties(new Dictionary<string, string?>
        {
            [OpenIddictServerAspNetCoreConstants.Properties.Error] = error,
            [OpenIddictServerAspNetCoreConstants.Properties.ErrorDescription] = description
        }), [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
}

internal sealed class ConsoleClientRegistration(IServiceProvider services, ILogger<ConsoleClientRegistration> logger)
    : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await using var scope = services.CreateAsyncScope();
        var database = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>().Database;
        if ((await database.GetPendingMigrationsAsync(cancellationToken)).Any())
        {
            logger.LogWarning("The console client was not registered because database migrations are pending. " +
                "Apply the migrations and restart the app to use the OpenID Connect flows.");
            return;
        }

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = OidcAuthentication.ConsoleClientId,
            ClientType = ClientTypes.Public,
            ApplicationType = ApplicationTypes.Native,
            DisplayName = "ASP.NET Core auth sample CLI",
            // Native loopback redirect URIs match any port (RFC 8252).
            RedirectUris = { new Uri("http://127.0.0.1/callback") },
            Permissions =
            {
                Permissions.Endpoints.Authorization,
                Permissions.Endpoints.DeviceAuthorization,
                Permissions.Endpoints.Token,
                Permissions.Endpoints.Revocation,
                Permissions.GrantTypes.AuthorizationCode,
                Permissions.GrantTypes.DeviceCode,
                Permissions.GrantTypes.RefreshToken,
                Permissions.ResponseTypes.Code,
                Permissions.Scopes.Profile
            },
            Requirements = { Requirements.Features.ProofKeyForCodeExchange }
        };

        var applications = scope.ServiceProvider.GetRequiredService<IOpenIddictApplicationManager>();
        if (await applications.FindByClientIdAsync(descriptor.ClientId, cancellationToken) is { } application)
        {
            await applications.UpdateAsync(application, descriptor, cancellationToken);
        }
        else
        {
            await applications.CreateAsync(descriptor, cancellationToken);
        }
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
