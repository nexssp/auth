# Host integration and production security

`nexssp/auth` supplies generic authentication use cases; it does not make a deployment secure by itself. Production hosts must provide durable storage, deployment secrets, browser-session policy, rate limits, app-specific registration rules, and authorization. Do not treat successful compilation or a passing test suite as a security review of the host.

## Use the storage-neutral service

Production code should build `auth.Service` with host implementations of `AccountStore`, `HostPolicy`, `BrowserSessionHost`, and `BrowserSessionLifetime`. Add email, one-time-token, OAuth-state, pending-link, desktop-auth, and bearer-token adapters only for features the host actually enables. The `NewService` constructor requires the account store, host policy, browser session host, and session lifetime.

The host must preserve the contracts documented on each interface. In particular, account uniqueness and registration eligibility must be atomic; reset and verification token consumption must be single-use; password resets must run `UpdatePasswordAndRevokeAuth` and `MarkEmailVerified` in the same `callbackCtx` transaction as `OneTimeTokenStore.ConsumeOneTimeToken` so password update, auth revocation, and email verification succeed or roll back atomically; `MarkEmailVerified` must be idempotent when an account is already verified; OAuth state and desktop code exchange must be atomic; and provider identity linking must require the signed-in account's explicit action. If an adapter cannot provide an operation's required atomicity, it must fail closed rather than emulate it with separate reads and writes. Use a database-backed or distributed rate limiter for multi-instance deployments rather than relying on per-process memory.

When an `EmailSender` is configured with reset or verification token storage, that token store must also implement `OneTimeTokenRevoker`. `NewService` rejects email-backed token configurations without revocation. If revocation itself fails after a delivery failure, the service returns both errors; the generic forgot/resend HTTP response remains non-enumerating, so hosts that need operational alerts must monitor this failure through a privacy-safe channel.

The current `Service` contracts are not implemented by the legacy `GORMStore` or `NewMemoryStore`; those implement the older `Store` API. A host that uses `Service` must implement each enabled modern interface and its atomicity guarantees itself, including `AuthenticatedProviderIdentityLinker` whenever signed-in identity linking is enabled. The legacy stores provide separate optional atomic token capabilities for refresh rotation, password reset, and email verification; legacy API flows refuse the affected operation when a store lacks its required capability. `GORMStore` implements these capabilities transactionally and `NewMemoryStore` serializes them in-process, but neither fact makes the legacy plugin suitable for production. A passing library test suite does not establish correctness of host adapters, database transactions, session cookies, trusted-proxy configuration, or application authorization.

Password hashes remain PHP-compatible bcrypt (`$2y$`) and Go-compatible bcrypt (`$2a$`). New hashes use bcrypt cost 12. Verification rejects malformed hashes and costs above 12, and normalizes bcrypt work to cost 12 for known, unknown, and invalid-hash login paths; this deliberately increases work for lower-cost stored hashes, so hosts must enforce request rate and concurrency limits. Inventory existing hashes before adopting the cap: any stored hash above cost 12 is rejected and requires a deliberate migration or password reset. Benchmark any future work-factor increase under the host's real concurrency and rate limits.

## Reuse the HTTP rate-limit boundary

The package can compose the existing `security/ratelimit` limiter with the host's `RequestBoundary`, so hosts do not need to reimplement rate-limit plumbing. With the package HTTP handler, the configured rate-limited boundary can preflight eligible auth operations before the handler reads/parses the request body, then avoids charging the same request twice when normal authorization runs. This reduces body-parsing work for limited callers, but does not replace edge/proxy request-size limits or protect custom middleware that reads the body first. The host still chooses thresholds/backends and supplies `Key`, which must derive caller identity from trusted middleware or a correctly configured proxy chain—not directly from caller-controlled forwarded headers. Use a keyed digest if the backend would otherwise retain personal identifiers. A denial maps to HTTP `429`, and key-derivation or backend failures fail closed with HTTP `503`.

```go
rateLimitedBoundary, err := auth.NewRateLimitedRequestBoundary(hostRequestBoundary, auth.RateLimitConfig{
    Default: ratelimit.NewRedisLimiter(redisClient, 10, 20, "myapp:auth"),
    Operations: map[auth.BoundaryOperation]ratelimit.Limiter{
        auth.BoundaryLogin: ratelimit.NewRedisLimiter(redisClient, 2, 5, "myapp:auth:login"),
    },
    Key: hostAuthRateLimitKey, // host function using trusted client/session identity
})
if err != nil {
    return err
}

handler, err := auth.NewHTTPHandler(auth.HTTPConfig{
    Service:  service,
    Boundary: rateLimitedBoundary,
})
```

The adapter adds an `auth:<operation>:` prefix to each key, so operations have separate buckets even when they share one limiter. `Default` covers every auth operation and `Operations` overrides only the listed ones. Keep request-origin/CSRF checks, Turnstile, terms and registration eligibility in the wrapped host boundary; rate limiting does not replace those controls. The in-memory rate limiter and in-memory fail2ban state are bounded to limit process memory growth, but are process-local and can be evaded across replicas or restarts. For multi-instance deployments, use a shared limiter such as Redis rather than `ratelimit.NewMemoryLimiter`.

For public browser routes, pass `rateLimitedBoundary` to `NewSecureHTTPHandler`; its Turnstile boundary invokes the wrapped boundary first, so rate limiting runs before Siteverify, and the HTTP handler can preflight the limiter before reading the body. Use `NewHTTPHandler` directly only when the host supplies equivalent server-side anti-abuse verification itself.

## Require Turnstile on public browser auth

Create Cloudflare Turnstile keys for the exact browser hostname. Configure these values in the host environment or secret manager before creating the HTTP handler or Flow boundary:

```text
TURNSTILE_SITE_KEY=<public site key; browser use only>
TURNSTILE_SECRET_KEY=<server-only secret; never expose to the browser>
TURNSTILE_EXPECTED_HOSTNAME=auth.example.com
```

The host owns environment loading: this library does not parse `.env` files or choose environment variable names. The frontend must load Cloudflare's widget script, render it with the public site key and the matching operation action, and send the challenge response as `turnstile_token`. For example, use action names `login`, `mfa_verify`, `register`, `password_reset`, `email_verify`, `oauth_begin`, and `desktop_start`; email resend shares the `email_verify` action. Do not put response tokens or secret keys in source files, URLs, command arguments, retries, logs, or traces.

Build a verifier once at process startup and use the secure HTTP constructor:

```go
verifier, err := auth.NewCloudflareTurnstileVerifier(auth.CloudflareTurnstileConfig{
    SecretKey:        os.Getenv("TURNSTILE_SECRET_KEY"),
    ExpectedHostname: os.Getenv("TURNSTILE_EXPECTED_HOSTNAME"),
})
if err != nil {
    return err
}

handler, err := auth.NewSecureHTTPHandler(auth.HTTPConfig{
    Service:  service,
    Boundary: hostRequestBoundary,
}, verifier)
if err != nil {
    return err
}
```

`NewSecureHTTPHandler` adds server-side Siteverify checks for login, MFA verification, registration, password forgot/reset, email verification, OAuth begin, and desktop authorization start. It checks `success`, the configured hostname, and the exact action. It does not retry single-use response tokens. The host boundary still must enforce request origin/CSRF, trusted identity, registration eligibility, and rate limits. A Siteverify outage returns a generic retryable `503`; it does not bypass the challenge.

For Flow, construct `nexssflow.NewTurnstileActionBoundary(hostActionBoundary, verifier, auth.DefaultTurnstileOperations()...)` and pass that wrapper to `WithRuntimeDependencies` for every protected execution. Use the same verifier for raw HTTP handlers. If a host chooses a different anti-abuse product or a different set of challenged operations, it may use the lower-level constructors, but must enforce an equivalent server-side check before the auth service consumes credentials.

Follow Cloudflare's [server-side validation guide](https://developers.cloudflare.com/turnstile/get-started/server-side-validation/). Cloudflare's [test keys](https://developers.cloudflare.com/turnstile/troubleshooting/testing/) are intended for non-production tests; never use them in a public deployment or infer production readiness from a passing test-key response.

## Sessions, identity, and application authorization

The host owns session-cookie issuance and must rotate the session identifier on login and privilege changes. Set `Secure`, `HttpOnly`, and an appropriate `SameSite` value; scope cookies narrowly; enforce idle and absolute expiry; and implement CSRF protection for cookie-authenticated state changes. The `BrowserSessionHost` is responsible for these behaviors. `HTTPHandler` attaches the active exchange for its own routes; Flow or other host-managed executions must attach it with `WithHTTPExchange`. Use request/response objects only for the current call and never retain or serialize a response writer.

The production NFlow Auth runtime uses `NewRedisBrowserSessionHost` with its shared `AUTH_REDIS_URL`: opaque session records are keyed by the SHA-256 digest of the cookie, rotation and idle-expiry refresh are atomic Redis scripts, and Redis TTLs enforce idle and absolute expiry across replicas. PostgreSQL remains authoritative for accounts and `AuthVersion`; the session host checks the current account version before accepting a record, so password-reset revocation is not delayed by a cache. Protect Redis as sensitive authentication infrastructure and use the runtime's TLS-enforced Redis URL for remote deployments. `ServiceStore` remains available as the PostgreSQL-backed `BrowserSessionHost` for other hosts.

Derive the current account from a validated host session. Never trust caller-supplied identity headers, tenant IDs, workspace IDs, roles, or forwarded-IP headers. Configure the trusted-proxy chain before using client IPs for rate limits. This package does not decide tenant membership, tenant-to-database routing, workspace/project access, roles, or resource permissions; authorize each operation in the host using current server-side state.

The optional `auth.account_list` capability returns account IDs, emails, usernames, and email-verification status. It is internal and disabled by default. When a host explicitly enables it, validate the active server-side session and the host's administrator role or permission before invocation. This package does not perform that authorization; never expose the action directly as a public route or rely on caller-supplied identity or role claims.

## Registration, email, and OAuth

The host `HostPolicy` is responsible for invites, terms acceptance, signup eligibility, first-admin creation, and email-verification mode. Keep those decisions and account persistence in one transaction. The host owns sender identity, canonical reset/verification links, delivery retries, abuse throttling, and suppression policy. The Auth NFlow host runtime supplies its SMTP adapter and embedded templates for password reset, email verification, and login codes; NFlow's generic `template.render` action only renders data and is not an email delivery path. The generic service avoids revealing whether an account exists for reset and resend requests, but the host must keep timing and delivery behavior from reintroducing an oracle.

The modern Auth service has a `SecondFactorProvider` boundary and an `EmailCodeMFAProvider` implementation. The host runtime exposes email-code MFA as an account setting, disabled by default; only an account with a verified email can enable it, and login requires a second factor only when that account's persisted preference is enabled. The current provider sends a six-digit code to the verified account email, stores only a keyed verifier in PostgreSQL, expires the challenge after five minutes, and allows at most five failed attempts. A successful password check returns a short-lived challenge but does not create a browser session; the NFlow `auth.login_mfa` action and `/auth/login/mfa` route verify the code before session creation. The challenge token is carried in a five-minute, path-scoped HttpOnly cookie and is not returned in Flow JSON. Set `AUTH_MFA_PEPPER` to at least 32 random bytes, stable across replicas and restarts. The text email template is embedded at `nexssflow/templates/email_login_code.tmpl`; NFlow's generic `template.render` action is not a mail-delivery path. Future factors can implement `SecondFactorProvider` without moving app orchestration out of NFlow.

Use fixed OAuth callback URLs registered at the provider; never accept a callback destination supplied by the browser. Validate provider configuration, use HTTPS, keep secrets server-side, and redact authorization codes, state values, tokens, and callback URLs from logs. OAuth begin and callback requests must carry the same host-issued opaque browser-cookie ID. Before calling the service or handler, host middleware attaches only its SHA-256 digest to the request context:

```go
ctx := auth.WithBrowserSessionBinding(request.Context(), auth.TokenDigest(browserCookie.Value))
request = request.WithContext(ctx)
```

Create an anonymous browser cookie before OAuth begins when no cookie exists, preserve it through the provider redirect, and never pass the raw cookie ID to the auth library. The `OAuthStateStore` adapter must persist `PendingOAuthState.BrowserSessionBindingDigest` for every flow and `LinkAuthVersion` for signed-in link flows; a link callback fails closed if that session has ended or the account version has changed. Stores that enable signed-in linking must also implement `AuthenticatedProviderIdentityLinker`, checking the expected account email and `AuthVersion` and persisting the link in the same transaction. Any security-sensitive account identity change must increment `AuthVersion`. Older pending records without the required binding/version are rejected, so users must restart those sign-ins. On Apple's cross-site `form_post`, the browser must send that same cookie and the host middleware must attach its digest; configure it with `SameSite=None; Secure` (and `HttpOnly`). Missing or mismatched bindings fail closed before provider code exchange. Matching provider email alone must not link identities; this package's production service requires an explicit signed-in account-link action.

If desktop bearer credentials are enabled, treat them as secrets: send them only over TLS, persist only their digest, scope their lifetime narrowly, and call `Service.RevokeDesktopBearer` during authenticated logout or credential replacement. Re-check account auth version and expiry when resolving a bearer; revocation cannot retract stateless access tokens already issued to a client.

## Legacy API

`auth.New(Config)` is deprecated and restricted to explicit `dev`, `development`, or `test` environments. It is not a production compatibility path: its legacy behavior does not replace the host-owned service, session, Turnstile, and authorization boundaries. Do not label a public deployment `development` to bypass the restriction. The legacy middleware also no longer accepts credentials from query strings.

The legacy `Store`, `GORMStore`, and `NewMemoryStore` APIs also include older token, OAuth, role, and tenancy behavior; they do not provide the modern `Service` interface. Refresh rotation now requires `RefreshTokenRotator`; password reset requires `PasswordResetTokenConsumer`; verification and email MFA code consumption require `EmailVerificationTokenConsumer` or `VerificationTokenConsumer` as appropriate. These operations return unavailable when the store lacks the necessary atomic capability; do not replace that failure with a read-then-delete workaround. `GORMStore` performs these transitions transactionally. Do not use legacy stores as drop-in production persistence for `Service`, and do not treat legacy tenant or role data as application authorization policy.

Email MFA codes are six digits and low entropy, so the library stores a keyed HMAC verifier rather than the raw code. Configure `MFAPepper` or the `AUTH_MFA_PEPPER` environment variable with at least 32 random bytes, using the same secret on every replica; an omitted pepper is generated per process for development/test and makes outstanding codes unverifiable after restart or on another replica. Rotating the pepper invalidates outstanding codes. Password reset now atomically removes pending reset and verification/MFA codes; the legacy plugin also binds its short-lived MFA pre-auth token to the initiating password hash and rejects it after a reset. A narrow race remains possible if reset commits immediately after MFA completion checks the current hash; the legacy API has no persistent session-version validation for its stateless access JWTs, which is one reason it is not for production. The legacy plugin rate-limits failed MFA attempts by account as well as caller IP, but custom hosts or standalone `EmailMFAProvider` integrations must apply equivalent per-account and per-caller throttling. The legacy `Config`/`Plugin` surface remains development/test-only.

## AES-GCM encryption helper key

If the host uses the separate `auth/crypto` helper, set `NEXSS_CRYPTO_KEY` before encrypting or decrypting. It must represent exactly 32 key bytes, supplied as raw bytes, 64 hexadecimal characters, or Base64. The package now returns an error when the key is missing or malformed; it no longer provides a fixed development fallback or silently pads/truncates a value. Store the key in a secret manager and do not log or print it.

Before upgrading, identify the effective key used for existing ciphertext. The old helper padded short values with zero bytes and truncated long values to the first 32 bytes; those ciphertexts will only decrypt when the exact old 32-byte effective key is supplied (for example, encoded as 64 hex characters). Plan any conversion/re-encryption under controlled access before rotating the key. Never replace a production key without a tested backup/restore and data-migration plan.

## TLS, cryptographic agility, and post-quantum readiness

`HTTPHandler` is an HTTP handler, not a TLS server: the host or reverse proxy owns inbound TLS policy, certificate renewal, HTTPS redirects, HSTS, and protection of the origin from direct public access. Prefer TLS 1.3 at the edge and retain TLS 1.2 only where interoperability requires it; verify the actual public endpoint and proxy configuration rather than inferring it from this library's Go version. The auth package does not set an inbound `tls.Config` or enforce a TLS minimum.

OAuth provider calls use the configured `HTTPClient`. The package wraps a copy with a timeout and disables redirects, but the host remains responsible for any custom `Transport` or `RoundTripper`; do not disable certificate verification or replace system/provider trust roots without a reviewed reason. Check outbound TLS behavior against the actual Go runtime and client configuration.

This repository is not post-quantum ready for public-key authentication: the legacy JWT API signs with RS256, Apple client-secret signing uses ES256/P-256, and OIDC provider token signatures are classical. The `auth/crypto` helper uses AES-256-GCM and does not make the public-key flows post-quantum. No PQC migration policy or hybrid-signature support is implemented here. Do not claim PQC readiness based on a modern Go version or a TLS handshake alone; inventory the deployed proxy, runtime, clients, provider algorithms, and persisted credentials, then plan migration and crypto agility against current standards and provider support. Do not swap algorithms in the library without an interoperability and key-migration plan.
