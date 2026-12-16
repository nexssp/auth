# `nexssflow`: importable authentication routes

The Auth bundle exports [`nflows/auth.nflow`](nflows/auth.nflow), which defines ten route-bound pipelines: `GET /auth/session`; `PUT /auth/mfa/settings`; and `POST` routes for registration, login, email-code verification, logout, password reset, and email verification/resend. Email-code MFA is disabled by default and is required at login only for accounts that enable it after verifying their email. The login challenge stays in a short-lived, path-scoped HttpOnly cookie rather than the Flow response. The bundle does not own the HTTP listener; use Transport's standard `thttp.listen`.

> **Production deployment contract.** The host-configured runtime requires production-owned credentials, policy, and infrastructure configuration. Apply `auth.runtime.migrate()` as a separate privileged deployment step; at HTTP startup call `auth.runtime.initialize()` before `thttp.listen`, then `auth.runtime.shutdown()` after the listener exits. Do not use the development SQLite provider set for production.

For the built-in host runtime, `AUTH_TURNSTILE_ENABLED` defaults to `true`; set it to `false` to disable the Turnstile challenge wrapper while origin/CSRF and rate-limit checks remain active. When enabled, `AUTH_TURNSTILE_SECRET_KEY` and `AUTH_TURNSTILE_HOSTNAME` are both required and validated at startup. Flow request schemas allow `turnstile_token` to be omitted, but the enabled action boundary rejects a missing or invalid response.

## Provider-composed local development

The supported provider-composed integration proof is [`examples/app.dev.nflow`](examples/app.dev.nflow). Its `@require` configuration selects SQLite account/token storage, in-memory browser sessions and rate limiters, local host policy/security boundaries, and SMTP email rendering/delivery. It is intentionally development-only: it binds loopback HTTP, allows insecure cookies only for that loopback origin, and expects an SMTP-compatible server such as Mailpit on `127.0.0.1:1025`. It is not a production provider set.

Provider options are validated and resolved per Flow invocation. Missing, unknown, ambiguous, or incorrectly typed services fail closed before the HTTP listener binds. The Transport middleware provider named `nexss-auth` resolves its middleware from that invocation's service registry; host-configured Auth routes require this provider to be explicitly selected through Transport's `middleware_providers` option (for example, `middleware_providers: "nexss-auth"`). If it is omitted, Auth HTTP routes fail closed. The runner closes provider resources after success, failure, or cancellation.

The example uses local `@require` paths so it can exercise unpublished changes across the Auth, Flow, and Transport checkouts. When those APIs have not been released together, use a Go workspace linking the three local modules. The example's routes are deliberately limited to the password/session lifecycle; OAuth is not configured by its SQLite provider set.

## Host-configured integration

Hosts that already construct an `auth.Service` can use `NewBundleWithBoundary(service, boundary)` for statically configured Flow actions. `NewBundle(service)` remains session-only; credential-bearing actions require a host boundary. The host owns the account/token store, browser sessions, policy, email sender, and the `ActionBoundary` that enforces origin/CSRF, anti-abuse, rate limits, and registration policy.

The optional `auth.account_list` action is internal and disabled by default; provider-composed hosts must explicitly set `expose_account_list: "true"` to register it. It is not included in the embedded public auth routes. Because it returns account IDs, emails, usernames, and email-verification status, the host must validate the current server-side session and its own administrator authorization before invoking the action. Do not bind it directly to a public route or trust caller-supplied identities or roles.

Custom hosts attaching request-scoped dependencies must resolve the browser session from trusted host state, attach the active exchange with `transport.WithHTTPExchange`, call `nexssflow.WithResolvedBrowserSession(ctx, accountID)` (use an empty account ID for an anonymous result), then attach the service and boundary with `nexssflow.WithRuntimeDependencies`. This records that the host handled session resolution; it does not authenticate a request by itself. The Auth host middleware performs this integration for Flow pipelines and raw HTTP handlers. Do not trust caller-provided identity headers or retain/serialize a response writer.

For public browser-facing deployments, configure Cloudflare Turnstile in the host and wrap the `ActionBoundary`; the Flow package does not load a `.env` file or read environment variables. Keep the Turnstile secret server-only and fail closed on Siteverify outages. See the [host integration guide](../HOST_INTEGRATION.md) for the remaining host responsibilities.

## OAuth and desktop endpoints

The existing core HTTP handler still supports OAuth and desktop protocols, but the provider-composed SQLite example does not configure OAuth providers, OAuth state storage, pending-link storage, or provider-identity persistence. Provider login/link operations therefore remain unavailable in that example; do not treat the account store's fail-closed `ErrOAuthUnavailable` methods as an OAuth implementation.

For OAuth-capable deployments, configure the existing `auth.Service` with verified provider adapters and the required state/link stores, create it with the host-owned security boundary, then mount `auth.NewSecureHTTPHandler` routes as `thttp.RawHandler` bindings in a host-owned action bundle (or mount the handler on a host-owned mux). The legacy `Plugin` OAuth raw routes remain a separate development/test-only API. Do not add fake Flow pipelines for these raw protocols, and do not use the local SQLite provider set as their persistence layer.

## Flow use without an HTTP server

For action-level composition without a public listener, use [`examples/auth_full_lifecycle.nflow`](examples/auth_full_lifecycle.nflow) and attach `WithRuntimeDependencies(ctx, service, actionBoundary)` to each protected Flow execution.

## Request limits and credentials

Standard Transport applies its general HTTP decoding and body limits. If an application needs a smaller request-body limit, JSON-only behavior, or other edge controls, enforce those in host middleware. Never put passwords, tokens, Turnstile responses, or provider credentials in `.nflow` source, shell arguments, journals, retries, caches, or unredacted telemetry. Keep provider callback URLs fixed and OAuth redirects allowlisted.
