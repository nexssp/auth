// Package nexssflow exposes auth session and host-authorized lifecycle actions
// to Flow runners. Configured @require options declare invocation-scoped Auth
// providers; legacy callers may continue supplying runtime dependencies.
package nexssflow

import (
	"embed"
	"errors"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/compiler/contracts"
	"github.com/nexssp/kernel/action"
	thttpflow "github.com/nexssp/transport/thttp/nexssflow"

	"github.com/nexssp/auth"
)

const (
	BundleID         = "nexssp_auth_nexssflow"
	LibraryName      = "auth"
	AuthRoutesModule = "nflows/auth.nflow"
)

//go:embed nflows examples/*.nflow
var fixtures embed.FS

// Bundle is the conventional Flow extension factory resolved by
// `@require github.com/nexssp/auth`. A bare require exposes the host runtime;
// explicit provider options select the local development provider set.
func Bundle(opts map[string]string) compiler.Bundle {
	actions := []action.AnyAction{
		runtimeAction[auth.CurrentSessionRequest, auth.CurrentSessionResponse](
			"auth.current_session", "Read the current host-owned browser session",
			func(service *auth.Service, _ ActionBoundary) action.AnyAction {
				return auth.NewCurrentSessionAction(service)
			},
		),
		runtimeAction[registerRequest, registerResponse](
			"auth.register", "Register a password account using host-owned policy and a host-established browser session", newRegisterAction,
		),
		runtimeAction[loginRequest, loginResponse](
			"auth.login", "Authenticate with a password and begin a host-owned second-factor login", newLoginAction,
		),
		runtimeAction[mfaVerifyRequest, mfaVerifyResponse](
			"auth.login_mfa", "Verify a second-factor challenge and establish a host-owned browser session", newMFAVerifyAction,
		),
		runtimeAction[secondFactorSettingsRequest, secondFactorSettingsResponse](
			"auth.second_factor_settings_set", "Enable or disable the current account's configured second-factor method", newSetSecondFactorAction,
		),
		runtimeAction[logoutRequest, logoutResponse](
			"auth.logout", "End the current host-owned browser session", newLogoutAction,
		),
		runtimeAction[passwordForgotRequest, passwordForgotResponse](
			"auth.password_forgot", "Request a password-reset email without revealing whether an account exists", newPasswordForgotAction,
		),
		runtimeAction[passwordResetRequest, passwordResetResponse](
			"auth.password_reset", "Consume a one-time password-reset token and revoke prior auth state", newPasswordResetAction,
		),
		runtimeAction[emailVerifyRequest, emailVerifyResponse](
			"auth.email_verify", "Consume a one-time email-verification token", newEmailVerifyAction,
		),
		runtimeAction[emailResendRequest, emailResendResponse](
			"auth.email_resend", "Request an email-verification message without revealing account state", newEmailResendAction,
		),
	}
	accountListConfig, accountListConfigErr := compiler.Decode[runtimeProviderConfig](opts)
	if accountListConfigErr == nil && accountListConfig.ExposeAccountList {
		actions = append(actions, runtimeAction[auth.AccountListRequest, auth.AccountListResponse](
			"auth.account_list", "List non-sensitive account summaries for a host-authorized administrator",
			func(service *auth.Service, _ ActionBoundary) action.AnyAction {
				return auth.NewAccountListAction(service)
			},
		))
	}
	actions = append(actions, apiKeyActions()...)
	hasConfiguredProviders := opts != nil && opts["store"] != ""
	if !hasConfiguredProviders {
		actions = append(actions, hostRuntimeActions()...)
	}
	bundle := compiler.Bundle{
		ID:           BundleID,
		Libraries:    []action.Library{{Name: LibraryName, Actions: actions}},
		Fixtures:     fixtures,
		ArgSchemas:   apiKeyArgSchemas(),
		WrapPipeline: bridgeAuthRuntimePipeline,
	}
	switch {
	case accountListConfigErr != nil:
		bundle.ServiceProviders = []contracts.ServiceProvider{invalidRuntimeConfigurationProvider(accountListConfigErr)}
		bundle.RequiredServices = []string{ServiceSlotService, thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName)}
	case hasConfiguredProviders:
		providers, required, err := runtimeProviderBundles(opts)
		if err != nil {
			providers = []contracts.ServiceProvider{invalidRuntimeConfigurationProvider(err)}
			required = []string{ServiceSlotService, thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName)}
		}
		bundle.ServiceProviders = providers
		bundle.RequiredServices = required
	default:
		bundle.ServiceProviders = []contracts.ServiceProvider{hostRuntimeServiceProvider()}
	}
	return withAuthRoutesModule(bundle)
}

// NewBundle omits guarded auth lifecycle actions for hosts that have not
// configured Flow-action request authorization. Policy-neutral API-key helpers
// remain available.
func NewBundle(service *auth.Service) compiler.Bundle {
	return newBundle(service, nil)
}

// NewBundleWithBoundary exposes auth lifecycle actions only when the host
// provides their mandatory caller, CSRF/origin, Turnstile, and rate-limit guard.
func NewBundleWithBoundary(service *auth.Service, boundary ActionBoundary) (compiler.Bundle, error) {
	if service == nil || boundary == nil {
		return compiler.Bundle{}, errors.New("nexssflow: auth service and Flow action boundary are required")
	}
	return newBundle(service, boundary), nil
}

func newBundle(service *auth.Service, boundary ActionBoundary) compiler.Bundle {
	actions := []action.AnyAction{auth.NewCurrentSessionAction(service)}
	actions = append(actions, apiKeyActions()...)
	if boundary != nil {
		actions = append(actions,
			newRegisterAction(service, boundary),
			newLoginAction(service, boundary),
			newMFAVerifyAction(service, boundary),
			newSetSecondFactorAction(service, boundary),
			newLogoutAction(service, boundary),
			newPasswordForgotAction(service, boundary),
			newPasswordResetAction(service, boundary),
			newEmailVerifyAction(service, boundary),
			newEmailResendAction(service, boundary),
		)
	}
	return compiler.Bundle{
		ID:           BundleID,
		Libraries:    []action.Library{{Name: LibraryName, Actions: actions}},
		Fixtures:     fixtures,
		ArgSchemas:   apiKeyArgSchemas(),
		WrapPipeline: bridgeHTTPExchange,
	}
}

func apiKeyArgSchemas() map[string][]compiler.ArgFieldSpec {
	return map[string][]compiler.ArgFieldSpec{
		"auth.api_key_parse":                {{Name: "value", Kind: compiler.ArgSecret}},
		"auth.api_key_authorization_digest": {{Name: "authorization", Kind: compiler.ArgSecret}},
		"auth.api_key_authorization_verify": {{Name: "authorization", Kind: compiler.ArgSecret}},
		"auth.api_key_reveal_once":          {{Name: "value", Kind: compiler.ArgSecret}},
	}
}

func withAuthRoutesModule(bundle compiler.Bundle) compiler.Bundle {
	bundle.SourceModules = fixtures
	bundle.ExportedModules = []string{AuthRoutesModule}
	return bundle
}
