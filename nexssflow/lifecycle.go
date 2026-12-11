package nexssflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/auth"
)

// ActionBoundary applies the host's caller, CSRF/origin, Turnstile, and
// rate-limit policy before a credential-bearing Flow action invokes auth.
// Hosts must derive those checks from trusted request context, never from
// caller-supplied identity fields.
type ActionBoundary interface {
	AuthorizeAuthFlowAction(ctx context.Context, operation auth.BoundaryOperation, turnstileToken string) error
}

type sensitiveInput string

func (sensitiveInput) MarshalJSON() ([]byte, error) { return json.Marshal("[REDACTED]") }
func (sensitiveInput) String() string               { return "[REDACTED]" }
func (sensitiveInput) GoString() string             { return "[REDACTED]" }
func (sensitiveInput) Format(state fmt.State, _ rune) {
	if _, err := io.WriteString(state, "[REDACTED]"); err != nil {
		return
	}
}
func (sensitiveInput) LogValue() slog.Value { return slog.StringValue("[REDACTED]") }

type registerRequest struct {
	Email          sensitiveInput `json:"email"`
	Username       sensitiveInput `json:"username"`
	Password       sensitiveInput `json:"password"`
	Confirmation   sensitiveInput `json:"confirmation"`
	InviteCode     sensitiveInput `json:"invite_code"`
	TermsAccepted  bool           `json:"terms_accepted"`
	TurnstileToken sensitiveInput `json:"turnstile_token"`
}

type registerResponse struct {
	RequestAccepted bool   `json:"request_accepted"`
	Message         string `json:"message"`
}

type loginRequest struct {
	Identifier     sensitiveInput `json:"identifier"`
	Password       sensitiveInput `json:"password"`
	TurnstileToken sensitiveInput `json:"turnstile_token"`
}

type loginResponse struct {
	Authenticated     bool   `json:"authenticated"`
	ChallengeRequired bool   `json:"challenge_required"`
	ChallengeMethod   string `json:"challenge_method,omitempty"`
	ChallengeHint     string `json:"challenge_hint,omitempty"`
	CredentialType    string `json:"credential_type"`
}

type mfaVerifyRequest struct {
	Code           sensitiveInput `json:"code"`
	TurnstileToken sensitiveInput `json:"turnstile_token"`
}

type mfaVerifyResponse struct {
	Authenticated  bool   `json:"authenticated"`
	CredentialType string `json:"credential_type"`
}

type secondFactorSettingsRequest struct {
	Enabled bool `json:"enabled"`
}

type secondFactorSettingsResponse struct {
	Enabled bool   `json:"enabled"`
	Method  string `json:"method"`
}

type logoutRequest struct{}

type logoutResponse struct {
	Authenticated bool `json:"authenticated"`
}

type passwordForgotRequest struct {
	Email          sensitiveInput `json:"email"`
	TurnstileToken sensitiveInput `json:"turnstile_token"`
}

type passwordForgotResponse struct {
	Message string `json:"message"`
}

type passwordResetRequest struct {
	Token          sensitiveInput `json:"token"`
	Password       sensitiveInput `json:"password"`
	Confirmation   sensitiveInput `json:"confirmation"`
	TurnstileToken sensitiveInput `json:"turnstile_token"`
}

type passwordResetResponse struct {
	PasswordChanged bool `json:"password_changed"`
}

type emailVerifyRequest struct {
	Token          sensitiveInput `json:"token"`
	TurnstileToken sensitiveInput `json:"turnstile_token"`
}

type emailVerifyResponse struct {
	EmailVerified bool `json:"email_verified"`
}

type emailResendRequest struct {
	Email          sensitiveInput `json:"email"`
	TurnstileToken sensitiveInput `json:"turnstile_token"`
}

type emailResendResponse struct {
	Message string `json:"message"`
}

func newRegisterAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.register", "Register a password account using host-owned policy and a host-established browser session", boundary, auth.BoundaryRegister, func(request registerRequest) string {
		return string(request.TurnstileToken)
	}, false, func(ctx context.Context, request registerRequest) (registerResponse, error) {
		attempt := auth.RegistrationAttempt{
			Email:         string(request.Email),
			Username:      string(request.Username),
			InviteCode:    string(request.InviteCode),
			TermsAccepted: request.TermsAccepted,
		}
		account, err := service.RegisterPassword(ctx, attempt, string(request.Password), string(request.Confirmation))
		notificationFailed := err != nil && account.ID != ""
		if err != nil && !notificationFailed {
			return registrationErrorResponse(err)
		}
		if notificationFailed {
			logAuthOperationFailure(ctx, "registration email delivery", err,
				string(request.Email), string(request.Username), string(request.Password),
				string(request.Confirmation), string(request.InviteCode), string(request.TurnstileToken))
		}
		return acceptedRegistrationResponse(), nil
	})
}

func registrationErrorResponse(err error) (registerResponse, error) {
	if errors.Is(err, auth.ErrAccountAlreadyExists) {
		return acceptedRegistrationResponse(), nil
	}
	return registerResponse{}, safeServiceError(err)
}

func acceptedRegistrationResponse() registerResponse {
	return registerResponse{
		RequestAccepted: true,
		Message:         "If your request is eligible, next steps will be provided.",
	}
}

func logAuthOperationFailure(ctx context.Context, operation string, err error, sensitive ...string) {
	if err == nil {
		return
	}
	cause := redactSensitiveLogCause(err, sensitive...)
	slog.ErrorContext(ctx, "auth operation failed", "operation", operation, "cause", cause)
}

func redactSensitiveLogCause(err error, sensitive ...string) string {
	if err == nil {
		return ""
	}
	cause := err.Error()
	for _, value := range sensitive {
		trimmed := strings.TrimSpace(value)
		normalized := strings.ToLower(trimmed)
		for _, candidate := range []string{value, trimmed, normalized} {
			if candidate != "" {
				cause = strings.ReplaceAll(cause, candidate, "[redacted]")
			}
		}
	}
	return cause
}

func newLoginAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.login", "Authenticate with a password and begin a host-owned second-factor login", boundary, auth.BoundaryLogin, func(request loginRequest) string {
		return string(request.TurnstileToken)
	}, false, func(ctx context.Context, request loginRequest) (loginResponse, error) {
		if err := clearExistingSecondFactorChallengeCookie(ctx); err != nil {
			return loginResponse{}, xerr.Unavailable("Sign-in is unavailable")
		}
		result, err := service.LoginWithPassword(ctx, string(request.Identifier), string(request.Password))
		if err != nil {
			return loginResponse{}, safeServiceError(err)
		}
		if result.Challenge != nil {
			if err := writeSecondFactorChallengeCookie(ctx, result.Challenge.Token); err != nil {
				return loginResponse{}, xerr.Unavailable("Sign-in verification is unavailable")
			}
			return loginResponse{
				ChallengeRequired: true,
				ChallengeMethod:   result.Challenge.Method, ChallengeHint: result.Challenge.Hint,
				CredentialType: "second_factor",
			}, nil
		}
		return loginResponse{Authenticated: result.Authenticated, CredentialType: "browser_session"}, nil
	})
}

func newMFAVerifyAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.login_mfa", "Verify a second-factor challenge and establish a host-owned browser session", boundary, auth.BoundaryMFAVerify, func(request mfaVerifyRequest) string {
		return string(request.TurnstileToken)
	}, false, func(ctx context.Context, request mfaVerifyRequest) (mfaVerifyResponse, error) {
		token, err := secondFactorChallengeCookie(ctx)
		if err != nil {
			return mfaVerifyResponse{}, safeServiceError(auth.ErrInvalidSecondFactor)
		}
		if err := service.CompleteSecondFactorLogin(ctx, token, string(request.Code)); err != nil {
			return mfaVerifyResponse{}, safeServiceError(err)
		}
		if err := writeSecondFactorChallengeCookie(ctx, ""); err != nil {
			return mfaVerifyResponse{}, xerr.Unavailable("Sign-in verification is unavailable")
		}
		return mfaVerifyResponse{Authenticated: true, CredentialType: "browser_session"}, nil
	})
}

const (
	secondFactorChallengeCookieName = "nflow_auth_mfa_challenge"
	secondFactorChallengeCookiePath = "/auth/login/mfa"
	secondFactorChallengeCookieTTL  = 5 * time.Minute
)

func writeSecondFactorChallengeCookie(ctx context.Context, token string) error {
	exchange, ok := auth.HTTPExchangeFromContext(ctx)
	if !ok || exchange.Request == nil || exchange.Response == nil {
		return errors.New("nexssflow: MFA challenge requires an HTTP exchange")
	}
	request := exchange.Request
	secure := request.TLS != nil || (request.URL != nil && request.URL.Scheme == "https") || strings.HasPrefix(strings.ToLower(request.Header.Get("Origin")), "https://")
	cookie := &http.Cookie{ //nolint:gosec // Secure is enabled for HTTPS; local HTTP development intentionally remains supported.
		Name: secondFactorChallengeCookieName, Value: token, Path: secondFactorChallengeCookiePath,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	}
	if token == "" {
		cookie.MaxAge = -1
		cookie.Expires = time.Unix(1, 0)
	} else {
		cookie.MaxAge = int(secondFactorChallengeCookieTTL / time.Second)
		cookie.Expires = time.Now().Add(secondFactorChallengeCookieTTL)
	}
	http.SetCookie(exchange.Response, cookie)
	return nil
}

func clearExistingSecondFactorChallengeCookie(ctx context.Context) error {
	exchange, ok := auth.HTTPExchangeFromContext(ctx)
	if !ok || exchange.Request == nil {
		return errors.New("nexssflow: MFA challenge requires an HTTP request")
	}
	for _, cookie := range exchange.Request.Cookies() {
		if cookie.Name == secondFactorChallengeCookieName {
			return writeSecondFactorChallengeCookie(ctx, "")
		}
	}
	return nil
}

func secondFactorChallengeCookie(ctx context.Context) (string, error) {
	exchange, ok := auth.HTTPExchangeFromContext(ctx)
	if !ok || exchange.Request == nil {
		return "", auth.ErrInvalidSecondFactor
	}
	var token string
	found := false
	for _, cookie := range exchange.Request.Cookies() {
		if cookie.Name != secondFactorChallengeCookieName {
			continue
		}
		if found || cookie.Value == "" || len(cookie.Value) > 512 || strings.TrimSpace(cookie.Value) != cookie.Value {
			return "", auth.ErrInvalidSecondFactor
		}
		token, found = cookie.Value, true
	}
	if !found {
		return "", auth.ErrInvalidSecondFactor
	}
	return token, nil
}

func newSetSecondFactorAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.second_factor_settings_set", "Enable or disable the current account's configured second-factor method", boundary, auth.BoundaryMFASettings, func(secondFactorSettingsRequest) string { return "" }, true, func(ctx context.Context, request secondFactorSettingsRequest) (secondFactorSettingsResponse, error) {
		userID := xctx.UserIDFrom(ctx)
		if userID == "" {
			return secondFactorSettingsResponse{}, xerr.Unauthorized("Not authenticated")
		}
		account, authenticated, err := service.CurrentBrowserAccount(ctx)
		if err != nil {
			return secondFactorSettingsResponse{}, safeServiceError(err)
		}
		if !authenticated || account.ID != userID {
			return secondFactorSettingsResponse{}, xerr.Unauthorized("Not authenticated")
		}
		if err = service.SetSecondFactorEnabled(ctx, account.ID, request.Enabled); err != nil {
			return secondFactorSettingsResponse{}, safeServiceError(err)
		}
		settings, err := service.SecondFactorSettingsForAccount(ctx, account.ID)
		if err != nil {
			return secondFactorSettingsResponse{}, safeServiceError(err)
		}
		return secondFactorSettingsResponse{Enabled: settings.Enabled, Method: settings.Provider}, nil
	})
}

func newLogoutAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.logout", "End the current host-owned browser session", boundary, auth.BoundaryLogout, func(logoutRequest) string { return "" }, false, func(ctx context.Context, _ logoutRequest) (logoutResponse, error) {
		if err := service.EndBrowserSession(ctx); err != nil {
			return logoutResponse{}, safeServiceError(err)
		}
		return logoutResponse{Authenticated: false}, nil
	})
}

func newPasswordForgotAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.password_forgot", "Request a password-reset email without revealing whether an account exists", boundary, auth.BoundaryPasswordReset, func(request passwordForgotRequest) string {
		return string(request.TurnstileToken)
	}, false, func(ctx context.Context, request passwordForgotRequest) (passwordForgotResponse, error) {
		if err := service.RequestPasswordReset(ctx, string(request.Email)); err != nil {
			if isCancellation(err) {
				return passwordForgotResponse{}, safeServiceError(err)
			}
			logAuthOperationFailure(ctx, "password reset email delivery", err, string(request.Email), string(request.TurnstileToken))
		}
		return passwordForgotResponse{Message: "If an account matches that email, a reset link will be sent."}, nil
	})
}

func newPasswordResetAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.password_reset", "Consume a one-time password-reset token and revoke prior auth state", boundary, auth.BoundaryPasswordReset, func(request passwordResetRequest) string { return string(request.TurnstileToken) }, false, func(ctx context.Context, request passwordResetRequest) (passwordResetResponse, error) {
		if err := service.ResetPassword(ctx, string(request.Token), string(request.Password), string(request.Confirmation)); err != nil {
			return passwordResetResponse{}, safeServiceError(err)
		}
		return passwordResetResponse{PasswordChanged: true}, nil
	})
}

func newEmailVerifyAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.email_verify", "Consume a one-time email-verification token", boundary, auth.BoundaryEmailVerify, func(request emailVerifyRequest) string {
		return string(request.TurnstileToken)
	}, false, func(ctx context.Context, request emailVerifyRequest) (emailVerifyResponse, error) {
		if err := service.VerifyEmail(ctx, string(request.Token)); err != nil {
			return emailVerifyResponse{}, safeServiceError(err)
		}
		return emailVerifyResponse{EmailVerified: true}, nil
	})
}

func newEmailResendAction(service *auth.Service, boundary ActionBoundary) action.AnyAction {
	return newLifecycleAction("auth.email_resend", "Request an email-verification message without revealing account state", boundary, auth.BoundaryEmailVerify, func(request emailResendRequest) string {
		return string(request.TurnstileToken)
	}, false, func(ctx context.Context, request emailResendRequest) (emailResendResponse, error) {
		if err := service.RequestEmailVerification(ctx, string(request.Email)); err != nil {
			if isCancellation(err) {
				return emailResendResponse{}, safeServiceError(err)
			}
			logAuthOperationFailure(ctx, "email verification delivery", err, string(request.Email), string(request.TurnstileToken))
		}
		return emailResendResponse{Message: "If verification is available for that address, an email will be sent."}, nil
	})
}

func newLifecycleAction[Request, Response any](name, description string, boundary ActionBoundary, operation auth.BoundaryOperation, turnstile func(Request) string, requiresAuth bool, execute func(context.Context, Request) (Response, error)) *action.BuiltAction[Request, Response] {
	builder := action.New(name, func(ctx context.Context, request Request) (Response, error) {
		var zero Response
		if err := boundary.AuthorizeAuthFlowAction(ctx, operation, turnstile(request)); err != nil {
			return zero, safeBoundaryError(err)
		}
		response, err := execute(ctx, request)
		if err != nil {
			return zero, err
		}
		return response, nil
	}).Description(description).Internal()
	if requiresAuth {
		builder.RequireAuth()
	}
	return builder.Build()
}

func safeBoundaryError(err error) error {
	if isCancellation(err) {
		return safeServiceError(err)
	}
	if errors.Is(err, auth.ErrRateLimited) {
		return xerr.TooManyRequests("Authentication request was not accepted")
	}
	if errors.Is(err, auth.ErrTurnstileUnavailable) || errors.Is(err, auth.ErrRateLimiterUnavailable) {
		return xerr.Unavailable("Authentication request was not accepted")
	}
	return xerr.Forbidden("Authentication request was not accepted")
}

func safeServiceError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return xerr.Canceled("Authentication operation was canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return xerr.Timeout("Authentication operation timed out")
	case errors.Is(err, auth.ErrInvalidCredentials):
		return xerr.Unauthorized("Invalid credentials")
	case errors.Is(err, auth.ErrEmailNotVerified):
		return xerr.Forbidden("Email verification is required")
	case errors.Is(err, auth.ErrAccountAlreadyExists):
		// Keep the host's uniqueness cause and submitted identity out of the
		// public response. The conflict status still signals a registration conflict.
		return xerr.Conflict("Registration could not be completed.")
	case errors.Is(err, auth.ErrInvalidSecondFactor):
		return xerr.Unauthorized("Invalid or expired one-time sign-in code")
	case errors.Is(err, auth.ErrInvalidInput), errors.Is(err, auth.ErrInvalidOneTimeToken), errors.Is(err, auth.ErrInvalidDesktopAuth):
		return xerr.BadRequest("Invalid authentication input")
	case errors.Is(err, auth.ErrPasswordResetUnavailable), errors.Is(err, auth.ErrVerificationUnavailable), errors.Is(err, auth.ErrVerificationModeUnset), errors.Is(err, auth.ErrSecondFactorUnavailable):
		return xerr.Unavailable("Authentication operation is unavailable")
	default:
		return xerr.Internal("Authentication operation failed")
	}
}

func isCancellation(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

var (
	_ json.Marshaler = sensitiveInput("")
	_ fmt.Stringer   = sensitiveInput("")
	_ fmt.GoStringer = sensitiveInput("")
	_ fmt.Formatter  = sensitiveInput("")
	_ slog.LogValuer = sensitiveInput("")
)
