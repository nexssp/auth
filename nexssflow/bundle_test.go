package nexssflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/native"
	"github.com/nexssp/flow/runner"
	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/transport"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/nexssp/auth"
)

func TestNewBundleRequiresBoundaryForCredentialActions(t *testing.T) {
	service, _, _, _, _ := newFlowTestService(t, auth.VerificationOptional)
	if _, err := NewBundleWithBoundary(service, nil); err == nil {
		t.Fatal("NewBundleWithBoundary accepted a nil host boundary")
	}
	bundle := NewBundle(service)
	if len(bundle.Libraries) != 1 || len(bundle.Libraries[0].Actions) != 7 {
		t.Fatalf("session-only bundle mounted unexpected actions: %#v", bundle.Libraries)
	}
	if len(bundle.ExportedModules) != 0 {
		t.Fatalf("session-only bundle exported route modules: %v", bundle.ExportedModules)
	}
	if got := bundle.Libraries[0].Actions[0].Describe().Name; got != "auth.current_session" {
		t.Fatalf("session-only action = %q", got)
	}
}

func TestAccountListingRequiresExplicitBundleOptIn(t *testing.T) {
	findAccountList := func(bundle compiler.Bundle) action.AnyAction {
		for _, candidate := range bundle.Libraries[0].Actions {
			if candidate.Describe().Name == "auth.account_list" {
				return candidate
			}
		}
		return nil
	}
	if findAccountList(Bundle(nil)) != nil {
		t.Fatal("default Auth bundle exposed account listing")
	}
	accountList := findAccountList(Bundle(map[string]string{"expose_account_list": "true"}))
	if accountList == nil {
		t.Fatal("explicit account-list opt-in did not expose the internal action")
	}
	if !accountList.Describe().IsInternal() {
		t.Fatal("account-list action is not marked internal")
	}
}

func TestBundleRejectsMalformedOptionsWithoutConfiguredStore(t *testing.T) {
	bundle := Bundle(map[string]string{"expose_account_list": "not-a-bool"})
	if len(bundle.ServiceProviders) != 1 || bundle.ServiceProviders[0].ID != "auth.provider.invalid_configuration" {
		t.Fatalf("malformed options did not install invalid-configuration provider: %#v", bundle.ServiceProviders)
	}
	if _, _, err := bundle.ServiceProviders[0].New(context.Background(), nil); err == nil {
		t.Fatal("invalid-configuration provider did not surface malformed options")
	}
}

func TestBundleFactoryFailsClosedWithoutHostRuntimeDependencies(t *testing.T) {
	bundle := Bundle(nil)
	config := buildFlowConfig(t, bundle)
	source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}
	const secret = "must-not-appear-in-runtime-error"
	_, err = runner.Execute(context.Background(), config, string(source), "auth_full_lifecycle.nflow", map[string]any{
		"operation": "login",
		"credentials": map[string]any{
			"identifier": "private@example.test", "password": secret, "turnstile_token": secret,
		},
	})
	if err == nil {
		t.Fatal("Bundle factory accepted a credential action without host runtime dependencies")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("missing-dependency error disclosed runtime input: %v", err)
	}
}

func TestAuthBridgesAllowUnrelatedNonHTTPPipelines(t *testing.T) {
	bridges := []struct {
		name string
		wrap func(map[string]any, action.AnyAction) (action.AnyAction, error)
	}{
		{name: "HTTP exchange", wrap: bridgeHTTPExchange},
		{name: "Auth runtime", wrap: bridgeAuthRuntimePipeline},
	}
	for _, bridge := range bridges {
		t.Run(bridge.name, func(t *testing.T) {
			inner := action.New("test.unrelated", func(_ context.Context, request string) (string, error) {
				return request, nil
			}).Build()
			wrapped, err := bridge.wrap(nil, inner)
			if err != nil {
				t.Fatalf("wrap pipeline: %v", err)
			}
			result, err := action.InvokeAny(context.Background(), wrapped, "ordinary flow input")
			if err != nil {
				t.Fatalf("invoke unrelated pipeline: %v", err)
			}
			if result != "ordinary flow input" {
				t.Fatalf("pipeline result = %#v", result)
			}
		})
	}
}

func TestAuthBundleAllowsUnrelatedFlowWithoutRuntimeDependencies(t *testing.T) {
	unrelated := action.New("test.unrelated", func(_ context.Context, request map[string]any) (string, error) {
		value, _ := request["value"].(string)
		return value, nil
	}).Build()
	config, err := runner.BuildConfig(append(native.Bundles(), Bundle(nil), compiler.Bundle{
		ID:        "test_unrelated_flow",
		Libraries: []action.Library{{Name: "test", Actions: []action.AnyAction{unrelated}}},
	}))
	if err != nil {
		t.Fatal(err)
	}
	execution, err := runner.Execute(context.Background(), config, "test.unrelated", "unrelated.nflow", map[string]any{"value": "ordinary flow input"})
	if err != nil {
		t.Fatalf("execute unrelated Flow without Auth dependencies: %v", err)
	}
	if execution.Output != "ordinary flow input" {
		t.Fatalf("unrelated Flow output = %#v", execution.Output)
	}
}

func TestSingleFileRequireExampleRunsThroughBundleFactory(t *testing.T) {
	service, store, _, _, _ := newFlowTestService(t, auth.VerificationDisabled)
	passwordHash, err := auth.HashPassword("single-file-example-password")
	if err != nil {
		t.Fatal(err)
	}
	store.put(auth.Account{
		ID: "example-account", Email: "example@example.test", Username: "example-user",
		PasswordHash: passwordHash, EmailVerified: true,
	})
	ctx, err := WithRuntimeDependencies(context.Background(), service, &flowTestBoundary{})
	if err != nil {
		t.Fatal(err)
	}
	ctx = flowTestHTTPContext(ctx)
	bundle := Bundle(nil)
	config := buildFlowConfig(t, bundle)
	source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}
	execution, err := runner.Execute(ctx, config, string(source), "auth_full_lifecycle.nflow", map[string]any{
		"operation": "login",
		"credentials": map[string]any{
			"identifier": "example@example.test", "password": "single-file-example-password",
			"turnstile_token": "example-turnstile",
		},
	})
	if err != nil {
		t.Fatalf("single-file @require example: %v", err)
	}
	var response loginResponse
	decodeOutput(t, execution.Output, &response)
	if !response.Authenticated || response.CredentialType != "browser_session" {
		t.Fatalf("single-file example login output = %#v", response)
	}
}

func TestAuthPipelineRejectsInvalidEmailBeforeCallingBoundary(t *testing.T) {
	service, _, _, _, _ := newFlowTestService(t, auth.VerificationOptional)
	boundary := &flowTestBoundary{}
	ctx, err := WithRuntimeDependencies(context.Background(), service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	ctx = flowTestHTTPContext(ctx)
	bundle := Bundle(nil)
	config := buildFlowConfig(t, bundle)
	source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}
	_, err = runner.Execute(ctx, config, string(source), "auth_full_lifecycle.nflow", map[string]any{
		"operation":   "password_forgot",
		"credentials": map[string]any{"email": "not-an-email", "turnstile_token": "test-token"},
	})
	if err == nil {
		t.Fatal("password_forgot accepted an invalid email address")
	}
	if calls := boundary.calls(); len(calls) != 0 {
		t.Fatalf("auth boundary ran before Flow request validation: %#v", calls)
	}
}

func TestLifecycleExampleExecutesThroughFlowRunnerWithFakeHost(t *testing.T) {
	service, store, policy, sessions, mail := newFlowTestService(t, auth.VerificationOptional)
	boundary := &flowTestBoundary{}
	bundle := Bundle(map[string]string{"expose_account_list": "true"})
	if err := compiler.ValidateBundle(bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.ID != BundleID || len(bundle.Libraries) != 1 || bundle.Libraries[0].Name != LibraryName || len(bundle.Libraries[0].Actions) != 21 {
		t.Fatalf("bundle registration = %#v", bundle)
	}
	wantActions := []string{
		"auth.current_session", "auth.account_list", "auth.register", "auth.login", "auth.login_mfa", "auth.second_factor_settings_set", "auth.logout",
		"auth.password_forgot", "auth.password_reset", "auth.email_verify", "auth.email_resend",
		"auth.api_key_new", "auth.api_key_parse", "auth.api_key_authorization_digest",
		"auth.api_key_authorization_verify", "auth.api_key_reveal_once", "auth.api_key_active",
		"auth.runtime.migrate", "auth.runtime.initialize", "auth.runtime.readiness", "auth.runtime.shutdown",
	}
	gotActions := make(map[string]bool, len(bundle.Libraries[0].Actions))
	for _, mounted := range bundle.Libraries[0].Actions {
		gotActions[mounted.Describe().Name] = true
		if _, ok := mounted.(action.TypedPayload); !ok {
			t.Errorf("action %q has no typed payload: %T", mounted.Describe().Name, mounted)
		}
	}
	for _, name := range wantActions {
		if !gotActions[name] {
			t.Errorf("action %q was not mounted", name)
		}
	}

	config := buildFlowConfig(t, bundle)
	ctx, err := WithRuntimeDependencies(context.Background(), service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	ctx = flowTestHTTPContext(ctx)
	const password = "flow-test-password-not-for-production"
	registerInput := map[string]any{
		"email": "flow-user@example.test", "username": "flow-user",
		"password": password, "confirmation": password,
		"invite_code": "flow-test-invite", "terms_accepted": true,
		"turnstile_token": "flow-test-turnstile",
	}
	register := executeLifecycle(ctx, t, config, "register", registerInput)
	var registered registerResponse
	decodeOutput(t, register.Output, &registered)
	if !registered.RequestAccepted || registered.Message != acceptedRegistrationResponse().Message {
		t.Fatalf("register output = %#v", registered)
	}
	assertOutputOmits(t, register.Output, password, "flow-user@example.test", "flow-test-invite", "flow-test-turnstile")
	account, ok := store.findByEmailValue("flow-user@example.test")
	if !ok || account.PasswordHash == password || account.EmailVerified {
		t.Fatalf("host policy did not persist expected initial account: %#v, exists=%v", account, ok)
	}
	policy.mu.Lock()
	attempt := policy.lastAttempt
	policy.mu.Unlock()
	if attempt.Email != "flow-user@example.test" || attempt.InviteCode != "flow-test-invite" || !attempt.TermsAccepted {
		t.Fatalf("registration policy did not receive host-owned fields: %#v", attempt)
	}
	if _, active, err := sessions.CurrentBrowserSession(ctx); err != nil || active {
		t.Fatal("registration unexpectedly established a browser session")
	}
	verificationToken := mail.lastToken(auth.EmailVerifyAddress)
	if verificationToken == "" {
		t.Fatal("registration did not send a verification email through the fake sender")
	}

	loginInput := map[string]any{
		"identifier": "flow-user@example.test", "password": password,
	}
	login := executeLifecycle(ctx, t, config, "login", loginInput)
	var loggedIn loginResponse
	decodeOutput(t, login.Output, &loggedIn)
	if !loggedIn.Authenticated || loggedIn.CredentialType != "browser_session" {
		t.Fatalf("login output = %#v", loggedIn)
	}
	assertOutputOmits(t, login.Output, password, "flow-user@example.test")

	current := executeLifecycle(xctx.WithUserID(ctx, account.ID), t, config, "current_session", nil)
	var currentOutput auth.CurrentSessionResponse
	decodeOutput(t, current.Output, &currentOutput)
	if currentOutput.AccountID != account.ID || currentOutput.EmailVerified {
		t.Fatalf("current session output = %#v", currentOutput)
	}

	resend := executeLifecycle(ctx, t, config, "email_resend", map[string]any{ //nolint:gosec // synthetic email and challenge values used only in this test
		"email": "flow-user@example.test", "turnstile_token": "flow-resend-turnstile",
	})
	var resent emailResendResponse
	decodeOutput(t, resend.Output, &resent)
	if resent.Message != "If verification is available for that address, an email will be sent." {
		t.Fatalf("email resend output = %#v", resent)
	}
	assertOutputOmits(t, resend.Output, "flow-user@example.test", "flow-resend-turnstile")

	verified := executeLifecycle(ctx, t, config, "email_verify", map[string]any{
		"token": verificationToken, "turnstile_token": "flow-verify-turnstile",
	})
	var verifyOutput emailVerifyResponse
	decodeOutput(t, verified.Output, &verifyOutput)
	if !verifyOutput.EmailVerified {
		t.Fatalf("email verify output = %#v", verifyOutput)
	}
	assertOutputOmits(t, verified.Output, verificationToken, "flow-verify-turnstile")
	account, ok = store.findByEmailValue("flow-user@example.test")
	if !ok || !account.EmailVerified {
		t.Fatal("host account store did not mark email verified")
	}

	forgot := executeLifecycle(ctx, t, config, "password_forgot", map[string]any{
		"email": "flow-user@example.test", "turnstile_token": "flow-forgot-turnstile",
	})
	var forgotOutput passwordForgotResponse
	decodeOutput(t, forgot.Output, &forgotOutput)
	if forgotOutput.Message != "If an account matches that email, a reset link will be sent." {
		t.Fatalf("password forgot output = %#v", forgotOutput)
	}
	assertOutputOmits(t, forgot.Output, "flow-user@example.test", "flow-forgot-turnstile")
	resetToken := mail.lastToken(auth.EmailPasswordReset)
	if resetToken == "" {
		t.Fatal("forgot-password did not send through the fake sender")
	}
	const replacementPassword = "flow-test-replacement-password" //nolint:gosec // synthetic password used only by this lifecycle test
	reset := executeLifecycle(ctx, t, config, "password_reset", map[string]any{
		"token": resetToken, "password": replacementPassword, "confirmation": replacementPassword,
		"turnstile_token": "flow-reset-turnstile",
	})
	var resetOutput passwordResetResponse
	decodeOutput(t, reset.Output, &resetOutput)
	if !resetOutput.PasswordChanged {
		t.Fatalf("password reset output = %#v", resetOutput)
	}
	assertOutputOmits(t, reset.Output, resetToken, replacementPassword, "flow-reset-turnstile")
	if updates := store.passwordUpdateCount(); updates != 1 {
		t.Fatalf("host password update/revocation calls = %d, want 1", updates)
	}

	logout := executeLifecycle(ctx, t, config, "logout", nil)
	var logoutOutput logoutResponse
	decodeOutput(t, logout.Output, &logoutOutput)
	if logoutOutput.Authenticated {
		t.Fatalf("logout output = %#v", logoutOutput)
	}
	if _, active, err := sessions.CurrentBrowserSession(ctx); err != nil || active {
		t.Fatal("logout did not end the host browser session")
	}

	wantCalls := []flowBoundaryCall{
		{operation: auth.BoundaryRegister, token: "flow-test-turnstile"},
		{operation: auth.BoundaryLogin},                                       // omitted response in this schema test
		{operation: auth.BoundaryEmailVerify, token: "flow-resend-turnstile"}, //nolint:gosec // synthetic challenge response in the expected test trace
		{operation: auth.BoundaryEmailVerify, token: "flow-verify-turnstile"},
		{operation: auth.BoundaryPasswordReset, token: "flow-forgot-turnstile"},
		{operation: auth.BoundaryPasswordReset, token: "flow-reset-turnstile"},
		{operation: auth.BoundaryLogout},
	}
	gotCalls := boundary.calls()
	if len(gotCalls) != len(wantCalls) {
		t.Fatalf("host boundary calls = %#v, want %#v", gotCalls, wantCalls)
	}
	for i := range wantCalls {
		if gotCalls[i] != wantCalls[i] {
			t.Fatalf("host boundary call %d = %#v, want %#v", i, gotCalls[i], wantCalls[i])
		}
	}
	if source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow"); err != nil || len(source) == 0 {
		t.Fatalf("full lifecycle example missing or empty: err=%v", err)
	}
}

func TestLoginRequiresAndCompletesSecondFactorBeforeSession(t *testing.T) {
	accounts := &flowTestAccounts{byID: make(map[string]auth.Account), byEmail: make(map[string]string), byIdentifier: make(map[string]string)}
	policy := &flowTestPolicy{mode: auth.VerificationDisabled, accounts: accounts}
	sessions := &flowTestSessions{}
	factor := &flowTestSecondFactor{token: "flow-mfa-challenge-token", code: "031764"} //nolint:gosec // fixed in-memory MFA fixture, never a real credential
	factorSettings := &flowTestSecondFactorSettings{enabled: map[string]bool{"flow-mfa-account\x00email": true}}
	service, err := auth.NewService(auth.ServiceConfig{
		Accounts: accounts, Policy: policy, BrowserSessions: sessions,
		BrowserSessionLifetime: func(context.Context, auth.Account) (time.Duration, error) { return time.Hour, nil },
		SecondFactor:           factor, SecondFactorSettings: factorSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := auth.HashPassword("flow-mfa-test-password")
	if err != nil {
		t.Fatal(err)
	}
	accounts.put(auth.Account{
		ID: "flow-mfa-account", Email: "mfa-user@example.test", Username: "mfa-user",
		PasswordHash: passwordHash, EmailVerified: true, AuthVersion: 7,
	})
	boundary := &flowTestBoundary{}
	bundle, err := NewBundleWithBoundary(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	config := buildFlowConfig(t, bundle)
	ctx, err := WithRuntimeDependencies(context.Background(), service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	ctx = flowTestHTTPContext(ctx)

	login := executeLifecycle(ctx, t, config, "login", map[string]any{ //nolint:gosec // synthetic credentials used only by this test
		"identifier": "mfa-user@example.test", "password": "flow-mfa-test-password",
		"turnstile_token": "flow-mfa-login-turnstile",
	})
	var loginOutput loginResponse
	decodeOutput(t, login.Output, &loginOutput)
	if loginOutput.Authenticated || !loginOutput.ChallengeRequired || loginOutput.ChallengeMethod != "email" || loginOutput.ChallengeHint != "m***@example.test" || loginOutput.CredentialType != "second_factor" {
		t.Fatalf("password login output = %#v", loginOutput)
	}
	assertOutputOmits(t, login.Output, factor.token)
	challengeCookie := secondFactorChallengeCookieFromResponse(ctx, t)
	if challengeCookie.Value != factor.token {
		t.Fatalf("challenge cookie value = %q, want issued challenge", challengeCookie.Value)
	}
	if _, active, err := sessions.CurrentBrowserSession(ctx); err != nil || active {
		t.Fatalf("password login established session before MFA: active=%v err=%v", active, err)
	}

	verifyCtx := flowTestHTTPContextWithCookie(ctx, challengeCookie)
	verified := executeLifecycle(verifyCtx, t, config, "login_mfa", map[string]any{
		"code": factor.code,
	})
	var verifyOutput mfaVerifyResponse
	decodeOutput(t, verified.Output, &verifyOutput)
	if !verifyOutput.Authenticated || verifyOutput.CredentialType != "browser_session" {
		t.Fatalf("MFA verification output = %#v", verifyOutput)
	}
	if _, active, err := sessions.CurrentBrowserSession(verifyCtx); err != nil || !active {
		t.Fatalf("verified MFA did not establish session: active=%v err=%v", active, err)
	}
	assertSecondFactorChallengeCookieCleared(verifyCtx, t)
	wantCalls := []flowBoundaryCall{
		{operation: auth.BoundaryLogin, token: "flow-mfa-login-turnstile"}, //nolint:gosec // synthetic challenge response in the expected test trace
		{operation: auth.BoundaryMFAVerify},                                // omitted response in this schema test
	}
	if got := boundary.calls(); len(got) != len(wantCalls) || got[0] != wantCalls[0] || got[1] != wantCalls[1] {
		t.Fatalf("MFA request boundary calls = %#v, want %#v", got, wantCalls)
	}
}

func TestEmailMFARequiresChallengeCookieAndEstablishesSessionAfterCode(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent), TranslateError: true})
	if err != nil {
		t.Fatalf("open SQLite database: %v", err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatalf("get underlying database: %v", err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	store, err := auth.NewServiceStore(db, auth.ServiceStoreConfig{
		EmailVerificationMode: auth.VerificationOptional,
		RegistrationEnabled:   true,
		SessionAbsoluteLife:   time.Hour,
		SessionIdleLife:       30 * time.Minute,
	})
	if err != nil {
		t.Fatalf("NewServiceStore(): %v", err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("Migrate(): %v", err)
	}
	const email = "real-mfa@example.test"
	const username = "real-mfa-user"
	passwordHash, err := auth.HashPassword("real-mfa-test-password")
	if err != nil {
		t.Fatal(err)
	}
	account, err := store.CreatePasswordAccount(ctx, auth.RegistrationAttempt{Email: email, Username: username}, auth.NewPasswordAccount{
		Email: email, Username: username, PasswordHash: passwordHash,
	})
	if err != nil {
		t.Fatalf("CreatePasswordAccount(): %v", err)
	}
	if err := store.MarkEmailVerified(ctx, account.ID); err != nil {
		t.Fatalf("MarkEmailVerified(): %v", err)
	}
	if err := store.SetSecondFactorEnabled(ctx, account.ID, "email", true); err != nil {
		t.Fatalf("SetSecondFactorEnabled(): %v", err)
	}
	emails := &flowTestEmails{}
	factor, err := auth.NewEmailCodeMFAProvider(store.EmailMFAChallenges(), emails, []byte(strings.Repeat("m", 32)))
	if err != nil {
		t.Fatalf("NewEmailCodeMFAProvider(): %v", err)
	}
	service, err := auth.NewService(auth.ServiceConfig{
		Accounts: store, Policy: store, BrowserSessions: store,
		BrowserSessionLifetime: func(context.Context, auth.Account) (time.Duration, error) { return time.Hour, nil },
		Emails:                 emails, SecondFactor: factor, SecondFactorSettings: store,
		PasswordResetTokens: store.PasswordResetTokens(), EmailVerifyTokens: store.EmailVerificationTokens(),
	})
	if err != nil {
		t.Fatalf("NewService(): %v", err)
	}
	boundary := &flowTestBoundary{}
	bundle, err := NewBundleWithBoundary(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	config := buildFlowConfig(t, bundle)
	runtimeCtx, err := WithRuntimeDependencies(ctx, service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	withAuthExchange := func(ctx context.Context) context.Context {
		exchange, ok := transport.HTTPExchangeFromContext(ctx)
		if !ok {
			t.Fatal("test request is missing its transport HTTP exchange")
		}
		return auth.WithHTTPExchange(ctx, exchange.Request, exchange.Response)
	}
	source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}

	noCookieCtx := flowTestHTTPContext(runtimeCtx)
	_, err = runner.Execute(noCookieCtx, config, string(source), "auth_full_lifecycle.nflow", map[string]any{
		"operation": "login_mfa", "credentials": map[string]any{"code": "000000"},
	})
	if err == nil {
		t.Fatal("MFA verification without the challenge cookie was accepted")
	}
	if _, active, sessionErr := store.CurrentBrowserSession(withAuthExchange(noCookieCtx)); sessionErr != nil || active {
		t.Fatalf("cookie-less MFA bypass established session: active=%v err=%v", active, sessionErr)
	}

	loginCtx := flowTestHTTPContext(runtimeCtx)
	login := executeLifecycle(loginCtx, t, config, "login", map[string]any{ //nolint:gosec // synthetic credentials exist only in this test
		"identifier": email, "password": "real-mfa-test-password", "turnstile_token": "real-mfa-login-turnstile",
	})
	var loginOutput loginResponse
	decodeOutput(t, login.Output, &loginOutput)
	if loginOutput.Authenticated || !loginOutput.ChallengeRequired || loginOutput.ChallengeMethod != "email" {
		t.Fatalf("real email MFA login output = %#v", loginOutput)
	}
	challengeCookie := secondFactorChallengeCookieFromResponse(loginCtx, t)
	if _, active, sessionErr := store.CurrentBrowserSession(withAuthExchange(loginCtx)); sessionErr != nil || active {
		t.Fatalf("password login established session before email MFA: active=%v err=%v", active, sessionErr)
	}
	emails.mu.Lock()
	var code string
	for _, message := range emails.messages {
		if message.Kind == auth.EmailLoginCode {
			code = message.Code
		}
	}
	emails.mu.Unlock()
	if len(code) != 6 || strings.Trim(code, "0123456789") != "" {
		t.Fatalf("email MFA code = %q, want six digits", code)
	}

	verifyCtx := flowTestHTTPContextWithCookie(runtimeCtx, challengeCookie)
	verified := executeLifecycle(verifyCtx, t, config, "login_mfa", map[string]any{ //nolint:gosec // synthetic Turnstile input exists only in this test
		"code": code, "turnstile_token": "real-mfa-verify-turnstile",
	})
	var verifyOutput mfaVerifyResponse
	decodeOutput(t, verified.Output, &verifyOutput)
	if !verifyOutput.Authenticated || verifyOutput.CredentialType != "browser_session" {
		t.Fatalf("real email MFA verification output = %#v", verifyOutput)
	}
	assertSecondFactorChallengeCookieCleared(verifyCtx, t)
	response, ok := verifyCtx.Value(flowTestResponseRecorderKey{}).(*httptest.ResponseRecorder)
	if !ok {
		t.Fatalf("verification response recorder type = %T", verifyCtx.Value(flowTestResponseRecorderKey{}))
	}
	var sessionCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name != secondFactorChallengeCookieName && cookie.Value != "" {
			sessionCookie = cookie
		}
	}
	if sessionCookie == nil {
		t.Fatal("verified MFA response did not establish a browser-session cookie")
	}
	sessionCtx := flowTestHTTPContextWithCookie(runtimeCtx, sessionCookie)
	activeSession, active, err := store.CurrentBrowserSession(withAuthExchange(sessionCtx))
	if err != nil || !active || activeSession.Subject != account.ID {
		t.Fatalf("verified browser session = (session=%#v, active=%v, err=%v)", activeSession, active, err)
	}

	replayCtx := flowTestHTTPContextWithCookie(runtimeCtx, challengeCookie)
	_, replayErr := runner.Execute(replayCtx, config, string(source), "auth_full_lifecycle.nflow", map[string]any{
		"operation": "login_mfa", "credentials": map[string]any{"code": code},
	})
	if replayErr == nil {
		t.Fatal("consumed email MFA challenge was accepted again")
	}
	replayResponse, ok := replayCtx.Value(flowTestResponseRecorderKey{}).(*httptest.ResponseRecorder)
	if !ok {
		t.Fatalf("replay response recorder type = %T", replayCtx.Value(flowTestResponseRecorderKey{}))
	}
	for _, cookie := range replayResponse.Result().Cookies() {
		if cookie.Name != secondFactorChallengeCookieName && cookie.Value != "" {
			t.Fatalf("replayed MFA challenge issued a browser session cookie: %#v", cookie)
		}
	}
}

func TestLoginDoesNotRequireSecondFactorWithoutAccountOptIn(t *testing.T) {
	accounts := &flowTestAccounts{byID: make(map[string]auth.Account), byEmail: make(map[string]string), byIdentifier: make(map[string]string)}
	policy := &flowTestPolicy{mode: auth.VerificationDisabled, accounts: accounts}
	sessions := &flowTestSessions{}
	factor := &flowTestSecondFactor{token: "unused-challenge-token", code: "031764"}
	factorSettings := &flowTestSecondFactorSettings{enabled: make(map[string]bool)}
	service, err := auth.NewService(auth.ServiceConfig{
		Accounts: accounts, Policy: policy, BrowserSessions: sessions,
		BrowserSessionLifetime: func(context.Context, auth.Account) (time.Duration, error) { return time.Hour, nil },
		SecondFactor:           factor, SecondFactorSettings: factorSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := auth.HashPassword("flow-mfa-test-password")
	if err != nil {
		t.Fatal(err)
	}
	accounts.put(auth.Account{
		ID: "flow-no-mfa-account", Email: "password-only@example.test", Username: "password-only",
		PasswordHash: passwordHash, EmailVerified: true,
	})

	result, err := service.LoginWithPassword(flowTestHTTPContext(context.Background()), "password-only@example.test", "flow-mfa-test-password")
	if err != nil {
		t.Fatalf("password-only LoginWithPassword(): %v", err)
	}
	if !result.Authenticated || result.Challenge != nil || factor.challengeCalls != 0 {
		t.Fatalf("login without opt-in = %#v, challenge calls=%d", result, factor.challengeCalls)
	}
	if _, active, err := sessions.CurrentBrowserSession(context.Background()); err != nil || !active {
		t.Fatalf("password-only login session = (active=%t, err=%v), want active", active, err)
	}
}

func TestNFlowSourcesContainNoCredentialLiterals(t *testing.T) {
	sources := []string{
		"examples/auth_full_lifecycle.nflow",
		"nflows/auth.nflow",
		"nflows/authorized_report.nflow",
		"nflows/accountant_invoices.nflow",
	}
	literalCredential := regexp.MustCompile(`(?i)\b(password|confirmation|token|invite_code|turnstile_token|access_token|authorization_code)\s*:\s*["'][^"']+["']`)
	for _, path := range sources {
		t.Run(path, func(t *testing.T) {
			source, err := fs.ReadFile(fixtures, path)
			if err != nil {
				t.Fatal(err)
			}
			if literalCredential.Match(source) {
				t.Fatalf("Flow source contains a literal credential value: %s", source)
			}
			for _, testValue := range []string{"flow-test-password-not-for-production", "flow-test-invite", "flow-test-turnstile"} {
				if strings.Contains(string(source), testValue) {
					t.Fatalf("Flow source contains runtime test value %q", testValue)
				}
			}
		})
	}
}

func TestFlowRunnerTraceRedactsRuntimeAuthInput(t *testing.T) {
	service, store, _, _, _ := newFlowTestService(t, auth.VerificationDisabled)
	passwordHash, err := auth.HashPassword("trace-test-correct-password")
	if err != nil {
		t.Fatal(err)
	}
	store.put(auth.Account{
		ID: "trace-account", Email: "trace-user@example.test", Username: "trace-user",
		PasswordHash: passwordHash, EmailVerified: true,
	})
	bundle, err := NewBundleWithBoundary(service, &flowTestBoundary{})
	if err != nil {
		t.Fatal(err)
	}
	config := buildFlowConfig(t, bundle)
	const runtimePassword = "trace-test-runtime-password-value"
	payload := map[string]any{
		"operation": "login",
		"credentials": map[string]any{
			"identifier": "trace-user@example.test", "password": "trace-test-correct-password",
			"turnstile_token": runtimePassword,
		},
	}
	source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runner.RunSource(flowTestHTTPContext(context.Background()), config, string(source), "auth_full_lifecycle.nflow", payload, runner.Opts{
		Verbosity: 3,
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if code != 0 {
		t.Fatalf("RunSource code=%d, stdout=%s, stderr=%s", code, stdout.String(), stderr.String())
	}
	for _, secret := range []string{"trace-user@example.test", "trace-test-correct-password", runtimePassword} {
		if strings.Contains(stdout.String()+stderr.String(), secret) {
			t.Fatalf("Flow trace exposed runtime input %q:\n%s\n%s", secret, stdout.String(), stderr.String())
		}
	}
	trace := stdout.String()
	if !strings.Contains(trace, "[REDACTED]") && !strings.Contains(trace, "in:  <omitted; intermediate payload>") {
		t.Fatalf("verbose trace did not demonstrate redaction or input omission:\n%s", trace)
	}
}

func TestBoundaryFailureDoesNotEchoRuntimeCredentials(t *testing.T) {
	service, _, _, _, _ := newFlowTestService(t, auth.VerificationDisabled)
	const secret = "boundary-error-runtime-secret"
	boundary := &flowTestBoundary{reject: errors.New("host policy rejected request containing " + secret)}
	bundle, err := NewBundleWithBoundary(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	config := buildFlowConfig(t, bundle)
	source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}
	_, err = runner.Execute(flowTestHTTPContext(context.Background()), config, string(source), "auth_full_lifecycle.nflow", map[string]any{
		"operation": "login",
		"credentials": map[string]any{
			"identifier": "private@example.test", "password": secret, "turnstile_token": secret,
		},
	})
	if err == nil {
		t.Fatal("expected the fake host boundary to reject the login")
	}
	if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "host policy rejected") {
		t.Fatalf("Flow action leaked the host-boundary error: %v", err)
	}
}

func TestSensitiveInputRedactsJSONFormattingAndSlog(t *testing.T) {
	secret := sensitiveInput("not-for-logs")
	encoded, err := json.Marshal(struct { //nolint:gosec // test verifies that a password-shaped JSON field is redacted
		Password sensitiveInput `json:"password"`
	}{Password: secret})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), string(secret)) || !strings.Contains(string(encoded), "[REDACTED]") {
		t.Fatalf("JSON representation = %s", encoded)
	}
	for _, formatted := range []string{secret.String(), fmt.Sprintf("%#v", secret), secret.String()} {
		if strings.Contains(formatted, string(secret)) || formatted != "[REDACTED]" {
			t.Fatalf("formatted sensitive input = %q", formatted)
		}
	}
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("auth request", "password", secret)
	if strings.Contains(logs.String(), string(secret)) || !strings.Contains(logs.String(), "[REDACTED]") {
		t.Fatalf("slog output = %s", logs.String())
	}
}

func buildFlowConfig(t *testing.T, bundle compiler.Bundle) runner.Config {
	t.Helper()
	config, err := runner.BuildConfig(append(native.Bundles(), bundle))
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func flowTestHTTPContext(ctx context.Context) context.Context {
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://auth.example.test/auth/login", http.NoBody)
	request = withAuthHTTPMiddlewareContext(request, "")
	response := httptest.NewRecorder()
	exchangeContext := transport.WithHTTPExchange(request.Context(), request, response)
	return context.WithValue(exchangeContext, flowTestResponseRecorderKey{}, response)
}

func flowTestHTTPContextWithCookie(ctx context.Context, cookie *http.Cookie) context.Context {
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, "https://auth.example.test/auth/login/mfa", http.NoBody)
	request.AddCookie(cookie)
	request = withAuthHTTPMiddlewareContext(request, "")
	response := httptest.NewRecorder()
	exchangeContext := transport.WithHTTPExchange(request.Context(), request, response)
	return context.WithValue(exchangeContext, flowTestResponseRecorderKey{}, response)
}

type flowTestResponseRecorderKey struct{}

func secondFactorChallengeCookieFromResponse(ctx context.Context, t *testing.T) *http.Cookie {
	t.Helper()
	response, ok := ctx.Value(flowTestResponseRecorderKey{}).(*httptest.ResponseRecorder)
	if !ok {
		t.Fatalf("MFA response recorder type = %T, want *httptest.ResponseRecorder", ctx.Value(flowTestResponseRecorderKey{}))
	}
	var challengeCookie *http.Cookie
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == secondFactorChallengeCookieName {
			challengeCookie = cookie
		}
	}
	if challengeCookie == nil {
		t.Fatal("MFA challenge response did not set its cookie")
	}
	if challengeCookie.Value == "" || challengeCookie.Path != secondFactorChallengeCookiePath || challengeCookie.Domain != "" || !challengeCookie.HttpOnly || !challengeCookie.Secure || challengeCookie.SameSite != http.SameSiteLaxMode || challengeCookie.MaxAge != int(secondFactorChallengeCookieTTL/time.Second) {
		t.Fatalf("MFA challenge cookie attributes = %#v", challengeCookie)
	}
	now := time.Now()
	if !challengeCookie.Expires.After(now) || challengeCookie.Expires.After(now.Add(6*time.Minute)) {
		t.Fatalf("MFA challenge cookie expiry = %v, want within five minutes", challengeCookie.Expires)
	}
	return challengeCookie
}

func assertSecondFactorChallengeCookieCleared(ctx context.Context, t *testing.T) {
	t.Helper()
	response, ok := ctx.Value(flowTestResponseRecorderKey{}).(*httptest.ResponseRecorder)
	if !ok {
		t.Fatalf("MFA response recorder type = %T, want *httptest.ResponseRecorder", ctx.Value(flowTestResponseRecorderKey{}))
	}
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == secondFactorChallengeCookieName && cookie.MaxAge < 0 {
			return
		}
	}
	t.Fatal("successful MFA verification did not clear its challenge cookie")
}

func executeLifecycle(ctx context.Context, t *testing.T, config runner.Config, filename string, input map[string]any) runner.Execution {
	t.Helper()
	source, err := fs.ReadFile(fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}
	if input == nil {
		input = map[string]any{}
	}
	request := map[string]any{
		"operation":   strings.TrimSuffix(filename, ".nflow"),
		"credentials": input,
	}
	execution, err := runner.Execute(ctx, config, string(source), "auth_full_lifecycle.nflow", request)
	if err != nil {
		t.Fatalf("runner.Execute(%s): %v", filename, err)
	}
	return execution
}

func decodeOutput(t *testing.T, output, target any) {
	t.Helper()
	encoded, err := json.Marshal(output)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, target); err != nil {
		t.Fatalf("decode output %s: %v", encoded, err)
	}
}

func assertOutputOmits(t *testing.T, output any, values ...string) {
	t.Helper()
	encoded, err := json.Marshal(output)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range values {
		if value != "" && strings.Contains(string(encoded), value) {
			t.Errorf("Flow action output disclosed runtime value %q: %s", value, encoded)
		}
	}
}

func newFlowTestService(t *testing.T, mode auth.EmailVerificationMode) (*auth.Service, *flowTestAccounts, *flowTestPolicy, *flowTestSessions, *flowTestEmails) {
	t.Helper()
	accounts := &flowTestAccounts{byID: make(map[string]auth.Account), byEmail: make(map[string]string), byIdentifier: make(map[string]string)}
	policy := &flowTestPolicy{mode: mode, accounts: accounts}
	sessions := &flowTestSessions{}
	emails := &flowTestEmails{}
	service, err := auth.NewService(auth.ServiceConfig{
		Accounts:               accounts,
		Policy:                 policy,
		BrowserSessions:        sessions,
		BrowserSessionLifetime: func(context.Context, auth.Account) (time.Duration, error) { return time.Hour, nil },
		Emails:                 emails,
		PasswordResetTokens:    auth.OneTimeTokens{Store: &flowTestTokenStore{tokens: make(map[string]flowTestToken)}},
		EmailVerifyTokens:      auth.OneTimeTokens{Store: &flowTestTokenStore{tokens: make(map[string]flowTestToken)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return service, accounts, policy, sessions, emails
}

type flowTestAccounts struct {
	mu              sync.Mutex
	byID            map[string]auth.Account
	byEmail         map[string]string
	byIdentifier    map[string]string
	passwordUpdates int
}

func (store *flowTestAccounts) put(account auth.Account) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.byID[account.ID] = account
	store.byEmail[strings.ToLower(account.Email)] = account.ID
	store.byIdentifier[strings.ToLower(account.Email)] = account.ID
	store.byIdentifier[strings.ToLower(account.Username)] = account.ID
}

func (store *flowTestAccounts) findByEmailValue(email string) (auth.Account, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	id, ok := store.byEmail[strings.ToLower(email)]
	return store.byID[id], ok
}

func (store *flowTestAccounts) FindByIdentifier(_ context.Context, identifier string) (auth.Account, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	id, ok := store.byIdentifier[strings.ToLower(identifier)]
	if !ok {
		return auth.Account{}, auth.ErrAccountNotFound
	}
	return store.byID[id], nil
}

func (store *flowTestAccounts) FindByEmail(_ context.Context, email string) (auth.Account, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	id, ok := store.byEmail[strings.ToLower(email)]
	if !ok {
		return auth.Account{}, auth.ErrAccountNotFound
	}
	return store.byID[id], nil
}

func (store *flowTestAccounts) FindByID(_ context.Context, id string) (auth.Account, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	account, ok := store.byID[id]
	if !ok {
		return auth.Account{}, auth.ErrAccountNotFound
	}
	return account, nil
}

func (store *flowTestAccounts) UpdatePasswordAndRevokeAuth(_ context.Context, id, passwordHash string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	account, ok := store.byID[id]
	if !ok {
		return auth.ErrAccountNotFound
	}
	account.PasswordHash = passwordHash
	account.AuthVersion++
	store.byID[id] = account
	store.passwordUpdates++
	return nil
}

func (store *flowTestAccounts) MarkEmailVerified(_ context.Context, id string) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	account, ok := store.byID[id]
	if !ok {
		return auth.ErrAccountNotFound
	}
	account.EmailVerified = true
	store.byID[id] = account
	return nil
}

func (*flowTestAccounts) FindByProviderIdentity(context.Context, string, string) (auth.Account, error) {
	return auth.Account{}, auth.ErrAccountNotFound
}

func (*flowTestAccounts) LinkProviderIdentity(context.Context, string, string, string, string) error {
	return errors.New("not used")
}

func (store *flowTestAccounts) passwordUpdateCount() int {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.passwordUpdates
}

type flowTestPolicy struct {
	mode        auth.EmailVerificationMode
	accounts    *flowTestAccounts
	mu          sync.Mutex
	lastAttempt auth.RegistrationAttempt
}

func (policy *flowTestPolicy) EmailVerificationMode(context.Context) (auth.EmailVerificationMode, error) {
	return policy.mode, nil
}

func (policy *flowTestPolicy) CreatePasswordAccount(_ context.Context, attempt auth.RegistrationAttempt, input auth.NewPasswordAccount) (auth.Account, error) {
	policy.mu.Lock()
	policy.lastAttempt = attempt
	policy.mu.Unlock()
	account := auth.Account{
		ID: "account-flow-test", Email: input.Email, Username: input.Username,
		PasswordHash: input.PasswordHash, EmailVerified: input.EmailVerified,
	}
	policy.accounts.put(account)
	return account, nil
}

func (*flowTestPolicy) ProvisionProviderAccount(context.Context, auth.ProviderIdentity, auth.RegistrationAttempt) (auth.Account, error) {
	return auth.Account{}, errors.New("not used")
}

type flowTestSecondFactor struct {
	token          string
	code           string
	subject        string
	version        uint64
	challengeCalls int
}

func (*flowTestSecondFactor) ID() string { return "email" }

func (factor *flowTestSecondFactor) Challenge(_ context.Context, account auth.Account) (auth.SecondFactorChallenge, error) {
	factor.challengeCalls++
	factor.subject, factor.version = account.ID, account.AuthVersion
	return auth.SecondFactorChallenge{Token: factor.token, Method: "email", Hint: "m***@example.test"}, nil
}

func (factor *flowTestSecondFactor) Verify(_ context.Context, token, response string) (auth.SecondFactorProof, error) {
	if token != factor.token || response != factor.code {
		return auth.SecondFactorProof{}, auth.ErrInvalidSecondFactor
	}
	return auth.SecondFactorProof{Subject: factor.subject, AuthVersion: factor.version}, nil
}

type flowTestSecondFactorSettings struct {
	mu      sync.Mutex
	enabled map[string]bool
}

func (settings *flowTestSecondFactorSettings) SecondFactorEnabled(_ context.Context, subject, providerID string) (bool, error) {
	settings.mu.Lock()
	defer settings.mu.Unlock()
	return settings.enabled[subject+"\x00"+providerID], nil
}

func (settings *flowTestSecondFactorSettings) SetSecondFactorEnabled(_ context.Context, subject, providerID string, enabled bool) error {
	settings.mu.Lock()
	defer settings.mu.Unlock()
	if settings.enabled == nil {
		settings.enabled = make(map[string]bool)
	}
	settings.enabled[subject+"\x00"+providerID] = enabled
	return nil
}

type flowTestSessions struct {
	mu      sync.Mutex
	session auth.BrowserSession
	active  bool
}

func (sessions *flowTestSessions) EstablishBrowserSession(_ context.Context, session auth.BrowserSession) error {
	sessions.mu.Lock()
	sessions.session = session
	sessions.active = true
	sessions.mu.Unlock()
	return nil
}

func (sessions *flowTestSessions) CurrentBrowserSession(context.Context) (auth.BrowserSession, bool, error) {
	sessions.mu.Lock()
	defer sessions.mu.Unlock()
	return sessions.session, sessions.active, nil
}

func (sessions *flowTestSessions) EndBrowserSession(context.Context) error {
	sessions.mu.Lock()
	sessions.active = false
	sessions.mu.Unlock()
	return nil
}

type flowTestBoundary struct {
	mu        sync.Mutex
	callsList []flowBoundaryCall
	reject    error
}

type flowBoundaryCall struct {
	operation auth.BoundaryOperation
	token     string
}

func (boundary *flowTestBoundary) AuthorizeAuthFlowAction(ctx context.Context, operation auth.BoundaryOperation, turnstileToken string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	boundary.mu.Lock()
	boundary.callsList = append(boundary.callsList, flowBoundaryCall{operation: operation, token: turnstileToken})
	reject := boundary.reject
	boundary.mu.Unlock()
	return reject
}

func (boundary *flowTestBoundary) calls() []flowBoundaryCall {
	boundary.mu.Lock()
	defer boundary.mu.Unlock()
	return append([]flowBoundaryCall(nil), boundary.callsList...)
}

type flowTestEmails struct {
	mu       sync.Mutex
	messages []auth.AuthEmail
}

func (emails *flowTestEmails) SendAuthEmail(_ context.Context, message auth.AuthEmail) error {
	emails.mu.Lock()
	emails.messages = append(emails.messages, message)
	emails.mu.Unlock()
	return nil
}

func (emails *flowTestEmails) lastToken(kind string) string {
	emails.mu.Lock()
	defer emails.mu.Unlock()
	for _, v := range slices.Backward(emails.messages) {
		if v.Kind == kind {
			return v.Token
		}
	}
	return ""
}

type flowTestToken struct {
	subject string
	expires time.Time
}

type flowTestTokenStore struct {
	mu     sync.Mutex
	tokens map[string]flowTestToken
}

func (store *flowTestTokenStore) InsertOneTimeToken(_ context.Context, digest, subject string, expires time.Time) error {
	store.mu.Lock()
	store.tokens[digest] = flowTestToken{subject: subject, expires: expires}
	store.mu.Unlock()
	return nil
}

func (store *flowTestTokenStore) ConsumeOneTimeToken(ctx context.Context, digest string, now time.Time, apply func(context.Context, string) error) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	token, ok := store.tokens[digest]
	if !ok || !token.expires.After(now) {
		return auth.ErrInvalidOneTimeToken
	}
	if err := apply(ctx, token.subject); err != nil {
		return err
	}
	delete(store.tokens, digest)
	return nil
}

func (store *flowTestTokenStore) RevokeOneTimeToken(_ context.Context, digest string) error {
	store.mu.Lock()
	delete(store.tokens, digest)
	store.mu.Unlock()
	return nil
}

func TestFlowRunnerTraceDoesNotExposeSecondFactorChallenge(t *testing.T) {
	accounts := &flowTestAccounts{byID: make(map[string]auth.Account), byEmail: make(map[string]string), byIdentifier: make(map[string]string)}
	policy := &flowTestPolicy{mode: auth.VerificationDisabled, accounts: accounts}
	sessions := &flowTestSessions{}
	factor := &flowTestSecondFactor{token: "trace-mfa-challenge-token", code: "031764"} //nolint:gosec // fixed in-memory MFA fixture, never a real credential
	factorSettings := &flowTestSecondFactorSettings{enabled: map[string]bool{"trace-mfa-account\x00email": true}}
	service, err := auth.NewService(auth.ServiceConfig{
		Accounts: accounts, Policy: policy, BrowserSessions: sessions,
		BrowserSessionLifetime: func(context.Context, auth.Account) (time.Duration, error) { return time.Hour, nil },
		SecondFactor:           factor, SecondFactorSettings: factorSettings,
	})
	if err != nil {
		t.Fatal(err)
	}
	passwordHash, err := auth.HashPassword("trace-mfa-correct-password")
	if err != nil {
		t.Fatal(err)
	}
	accounts.put(auth.Account{
		ID: "trace-mfa-account", Email: "trace-mfa-user@example.test", Username: "trace-mfa-user",
		PasswordHash: passwordHash, EmailVerified: true,
	})
	boundary := &flowTestBoundary{}
	bundle, err := NewBundleWithBoundary(service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	config := buildFlowConfig(t, bundle)
	ctx, err := WithRuntimeDependencies(context.Background(), service, boundary)
	if err != nil {
		t.Fatal(err)
	}
	ctx = flowTestHTTPContext(ctx)
	source, err := fs.ReadFile(bundle.Fixtures, "examples/auth_full_lifecycle.nflow")
	if err != nil {
		t.Fatal(err)
	}
	payload := map[string]any{
		"operation": "login",
		"credentials": map[string]any{ //nolint:gosec // synthetic input used only to verify trace redaction
			"identifier": "trace-mfa-user@example.test", "password": "trace-mfa-correct-password",
			"turnstile_token": "trace-mfa-turnstile",
		},
	}
	var stdout, stderr bytes.Buffer
	code := runner.RunSource(ctx, config, string(source), "auth_full_lifecycle.nflow", payload, runner.Opts{
		Verbosity: 3,
		Stdout:    &stdout,
		Stderr:    &stderr,
	})
	if code != 0 {
		t.Fatalf("RunSource code=%d, stdout=%s, stderr=%s", code, stdout.String(), stderr.String())
	}
	challengeCookie := secondFactorChallengeCookieFromResponse(ctx, t)
	if challengeCookie.Value != factor.token {
		t.Fatalf("challenge cookie value = %q, want issued challenge", challengeCookie.Value)
	}
	trace := stdout.String() + stderr.String()
	for _, secret := range []string{factor.token, "trace-mfa-user@example.test", "trace-mfa-correct-password", "trace-mfa-turnstile"} {
		if strings.Contains(trace, secret) {
			t.Fatalf("verbose Flow trace exposed MFA runtime secret %q:\n%s", secret, trace)
		}
	}
}
