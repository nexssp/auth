package nexssflow

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/compiler/contracts"
	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/transport"
	thttpflow "github.com/nexssp/transport/thttp/nexssflow"

	"github.com/nexssp/auth"
)

func TestBareBundleRegistersHostRuntimeActionsAndMiddlewareProvider(t *testing.T) {
	bundle := Bundle(nil)
	if err := compiler.ValidateBundle(bundle); err != nil {
		t.Fatalf("validate bare Auth bundle: %v", err)
	}
	if len(bundle.ServiceProviders) != 1 {
		t.Fatalf("Auth service providers = %d, want 1", len(bundle.ServiceProviders))
	}
	provider := bundle.ServiceProviders[0]
	if provider.ID != "auth.provider.host_runtime" {
		t.Fatalf("host runtime provider ID = %q", provider.ID)
	}
	wantSlots := []string{
		ServiceSlotHostRuntimeScope,
		thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName),
	}
	for _, slot := range wantSlots {
		if !slices.Contains(provider.Provides, slot) {
			t.Errorf("host runtime provider does not provide %q", slot)
		}
	}

	wantActions := []string{"auth.runtime.migrate", "auth.runtime.initialize", "auth.runtime.shutdown"}
	for _, want := range wantActions {
		if !containsAction(bundle.Libraries[0].Actions, want) {
			t.Errorf("bare Auth bundle does not register %q", want)
		}
	}
}

func TestRegistryBackedHTTPRequestRequiresHostMiddleware(t *testing.T) {
	service, _, _, _, _ := newFlowTestService(t, auth.VerificationDisabled)
	registry := contracts.NewServiceRegistry()
	if err := registry.Register(ServiceSlotService, service); err != nil {
		t.Fatalf("register Auth service: %v", err)
	}
	if err := registry.Register(ServiceSlotActionBoundary, &flowTestBoundary{}); err != nil {
		t.Fatalf("register Auth action boundary: %v", err)
	}
	ctx := contracts.WithServiceRegistry(context.Background(), registry)
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://accounts.example.test/auth/session", http.NoBody)
	httpCtx := transport.WithHTTPExchange(ctx, request, httptest.NewRecorder())
	if _, err := runtimeDependenciesFromContext(httpCtx); err == nil || !strings.Contains(err.Error(), "Auth HTTP middleware is required") {
		t.Fatalf("registry-backed HTTP request without middleware error = %v, want fail-closed middleware error", err)
	}
}

func TestDirectRuntimeDependenciesRequireResolvedHostSession(t *testing.T) {
	service, _, _, _, _ := newFlowTestService(t, auth.VerificationDisabled)
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://accounts.example.test/auth/session", http.NoBody)
	ctx := transport.WithHTTPExchange(context.Background(), request, httptest.NewRecorder())
	ctx, err := WithRuntimeDependencies(ctx, service, &flowTestBoundary{})
	if err != nil {
		t.Fatalf("attach host runtime dependencies: %v", err)
	}
	if _, err := runtimeDependenciesFromContext(ctx); err == nil || !strings.Contains(err.Error(), "Auth HTTP middleware is required") {
		t.Fatalf("direct runtime dependencies without session resolution error = %v, want fail-closed middleware error", err)
	}
	if _, err := WithResolvedBrowserSession(context.Background(), "host-account"); err == nil {
		t.Fatal("browser-session resolution succeeded without an HTTP exchange")
	}

	ctx, err = WithResolvedBrowserSession(ctx, "host-account")
	if err != nil {
		t.Fatalf("record trusted host browser-session result: %v", err)
	}
	dependencies, err := runtimeDependenciesFromContext(ctx)
	if err != nil || dependencies.service != service {
		t.Fatalf("runtime dependencies after session resolution = (%v, %v)", dependencies.service, err)
	}
	if !authHTTPMiddlewareApplied(ctx) || !browserSessionResolved(ctx) || xctx.UserIDFrom(ctx) != "host-account" {
		t.Fatal("resolved host session did not mark middleware and attach its trusted identity")
	}
	anonymousCtx, err := WithResolvedBrowserSession(xctx.WithUserID(ctx, "stale-account"), "")
	if err != nil || xctx.UserIDFrom(anonymousCtx) != "" || !authHTTPMiddlewareApplied(anonymousCtx) {
		t.Fatalf("anonymous host session context = (user_id=%q, err=%v)", xctx.UserIDFrom(anonymousCtx), err)
	}
}

func TestHostRuntimeProviderUsesInvocationRegistryAndCleansRuntime(t *testing.T) {
	ctx, flowScope := compiler.NewRunScope(context.Background())
	provider := hostRuntimeServiceProvider()
	registry := contracts.NewServiceRegistry()
	values, cleanup, err := provider.New(ctx, registry)
	if err != nil {
		t.Fatalf("create host runtime provider: %v", err)
	}
	if cleanup == nil {
		t.Fatal("host runtime provider returned no cleanup callback")
	}
	for slot, value := range values {
		if err := registry.Register(slot, value); err != nil {
			t.Fatalf("register provider slot %q: %v", slot, err)
		}
	}
	ctx = contracts.WithServiceRegistry(ctx, registry)
	scope, err := hostRuntimeScopeFromContext(ctx)
	if err != nil {
		t.Fatalf("resolve provider-owned scope from invocation context: %v", err)
	}
	middlewareSlot := thttpflow.HTTPMiddlewareServiceSlot(ServiceSlotHTTPMiddlewareName)
	factory, ok := values[middlewareSlot].(thttpflow.HTTPMiddlewareFactory)
	if !ok {
		t.Fatalf("middleware slot %q has type %T", middlewareSlot, values[middlewareSlot])
	}
	if _, err := factory(ctx); err == nil || !strings.Contains(err.Error(), "not initialized") {
		t.Fatalf("middleware factory before initialization error = %v, want not-initialized error", err)
	}

	runtime := newHostRuntimeTestValue(t)
	if err := installHostRuntime(ctx, scope, runtime); err != nil {
		t.Fatalf("install runtime in provider-owned scope: %v", err)
	}
	httpCtx := transport.WithHTTPExchange(ctx, httptest.NewRequestWithContext(ctx, http.MethodGet, "https://accounts.example.test/auth/session", http.NoBody), httptest.NewRecorder())
	if _, err := runtimeDependenciesFromContext(httpCtx); err == nil || !strings.Contains(err.Error(), "Auth HTTP middleware is required") {
		t.Fatalf("host-runtime HTTP request without middleware error = %v, want fail-closed middleware error", err)
	}
	if err := cleanup(ctx); err != nil {
		t.Fatalf("provider cleanup: %v", err)
	}
	assertHostRuntimeClosed(t, runtime)
	if scope.current() != nil {
		t.Fatal("provider cleanup left the runtime attached to the invocation scope")
	}
	if err := flowScope.Close(ctx); err != nil {
		t.Fatalf("Flow run-scope cleanup after provider cleanup: %v", err)
	}
}

func TestAuthRouteBridgeFailsClosedWithoutHostMiddleware(t *testing.T) {
	bundle := Bundle(nil)
	bundle.Alias = "auth"
	config := buildFlowConfig(t, bundle)
	prepared, err := compiler.PrepareSource(context.Background(), config.Directives, "@include auth:nflows/auth.nflow AS auth_api", "auth_routes_entry.nflow", config.CompileOpts...)
	if err != nil {
		t.Fatalf("prepare Auth route import: %v", err)
	}
	called := false
	inner := action.New("test.auth_route", func(context.Context, struct{}) (string, error) {
		called = true
		return "unexpected", nil
	}).Build()
	wrapped, err := bridgeAuthRuntimePipeline(prepared.Metadata(), inner)
	if err != nil {
		t.Fatalf("wrap Auth route pipeline: %v", err)
	}
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://accounts.example.test/auth/session", http.NoBody)
	ctx := transport.WithHTTPExchange(context.Background(), request, httptest.NewRecorder())
	if _, err := action.InvokeAny(ctx, wrapped, struct{}{}); err == nil || !strings.Contains(err.Error(), "host Auth runtime and HTTP middleware are required") {
		t.Fatalf("Auth route dispatch without middleware error = %v, want fail-closed error", err)
	}
	if called {
		t.Fatal("Auth route executed without its host HTTP middleware")
	}
}

func containsAction(actions []action.AnyAction, want string) bool {
	for _, mounted := range actions {
		if mounted.Describe().Name == want {
			return true
		}
	}
	return false
}
