package nexssflow

import (
	"context"
	"errors"
	"fmt"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/compiler/contracts"
	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"
	"github.com/nexssp/transport"

	"github.com/nexssp/auth"
)

const (
	runtimeHTTPSScheme  = "https"
	runtimeHTTPScheme   = "http"
	smtpTLSModeStartTLS = "starttls"
	smtpTLSModeImplicit = "implicit"
)

type runtimeDependenciesKey struct{}

type runtimeDependencies struct {
	service  *auth.Service
	boundary ActionBoundary
}

// WithRuntimeDependencies adds the host-owned auth service and Flow action
// boundary to the context for one Flow execution. For HTTP routes, call it from
// the host middleware so each request receives its own trusted dependencies.
func WithRuntimeDependencies(ctx context.Context, service *auth.Service, boundary ActionBoundary) (context.Context, error) {
	if ctx == nil {
		return nil, errors.New("nexssflow: runtime context is required")
	}
	if service == nil || boundary == nil {
		return nil, errors.New("nexssflow: auth service and Flow action boundary are required")
	}
	return context.WithValue(ctx, runtimeDependenciesKey{}, runtimeDependencies{
		service: service, boundary: boundary,
	}), nil
}

// bridgeHTTPExchange adapts Transport's generic request-scoped exchange to the
// Auth core without introducing an Auth dependency into transport/thttp.
func bridgeHTTPExchange(_ map[string]any, inner action.AnyAction) (action.AnyAction, error) {
	if inner == nil {
		return nil, errors.New("nexssflow: cannot bridge a nil pipeline action")
	}
	return action.New("auth.http_exchange_bridge", func(ctx context.Context, request any) (any, error) {
		if exchange, ok := transport.HTTPExchangeFromContext(ctx); ok {
			ctx = auth.WithHTTPExchange(ctx, exchange.Request, exchange.Response)
		}
		return action.InvokeAny(ctx, inner, request)
	}).Build(), nil
}

// bridgeAuthRuntimePipeline validates the host runtime for sources that include
// Auth routes before a listener can bind. For HTTP dispatches it also resolves
// the authenticated browser session into Kernel's trusted principal context.
func bridgeAuthRuntimePipeline(meta map[string]any, inner action.AnyAction) (action.AnyAction, error) {
	if inner == nil {
		return nil, errors.New("nexssflow: cannot bridge a nil pipeline action")
	}
	requiresAuthRuntime := sourceIncludesAuthRoutes(meta, make(map[string]struct{}))
	return action.New("auth.runtime_context_bridge", func(ctx context.Context, request any) (any, error) {
		if requiresAuthRuntime {
			if _, err := runtimeDependenciesFromContext(ctx); err != nil {
				return nil, fmt.Errorf("nexssflow: attach host Auth runtime dependencies: %w", err)
			}
		}
		if exchange, ok := transport.HTTPExchangeFromContext(ctx); ok {
			ctx = auth.WithHTTPExchange(ctx, exchange.Request, exchange.Response)
			if dependencies, err := runtimeDependenciesFromContext(ctx); err == nil {
				account, authenticated, err := dependencies.service.CurrentBrowserAccount(ctx)
				if err != nil {
					return nil, xerr.Unavailable("Authentication session lookup failed")
				}
				if authenticated {
					ctx = xctx.WithUserID(ctx, account.ID)
				}
			}
		}
		return action.InvokeAny(ctx, inner, request)
	}).Build(), nil
}

func sourceIncludesAuthRoutes(meta map[string]any, visited map[string]struct{}) bool {
	const authRoutesSource = "bundle://" + BundleID + "/" + AuthRoutesModule
	for _, imported := range compiler.SourceImports(meta) {
		if imported.Source == nil {
			continue
		}
		name := imported.Source.SourceName()
		if name == authRoutesSource {
			return true
		}
		if _, ok := visited[name]; ok {
			continue
		}
		visited[name] = struct{}{}
		if sourceIncludesAuthRoutes(imported.Source.Metadata(), visited) {
			return true
		}
	}
	return false
}

func runtimeDependenciesFromContext(ctx context.Context) (runtimeDependencies, error) {
	if ctx != nil {
		if dependencies, ok := ctx.Value(runtimeDependenciesKey{}).(runtimeDependencies); ok && dependencies.service != nil && dependencies.boundary != nil {
			return dependencies, nil
		}
		if registry, ok := contracts.ServiceRegistryFromContext(ctx); ok {
			service, err := serviceFromRegistry[*auth.Service](registry, ServiceSlotService)
			if err != nil {
				return runtimeDependencies{}, err
			}
			boundary, err := serviceFromRegistry[ActionBoundary](registry, ServiceSlotActionBoundary)
			if err != nil {
				return runtimeDependencies{}, err
			}
			return runtimeDependencies{service: service, boundary: boundary}, nil
		}
	}
	return runtimeDependencies{}, xerr.Unavailable("Authentication runtime dependencies are unavailable")
}

func runtimeAction[Request, Response any](name, description string, factory func(*auth.Service, ActionBoundary) action.AnyAction) *action.BuiltAction[Request, Response] {
	return action.New(name, func(ctx context.Context, request Request) (Response, error) {
		var zero Response
		if _, ok := auth.HTTPExchangeFromContext(ctx); !ok {
			return zero, errors.New("nexssflow: Auth routes require a request-scoped HTTP exchange from transport/thttp")
		}
		dependencies, err := runtimeDependenciesFromContext(ctx)
		if err != nil {
			return zero, err
		}
		result, err := factory(dependencies.service, dependencies.boundary).DoAny(ctx, request)
		if err != nil {
			return zero, err
		}
		response, ok := result.(Response)
		if !ok {
			return zero, xerr.Internal("Authentication action failed")
		}
		return response, nil
	}).Description(description).Internal().Build()
}
