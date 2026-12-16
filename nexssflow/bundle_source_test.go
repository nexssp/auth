package nexssflow

import (
	"context"
	"io/fs"
	"testing"

	"github.com/nexssp/flow/compiler"
	schemaext "github.com/nexssp/flow/extensions/schema"
	"github.com/nexssp/flow/native"
	"github.com/nexssp/flow/runner"
	"github.com/nexssp/transport/thttp"
	thttpflow "github.com/nexssp/transport/thttp/nexssflow"
)

func TestBundleExportsAuthRouteSourceModule(t *testing.T) {
	bundle := Bundle(nil)
	if err := compiler.ValidateBundle(bundle); err != nil {
		t.Fatalf("auth bundle validation: %v", err)
	}
	if len(bundle.ExportedModules) != 1 || bundle.ExportedModules[0] != AuthRoutesModule {
		t.Fatalf("exported modules = %v, want [%s]", bundle.ExportedModules, AuthRoutesModule)
	}
	if _, err := fs.ReadFile(bundle.SourceModules, AuthRoutesModule); err != nil {
		t.Fatalf("read exported auth route module: %v", err)
	}

	bundle.Alias = "auth"
	config, err := runner.BuildConfig(append(native.Bundles(), bundle, thttpflow.Bundle(nil)))
	if err != nil {
		t.Fatalf("build Flow config: %v", err)
	}
	compiled, err := runner.Compile(context.Background(), config,
		"@include auth:nflows/auth.nflow AS auth_api\nnoop",
		"auth_route_import_test.nflow",
	)
	if err != nil {
		t.Fatalf("compile imported auth routes: %v", err)
	}

	wantRoutes := map[string]struct {
		route      thttp.HTTPRoute
		jsonSchema bool
	}{
		"auth_current_session":            {route: thttp.HTTPRoute{Method: "GET", Path: "/auth/session"}},
		"auth_register":                   {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/register"}, jsonSchema: true},
		"auth_login":                      {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/login"}, jsonSchema: true},
		"auth_login_mfa":                  {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/login/mfa"}, jsonSchema: true},
		"auth_second_factor_settings_set": {route: thttp.HTTPRoute{Method: "PUT", Path: "/auth/mfa/settings"}, jsonSchema: true},
		"auth_logout":                     {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/logout"}},
		"auth_password_forgot":            {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/password/forgot"}, jsonSchema: true},
		"auth_password_reset":             {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/password/reset"}, jsonSchema: true},
		"auth_email_verify":               {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/email/verify"}, jsonSchema: true},
		"auth_email_resend":               {route: thttp.HTTPRoute{Method: "POST", Path: "/auth/email/resend"}, jsonSchema: true},
	}
	for name, want := range wantRoutes {
		t.Run(name, func(t *testing.T) {
			act, ok := compiled.Resolver.Action("auth_api.pipeline." + name)
			if !ok {
				t.Fatalf("included route pipeline %q was not registered", name)
			}
			var gotRoute *thttp.HTTPRoute
			gotJSONSchema := false
			for _, binding := range act.GetBindings() {
				switch typed := binding.(type) {
				case thttp.HTTPRoute:
					if gotRoute != nil {
						t.Fatalf("pipeline has multiple HTTP route bindings: %v", act.GetBindings())
					}
					got := typed
					gotRoute = &got
				case schemaext.JSONSchemaBinding:
					if gotJSONSchema {
						t.Fatal("pipeline has multiple JSON-schema bindings")
					}
					gotJSONSchema = true
				default:
					t.Fatalf("unexpected pipeline binding %T (%v)", binding, binding)
				}
			}
			if gotRoute == nil {
				t.Fatal("pipeline has no HTTP route binding")
			}
			if gotJSONSchema != want.jsonSchema {
				t.Fatalf("JSON-schema binding = %t, want %t", gotJSONSchema, want.jsonSchema)
			}
			if *gotRoute != want.route {
				t.Fatalf("route = %#v, want %#v", *gotRoute, want.route)
			}
		})
	}
	if _, ok := compiled.Resolver.Action("auth_api.pipeline.auth_listen"); ok {
		t.Fatal("auth module unexpectedly registered its own listener")
	}
}
