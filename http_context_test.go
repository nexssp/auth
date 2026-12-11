package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequestWithHTTPExchangePreservesRequestContext(t *testing.T) {
	type contextKey struct{}
	ctx := context.WithValue(context.Background(), contextKey{}, "preserved")
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "https://auth.example.test/", http.NoBody)
	response := httptest.NewRecorder()

	updated := RequestWithHTTPExchange(request, response)
	if updated == nil || updated == request {
		t.Fatal("RequestWithHTTPExchange() did not return a request clone")
	}
	if got := updated.Context().Value(contextKey{}); got != "preserved" {
		t.Fatalf("request context value = %v, want preserved", got)
	}
	exchange, ok := HTTPExchangeFromContext(updated.Context())
	if !ok || exchange.Request != request || exchange.Response != response {
		t.Fatalf("HTTP exchange = (%#v, %t), want original request and response", exchange, ok)
	}
}
