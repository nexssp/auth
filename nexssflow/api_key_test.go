package nexssflow

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/nexssp/flow/compiler"
	"github.com/nexssp/flow/compiler/secret"

	"github.com/nexssp/auth"
)

func TestAPIKeyActions(t *testing.T) {
	actions := apiKeyActions()
	if len(actions) != 6 {
		t.Fatalf("API-key action count = %d, want 6", len(actions))
	}
	newResult, err := actions[0].DoAny(context.Background(), newAPIKeyRequest{})
	if err != nil {
		t.Fatal(err)
	}
	created, ok := newResult.(newAPIKeyResponse)
	if !ok {
		t.Fatalf("new action result type = %T, want newAPIKeyResponse", newResult)
	}
	if reflect.TypeOf(created.Value) != reflect.TypeFor[secret.Value]() || reflect.TypeOf(created.Digest) != reflect.TypeFor[secret.Value]() {
		t.Fatalf("generated fields types = %T / %T, want Secret.Value", created.Value, created.Digest)
	}
	var key, storedDigest string
	if err := secret.WithValue(created.Value, func(value []byte) error { key = string(value); return nil }); err != nil {
		t.Fatal(err)
	}
	if err := secret.WithValue(created.Digest, func(value []byte) error { storedDigest = string(value); return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := auth.ParseAPIKey(key); err != nil || storedDigest != auth.TokenDigest(key) || created.Hint == "" {
		t.Fatalf("created key action response failed validation (parse error = %v)", err)
	}
	parsed, err := actions[1].DoAny(context.Background(), parseAPIKeyRequest{Value: created.Value})
	parsedResponse, ok := parsed.(parseAPIKeyResponse)
	if err != nil || !ok || !parsedResponse.Valid {
		t.Fatalf("parse action response = %#v, error = %v", parsed, err)
	}
	header := secret.New("Bearer " + key)
	digested, err := actions[2].DoAny(context.Background(), apiKeyAuthorizationDigestRequest{Authorization: header})
	if err != nil {
		t.Fatal(err)
	}
	digestResponse, ok := digested.(apiKeyDigestResponse)
	if !ok || !digestResponse.Valid {
		t.Fatal("valid authorization digest was marked invalid")
	}
	responseDigest := digestResponse.Digest
	if responseDigest == nil || reflect.TypeOf(*responseDigest) != reflect.TypeFor[secret.Value]() {
		t.Fatalf("digest response type = %T, want Secret.Value", responseDigest)
	}
	var digest string
	if err := secret.WithValue(*responseDigest, func(value []byte) error { digest = string(value); return nil }); err != nil {
		t.Fatal(err)
	}
	if digest != storedDigest {
		t.Fatalf("authorization digest mismatched generated digest")
	}
	verified, err := actions[3].DoAny(context.Background(), verifyAPIKeyAuthorizationRequest{Authorization: header, Digest: storedDigest})
	verifiedResponse, ok := verified.(verifyAPIKeyAuthorizationResponse)
	if err != nil || !ok || !verifiedResponse.Valid {
		t.Fatalf("verification response = %#v, error = %v", verified, err)
	}
	invalid := secret.New("Bearer invalid-sensitive-value")
	got, err := actions[2].DoAny(context.Background(), apiKeyAuthorizationDigestRequest{Authorization: invalid})
	invalidDigestResponse, ok := got.(apiKeyDigestResponse)
	if err != nil || !ok || invalidDigestResponse.Valid {
		t.Fatalf("invalid digest authorization = %#v, %v", got, err)
	}
	empty, err := actions[2].DoAny(context.Background(), apiKeyAuthorizationDigestRequest{Authorization: secret.New("")})
	emptyResponse, ok := empty.(apiKeyDigestResponse)
	if err != nil || !ok || emptyResponse.Valid {
		t.Fatalf("empty digest authorization = %#v, %v", empty, err)
	}
	got, err = actions[3].DoAny(context.Background(), verifyAPIKeyAuthorizationRequest{Authorization: invalid, Digest: storedDigest})
	invalidVerifyResponse, ok := got.(verifyAPIKeyAuthorizationResponse)
	if err != nil || !ok || invalidVerifyResponse.Valid {
		t.Fatalf("invalid authorization verify = %#v, %v", got, err)
	}
	revealed, err := actions[4].DoAny(context.Background(), revealAPIKeyRequest{Value: created.Value})
	if err != nil {
		t.Fatal(err)
	}
	revealedResponse, ok := revealed.(revealAPIKeyResponse)
	if !ok {
		t.Fatalf("reveal response type = %T, want revealAPIKeyResponse", revealed)
	}
	oneTime := revealedResponse.Value
	if reflect.TypeOf(oneTime) != reflect.TypeFor[OneTimeAPIKey]() {
		t.Fatalf("reveal type = %T, want OneTimeAPIKey", oneTime)
	}
	encoded, err := json.Marshal(revealed)
	if err != nil || !strings.Contains(string(encoded), key) {
		t.Fatalf("explicit one-time JSON reveal did not contain generated key: %s, %v", encoded, err)
	}
	for _, rendered := range []string{oneTime.String(), fmt.Sprintf("%#v", oneTime)} {
		if rendered != secret.Redacted || strings.Contains(rendered, key) {
			t.Fatalf("OneTimeAPIKey formatting = %q", rendered)
		}
	}
	var logs bytes.Buffer
	slog.New(slog.NewTextHandler(&logs, nil)).Info("key", "value", oneTime)
	if strings.Contains(logs.String(), key) || !strings.Contains(logs.String(), secret.Redacted) {
		t.Fatalf("OneTimeAPIKey slog output disclosed key: %s", logs.String())
	}
	checked, err := actions[5].DoAny(context.Background(), apiKeyActiveRequest{Active: true})
	activeResponse, ok := checked.(apiKeyActiveResponse)
	if err != nil || !ok || !activeResponse.Active {
		t.Fatalf("active response with implicit current time = %#v, %v", checked, err)
	}
	future := time.Now().UTC().Add(time.Minute).Format(time.RFC3339)
	checked, err = actions[5].DoAny(context.Background(), apiKeyActiveRequest{Active: true, ExpiresAt: future, Now: time.Now().UTC().Format(time.RFC3339)})
	activeResponse, ok = checked.(apiKeyActiveResponse)
	if err != nil || !ok || !activeResponse.Active {
		t.Fatalf("active response with explicit RFC3339 time = %#v, %v", checked, err)
	}
}

func TestAPIKeySecretArgumentSchemas(t *testing.T) {
	want := map[string]string{
		"auth.api_key_parse":                "value",
		"auth.api_key_authorization_digest": "authorization",
		"auth.api_key_authorization_verify": "authorization",
		"auth.api_key_reveal_once":          "value",
	}
	for actionName, fieldName := range want {
		schema, ok := apiKeyArgSchemas()[actionName]
		if !ok || len(schema) != 1 || schema[0] != (compiler.ArgFieldSpec{Name: fieldName, Kind: compiler.ArgSecret}) {
			t.Errorf("schema for %s = %#v, want %s as ArgSecret", actionName, schema, fieldName)
		}
	}
}
