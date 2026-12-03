package nexssflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/nexssp/flow/compiler/secret"
	"github.com/nexssp/kernel/action"

	"github.com/nexssp/auth"
)

type (
	newAPIKeyRequest  struct{}
	newAPIKeyResponse struct {
		Value  secret.Value `json:"value"`
		Digest secret.Value `json:"digest"`
		Hint   string       `json:"hint"`
	}
)

type parseAPIKeyRequest struct {
	Value secret.Value `json:"value"`
}
type parseAPIKeyResponse struct {
	Valid bool `json:"valid"`
}
type apiKeyAuthorizationDigestRequest struct {
	Authorization secret.Value `json:"authorization"`
}
type apiKeyDigestResponse struct {
	Valid  bool          `json:"valid"`
	Digest *secret.Value `json:"digest,omitempty"`
}
type verifyAPIKeyAuthorizationRequest struct {
	Authorization secret.Value `json:"authorization"`
	Digest        string       `json:"digest"`
}
type verifyAPIKeyAuthorizationResponse struct {
	Valid bool `json:"valid"`
}
type revealAPIKeyRequest struct {
	Value secret.Value `json:"value"`
}
type revealAPIKeyResponse struct {
	Value OneTimeAPIKey `json:"value"`
}

// OneTimeAPIKey is an explicitly named plaintext sink for a newly generated key.
// Its only plaintext serialization is deliberate JSON marshaling of the response.
type OneTimeAPIKey string

func (OneTimeAPIKey) String() string { return secret.Redacted }
func (OneTimeAPIKey) Format(state fmt.State, _ rune) {
	_, _ = fmt.Fprint(state, secret.Redacted)
}
func (OneTimeAPIKey) LogValue() slog.Value             { return slog.StringValue(secret.Redacted) }
func (key OneTimeAPIKey) MarshalJSON() ([]byte, error) { return json.Marshal(string(key)) }

type apiKeyActiveRequest struct {
	Active    bool   `json:"active"`
	ExpiresAt string `json:"expires_at"`
	Now       string `json:"now"`
}
type apiKeyActiveResponse struct {
	Active bool `json:"active"`
}

func apiKeyActions() []action.AnyAction {
	return []action.AnyAction{
		action.New("auth.api_key_new", func(_ context.Context, _ newAPIKeyRequest) (newAPIKeyResponse, error) {
			key, err := auth.NewAPIKey()
			if err != nil {
				return newAPIKeyResponse{}, errors.New("could not generate API key")
			}
			return newAPIKeyResponse{Value: secret.New(key.Value), Digest: secret.New(key.Digest), Hint: key.Hint}, nil
		}).Description("Generate a policy-neutral API key and its storage digest").Internal().Build(),
		action.New("auth.api_key_parse", func(_ context.Context, request parseAPIKeyRequest) (parseAPIKeyResponse, error) {
			valid := false
			if err := secret.WithValue(request.Value, func(value []byte) error {
				_, err := auth.ParseAPIKey(string(value))
				valid = err == nil
				return nil
			}); err != nil {
				return parseAPIKeyResponse{}, errors.New("invalid secret input")
			}
			return parseAPIKeyResponse{Valid: valid}, nil
		}).Description("Strictly validate an API-key string").Internal().Build(),
		action.New("auth.api_key_authorization_digest", func(_ context.Context, request apiKeyAuthorizationDigestRequest) (apiKeyDigestResponse, error) {
			var digest string
			if err := secret.WithValue(request.Authorization, func(value []byte) error {
				var err error
				digest, err = auth.APIKeyAuthorizationDigest(string(value))
				if err != nil {
					digest = ""
				}
				return nil
			}); err != nil {
				return apiKeyDigestResponse{}, errors.New("invalid secret input")
			}
			if digest == "" {
				return apiKeyDigestResponse{Valid: false}, nil
			}
			secretDigest := secret.New(digest)
			return apiKeyDigestResponse{Valid: true, Digest: &secretDigest}, nil
		}).Description("Parse a Bearer API key and return its storage digest").Internal().Build(),
		action.New("auth.api_key_authorization_verify", func(_ context.Context, request verifyAPIKeyAuthorizationRequest) (verifyAPIKeyAuthorizationResponse, error) {
			valid := false
			if err := secret.WithValue(request.Authorization, func(value []byte) error {
				valid = auth.VerifyAPIKeyAuthorization(string(value), request.Digest)
				return nil
			}); err != nil {
				return verifyAPIKeyAuthorizationResponse{}, errors.New("invalid secret input")
			}
			return verifyAPIKeyAuthorizationResponse{Valid: valid}, nil
		}).Description("Verify a Bearer API key against a stored digest").Internal().Build(),
		action.New("auth.api_key_reveal_once", func(_ context.Context, request revealAPIKeyRequest) (revealAPIKeyResponse, error) {
			var key string
			if err := secret.WithValue(request.Value, func(value []byte) error {
				key = string(value)
				return nil
			}); err != nil {
				return revealAPIKeyResponse{}, errors.New("could not reveal API key")
			}
			return revealAPIKeyResponse{Value: OneTimeAPIKey(key)}, nil
		}).Description("Explicitly reveal a newly generated API key once for delivery").Internal().Build(),
		action.New("auth.api_key_active", func(_ context.Context, request apiKeyActiveRequest) (apiKeyActiveResponse, error) {
			now := time.Now().UTC()
			if request.Now != "" {
				var err error
				now, err = time.Parse(time.RFC3339, request.Now)
				if err != nil {
					return apiKeyActiveResponse{}, errors.New("invalid current time")
				}
			}
			return apiKeyActiveResponse{Active: auth.APIKeyActive(request.Active, request.ExpiresAt, now)}, nil
		}).Description("Check active status and optional RFC3339 expiry").Internal().Build(),
	}
}
