package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	apiKeyPrefix = "nms_"
	apiKeyBytes  = 32
	apiKeyLength = len(apiKeyPrefix) + 43
)

var errInvalidAPIKey = errors.New("invalid API key")

// APIKey contains the plaintext key (reveal only once), its storage digest,
// and a short display hint that does not permit authentication.
type APIKey struct {
	Value  string
	Digest string
	Hint   string
}

// NewAPIKey generates a 256-bit API key. Persist Digest and reveal Value only
// once; Hint is suitable for identifying the key in user interfaces.
func NewAPIKey() (APIKey, error) {
	secret := make([]byte, apiKeyBytes)
	if _, err := rand.Read(secret); err != nil {
		return APIKey{}, fmt.Errorf("generate API key: %w", err)
	}
	value := apiKeyPrefix + base64.RawURLEncoding.EncodeToString(secret)
	return APIKey{Value: value, Digest: TokenDigest(value), Hint: "..." + value[len(value)-4:]}, nil
}

// ParseAPIKey validates the exact key prefix, length, URL-safe alphabet, and
// canonical unpadded base64url encoding, returning the decoded secret bytes.
func ParseAPIKey(value string) ([]byte, error) {
	if len(value) != apiKeyLength || !strings.HasPrefix(value, apiKeyPrefix) {
		return nil, errInvalidAPIKey
	}
	encoded := value[len(apiKeyPrefix):]
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(decoded) != apiKeyBytes || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return nil, errInvalidAPIKey
	}
	return decoded, nil
}

// APIKeyAuthorizationDigest parses an exact Bearer Authorization value and
// returns the lowercase SHA-256 hex digest of its API key.
func APIKeyAuthorizationDigest(header string) (string, error) {
	const bearerPrefix = "Bearer "
	if !strings.HasPrefix(header, bearerPrefix) {
		return "", errInvalidAPIKey
	}
	key := strings.TrimPrefix(header, bearerPrefix)
	if _, err := ParseAPIKey(key); err != nil {
		return "", errInvalidAPIKey
	}
	return TokenDigest(key), nil
}

// VerifyAPIKeyAuthorization validates a Bearer header and constant-time
// compares its key digest with the expected lowercase SHA-256 hex digest.
func VerifyAPIKeyAuthorization(header, digest string) bool {
	authorizationDigest, err := APIKeyAuthorizationDigest(header)
	if err != nil || len(digest) != sha256.Size*2 {
		return false
	}
	expected, err := hex.DecodeString(digest)
	if err != nil || len(expected) != sha256.Size || hex.EncodeToString(expected) != digest {
		return false
	}
	actual, err := hex.DecodeString(authorizationDigest)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// APIKeyActive reports whether an active key with an optional RFC3339 expiry
// is valid at now. An empty expiry means no expiry; malformed/expired values
// are inactive. This helper intentionally applies no owner or authorization policy.
func APIKeyActive(active bool, expiresAt string, now time.Time) bool {
	if !active {
		return false
	}
	if expiresAt == "" {
		return true
	}
	expiry, err := time.Parse(time.RFC3339, expiresAt)
	return err == nil && now.Before(expiry)
}
