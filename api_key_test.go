package auth

import (
	"encoding/base64"
	"testing"
	"time"
)

func TestNewAPIKeyAndParse(t *testing.T) {
	key, err := NewAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key.Value) != apiKeyLength || key.Value[:len(apiKeyPrefix)] != apiKeyPrefix {
		t.Fatalf("generated key format = %q", key.Value)
	}
	if key.Digest != TokenDigest(key.Value) || key.Digest == key.Value {
		t.Fatalf("generated digest = %q, want TokenDigest(value)", key.Digest)
	}
	if key.Hint != "..."+key.Value[len(key.Value)-4:] {
		t.Fatalf("hint = %q", key.Hint)
	}
	decoded, err := ParseAPIKey(key.Value)
	if err != nil || len(decoded) != apiKeyBytes {
		t.Fatalf("ParseAPIKey() = %d bytes, %v", len(decoded), err)
	}
}

func TestParseAPIKeyRejectsNonCanonicalValues(t *testing.T) {
	valid, err := NewAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	bad := []string{
		valid.Value[1:], "NMS_" + valid.Value[len(apiKeyPrefix):], valid.Value + "=", valid.Value + " ",
		apiKeyPrefix + "!" + valid.Value[len(apiKeyPrefix)+1:],
		apiKeyPrefix + base64.RawURLEncoding.EncodeToString(make([]byte, apiKeyBytes-1)),
	}
	for _, value := range bad {
		if _, err := ParseAPIKey(value); err == nil {
			t.Errorf("ParseAPIKey(%q) accepted invalid value", value)
		}
	}
}

func TestAPIKeyAuthorizationDigestAndVerify(t *testing.T) {
	key, err := NewAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	header := "Bearer " + key.Value
	digest, err := APIKeyAuthorizationDigest(header)
	if err != nil || digest != key.Digest {
		t.Fatalf("authorization digest = %q, %v; want %q", digest, err, key.Digest)
	}
	if !VerifyAPIKeyAuthorization(header, key.Digest) {
		t.Fatal("VerifyAPIKeyAuthorization rejected matching key")
	}
	for _, invalid := range []struct{ header, digest string }{
		{header: "bearer " + key.Value, digest: key.Digest},
		{header: "Bearer  " + key.Value, digest: key.Digest},
		{header: header + " ", digest: key.Digest},
		{header: header, digest: "ABC" + key.Digest[3:]},
		{header: header, digest: TokenDigest("different")},
	} {
		if VerifyAPIKeyAuthorization(invalid.header, invalid.digest) {
			t.Errorf("VerifyAPIKeyAuthorization accepted %q / %q", invalid.header, invalid.digest)
		}
	}
	if _, err := APIKeyAuthorizationDigest("Bearer " + key.Value + " extra"); err == nil {
		t.Fatal("authorization parser accepted extra field")
	}
}

func TestAPIKeyActiveExpiry(t *testing.T) {
	now := time.Date(2026, time.December, 3, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		name, expiry string
		active, want bool
	}{
		{name: "no expiry", active: true, want: true},
		{name: "future", expiry: "2026-12-03T12:00:01Z", active: true, want: true},
		{name: "equal", expiry: "2026-12-03T12:00:00Z", active: true},
		{name: "expired", expiry: "2026-12-03T11:59:59Z", active: true},
		{name: "invalid", expiry: "not-time", active: true},
		{name: "inactive", expiry: "2026-12-03T12:00:01Z", active: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := APIKeyActive(tc.active, tc.expiry, now); got != tc.want {
				t.Fatalf("APIKeyActive() = %v, want %v", got, tc.want)
			}
		})
	}
}
