package nexssflow

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/auth"
)

func TestRegistrationErrorResponseDoesNotEnumerateDuplicateAccounts(t *testing.T) {
	const submittedEmail = "private@example.test"
	hostErr := fmt.Errorf("unique constraint for %s: %w", submittedEmail, auth.ErrAccountAlreadyExists)

	got, err := registrationErrorResponse(hostErr)
	if err != nil {
		t.Fatalf("registrationErrorResponse() error = %v, want generic accepted response", err)
	}
	if want := acceptedRegistrationResponse(); got != want {
		t.Fatalf("duplicate response = %#v, want the same generic success response %#v", got, want)
	}
	body, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal duplicate response: %v", err)
	}
	if strings.Contains(string(body), submittedEmail) || strings.Contains(string(body), "already exists") {
		t.Fatalf("duplicate response disclosed account state or identity: %s", body)
	}
	if !strings.Contains(string(body), `"request_accepted":true`) {
		t.Fatalf("generic response does not indicate the request was accepted: %s", body)
	}
}

func TestRedactSensitiveLogCauseRedactsNormalizedEmail(t *testing.T) {
	got := redactSensitiveLogCause(errors.New("smtp rejected recipient mixed@example.test"), " Mixed@Example.test ")
	if strings.Contains(strings.ToLower(got), "mixed@example.test") {
		t.Fatalf("normalized email leaked in redacted cause: %s", got)
	}
	if !strings.Contains(got, "[redacted]") {
		t.Fatalf("cause does not show that sensitive data was redacted: %s", got)
	}
}

func TestRegistrationErrorResponseKeepsInvalidInputGeneric(t *testing.T) {
	hostErr := fmt.Errorf("submitted identity must not be echoed: %w", auth.ErrInvalidInput)
	_, err := registrationErrorResponse(hostErr)
	if err == nil {
		t.Fatal("invalid registration input unexpectedly returned a success response")
	}
	var appErr *xerr.AppError
	if !errors.As(err, &appErr) || appErr.Kind != xerr.KindBadRequest {
		t.Fatalf("registration error = %#v, want generic bad request", err)
	}
	if strings.Contains(err.Error(), "submitted identity") {
		t.Fatalf("error disclosed the host's submitted identity: %v", err)
	}
}

func TestSafeBoundaryErrorMapsRateLimiterOutageToUnavailable(t *testing.T) {
	err := safeBoundaryError(fmt.Errorf("rate limiter: %w", auth.ErrRateLimiterUnavailable))
	var appErr *xerr.AppError
	if !errors.As(err, &appErr) || appErr.Kind != xerr.KindUnavailable {
		t.Fatalf("safeBoundaryError() = %#v, want unavailable", err)
	}
}
