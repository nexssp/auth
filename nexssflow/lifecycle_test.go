package nexssflow

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nexssp/kernel/xerr"

	"github.com/nexssp/auth"
)

func TestSafeServiceErrorMapsDuplicateAccountToGenericConflict(t *testing.T) {
	const submittedEmail = "private@example.test"
	hostErr := fmt.Errorf("unique constraint for %s: %w", submittedEmail, auth.ErrAccountAlreadyExists)

	got := safeServiceError(hostErr)
	var appErr *xerr.AppError
	if !errors.As(got, &appErr) {
		t.Fatalf("safeServiceError() = %T, want *xerr.AppError", got)
	}
	if appErr.Kind != xerr.KindConflict {
		t.Fatalf("error kind = %q, want %q", appErr.Kind, xerr.KindConflict)
	}
	public := appErr.Public("")
	if public.Message != "Registration could not be completed." {
		t.Fatalf("public message = %q, want generic registration message", public.Message)
	}
	if strings.Contains(public.Message, submittedEmail) || strings.Contains(got.Error(), submittedEmail) {
		t.Fatalf("duplicate response disclosed submitted identity: %v", got)
	}
}
