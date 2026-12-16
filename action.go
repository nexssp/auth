package auth

import (
	"context"
	"errors"
	"time"

	"github.com/nexssp/kernel/action"
	"github.com/nexssp/kernel/xctx"
	"github.com/nexssp/kernel/xerr"
	"github.com/nexssp/transport/thttp"
)

const currentSessionActionTimeout = 5 * time.Second

const accountListActionTimeout = 5 * time.Second

// CurrentSessionRequest contains no caller-supplied identity or credentials.
type CurrentSessionRequest struct{}

// CurrentSessionResponse contains only the public identity fields needed by a
// caller. Password hashes, bearer credentials, and auth-version state are never
// returned by this action.
type CurrentSessionResponse struct {
	AccountID           string `json:"account_id"`
	EmailVerified       bool   `json:"email_verified"`
	SecondFactorEnabled bool   `json:"second_factor_enabled"`
	SecondFactorMethod  string `json:"second_factor_method,omitempty"`
}

// NewCurrentSessionAction returns the read-only Kernel action surface for auth.
// It verifies both Kernel's trusted user scope and the host's current browser
// session; credential entry and exchange operations remain on HTTP routes.
func NewCurrentSessionAction(service *Service) *action.BuiltAction[CurrentSessionRequest, CurrentSessionResponse] {
	return action.New("auth.current_session", func(ctx context.Context, _ CurrentSessionRequest) (CurrentSessionResponse, error) {
		userID := xctx.UserIDFrom(ctx)
		if userID == "" {
			return CurrentSessionResponse{}, xerr.Unauthorized("Not authenticated")
		}
		if service == nil {
			return CurrentSessionResponse{}, xerr.Unavailable("Authentication service is not configured")
		}

		account, authenticated, err := service.CurrentBrowserAccount(ctx)
		if err != nil {
			return CurrentSessionResponse{}, currentSessionError(err)
		}
		if !authenticated || account.ID != userID {
			return CurrentSessionResponse{}, xerr.Unauthorized("Not authenticated")
		}
		settings, err := service.SecondFactorSettingsForAccount(ctx, account.ID)
		if err != nil {
			return CurrentSessionResponse{}, currentSessionError(err)
		}
		return CurrentSessionResponse{
			AccountID: account.ID, EmailVerified: account.EmailVerified,
			SecondFactorEnabled: settings.Enabled, SecondFactorMethod: settings.Provider,
		}, nil
	}).Description("Return the minimal identity for the current authenticated browser session").RequireAuth().Route(thttp.GET("/auth/session")).Resilient(action.ResilienceConfig{
		Timeout: currentSessionActionTimeout,
	}).Build()
}

func currentSessionError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return xerr.Canceled("Authentication session lookup was canceled", err)
	case errors.Is(err, context.DeadlineExceeded):
		return xerr.Timeout("Authentication session lookup timed out", err)
	default:
		return xerr.Internal("Could not load the current authentication session", err)
	}
}

// AccountListRequest selects an optional cursor page. The action is available
// only when a host explicitly opts into the internal capability; application
// authorization remains the host's responsibility before invocation.
type AccountListRequest struct {
	Cursor string `json:"cursor,omitempty"`
	Limit  int    `json:"limit,omitempty"`
}

// ListedAccount contains exactly the account fields exposed by auth.account_list.
type ListedAccount struct {
	AccountID     string `json:"account_id"`
	Email         string `json:"email"`
	Username      string `json:"username"`
	EmailVerified bool   `json:"email_verified"`
}

// AccountListResponse is the cursor-paginated response from auth.account_list.
type AccountListResponse struct {
	Rows       []ListedAccount `json:"rows"`
	NextCursor string          `json:"next_cursor"`
}

// NewAccountListAction exposes account summaries without adding a public route.
// It intentionally does not infer application roles; only trusted host code
// should invoke it after applying its own administrator authorization.
func NewAccountListAction(service *Service) *action.BuiltAction[AccountListRequest, AccountListResponse] {
	return action.New("auth.account_list", func(ctx context.Context, request AccountListRequest) (AccountListResponse, error) {
		if service == nil {
			return AccountListResponse{}, xerr.Unavailable("Account listing is not configured")
		}
		rows, nextCursor, err := service.ListAccountsPage(ctx, request.Cursor, request.Limit)
		if err != nil {
			return AccountListResponse{}, accountListError(err)
		}
		response := AccountListResponse{NextCursor: nextCursor, Rows: make([]ListedAccount, len(rows))}
		for i, row := range rows {
			response.Rows[i] = ListedAccount{
				AccountID: row.ID, Email: row.Email, Username: row.Username, EmailVerified: row.EmailVerified,
			}
		}
		return response, nil
	}).Description("List non-sensitive account summaries for a backend-authorized administrator").Internal().Resilient(action.ResilienceConfig{
		Timeout: accountListActionTimeout,
	}).Build()
}

func accountListError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return xerr.Canceled("Account listing was canceled", err)
	case errors.Is(err, context.DeadlineExceeded):
		return xerr.Timeout("Account listing timed out", err)
	case errors.Is(err, ErrInvalidInput):
		return xerr.BadRequest("Invalid account-list request")
	case errors.Is(err, ErrAccountListingUnavailable):
		return xerr.Unavailable("Account listing is unavailable")
	default:
		return xerr.Internal("Could not load account list", err)
	}
}
