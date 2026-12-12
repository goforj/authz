package authzhttp

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/goforj/authz"
)

// TestMiddleware checks both the public response and whether the handler ran.
func TestMiddleware(t *testing.T) {
	if Status(nil) != 200 {
		t.Fatal("success")
	}
	for err, want := range map[error]int{nil: 204, authz.ErrUnauthenticated: 401, authz.ErrDenied: 403, authz.Deny("private"): 403, authz.ErrHidden: 404, errors.New("private"): 500, errors.Join(authz.ErrDenied, errors.New("private")): 500} {
		rule := authz.Bind(func(context.Context) (int, bool) { return 1, true }, func(context.Context, int, *http.Request) error { return err })
		w := httptest.NewRecorder()
		called := false
		Require(rule, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { called = true; w.WriteHeader(204) })).ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		if w.Code != want || called != (err == nil) || strings.Contains(w.Body.String(), "private") {
			t.Fatal(w.Code, w.Body)
		}
	}
}

// TestCanceledPolicy ensures a request canceled during authorization never reaches a write handler.
func TestCanceledPolicy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rule := authz.Bind(func(context.Context) (int, bool) { return 1, true }, func(context.Context, int, *http.Request) error {
		cancel()
		return nil
	})
	response := httptest.NewRecorder()
	handler := Require(rule, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("handler ran after cancellation") }))
	handler.ServeHTTP(response, httptest.NewRequestWithContext(ctx, "POST", "/", nil))
	if response.Code != http.StatusInternalServerError {
		t.Fatal(response.Code)
	}
}
