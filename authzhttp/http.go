// Package authzhttp enforces typed authorization rules on HTTP requests.
package authzhttp

import (
	"errors"
	"net/http"

	"github.com/goforj/authz"
)

// Status maps a policy result to an HTTP status without exposing internal messages.
func Status(err error) int {
	if err == nil {
		return http.StatusOK
	}
	if authz.Refused(err) {
		if errors.Is(err, authz.ErrUnauthenticated) {
			return http.StatusUnauthorized
		}
		if errors.Is(err, authz.ErrHidden) {
			return http.StatusNotFound
		}
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}

// Require checks a request after authentication middleware has installed the actor.
// Use service-level rules for operations that need a loaded record.
func Require(rule authz.Rule[*http.Request], next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := rule.Require(r.Context(), r); err != nil {
			code := Status(err)
			if code == http.StatusNotFound {
				http.NotFound(w, r)
				return
			}
			http.Error(w, http.StatusText(code), code)
			return
		}
		next.ServeHTTP(w, r)
	})
}
