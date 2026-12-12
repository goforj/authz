// Command web exercises a protected HTTP handler without opening a port.
package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"

	"github.com/goforj/authz"
	"github.com/goforj/authz/authzhttp"
)

type actorKey struct{}

// main sets a verified actor on a test request after a guest request.
func main() {
	resolve := func(ctx context.Context) (string, bool) {
		actor, ok := ctx.Value(actorKey{}).(string)
		return actor, ok
	}
	rule := authz.Bind(resolve, func(_ context.Context, actor string, _ *http.Request) error {
		if actor != "alice" {
			return authz.ErrDenied
		}
		return nil
	})
	handler := authzhttp.Require(rule, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	r := httptest.NewRequest("GET", "/report", nil)
	for _, actor := range []string{"", "bob", "alice"} {
		w := httptest.NewRecorder()
		req := r
		if actor != "" {
			req = r.WithContext(context.WithValue(r.Context(), actorKey{}, actor))
		}
		handler.ServeHTTP(w, req)
		fmt.Println(w.Code)
		// 401
		// 403
		// 204
	}
}
