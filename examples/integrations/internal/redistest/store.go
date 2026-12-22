// Package redistest gives each integration test an independent Redis connection pool.
package redistest

import (
	"context"
	"testing"
	"time"

	"github.com/gomodule/redigo/redis"
	"goforj.dev/cache/cachecore"
	"goforj.dev/cache/driver/rediscache"
)

// Open returns a GoForj store and a way to exercise a disconnection without
// stopping Redis for other tests. Cleanup also closes pools left connected.
func Open(t testing.TB, address string) (cachecore.Store, func() error) {
	t.Helper()
	pool := &redis.Pool{
		MaxIdle: 8,
		DialContext: func(ctx context.Context) (redis.Conn, error) {
			return redis.DialContext(ctx, "tcp", address, redis.DialConnectTimeout(5*time.Second),
				redis.DialReadTimeout(3*time.Second), redis.DialWriteTimeout(3*time.Second))
		},
	}
	t.Cleanup(func() { pool.Close() })
	return rediscache.New(rediscache.Config{Client: pool}), pool.Close
}
