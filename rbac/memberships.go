package rbac

import (
	"context"
	"encoding/binary"
	"sync"
	"time"

	"github.com/goforj/authz/authzcache"
)

// memberships bounds the number of distinct keys passed to GoForj Cache. A
// FIFO index avoids evicting an active subject merely because two hashes collide.
// Expiry and payload storage remain the cache driver's responsibility.
type memberships struct {
	authzcache.Store
	mu          sync.Mutex
	limit, next int
	keys        sync.Map // cache key to the last acknowledged write number
	order       []string
	sequence    uint64
}

// Get requires the exact write acknowledged by this process. A cache restart
// can restore an older assignment even though the graph already reflects the
// revocation. A missing value retires its number before it can reappear.
func (m *memberships) Get(ctx context.Context, key string) ([]byte, bool, error) {
	version, ok := m.keys.Load(key)
	if !ok || version == uint64(0) {
		return nil, false, nil
	}
	data, found, err := m.Store.Get(ctx, key)
	if err != nil && err != authzcache.ErrMiss {
		return nil, false, err
	}
	if err == authzcache.ErrMiss {
		found = false
	}
	if found && len(data) < 8 {
		return nil, false, ErrInvalid
	}
	if !found || binary.BigEndian.Uint64(data) != version {
		m.keys.CompareAndSwap(key, version, uint64(0))
		return nil, false, nil
	}
	return data[8:], true, nil
}

// Set removes the oldest key before admitting another. Keep keys even on a
// failed Set because the driver might have written the value before failing.
func (m *memberships) Set(ctx context.Context, key string, body []byte, ttl time.Duration) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.keys.Load(key); !ok {
		if len(m.order) < m.limit {
			m.order = append(m.order, key)
		} else {
			oldest := m.order[m.next]
			if err := m.Store.Delete(ctx, oldest); err != nil {
				return err
			}
			m.keys.Delete(oldest)
			m.order[m.next] = key
			m.next = (m.next + 1) % m.limit
		}
	}
	m.sequence++
	tagged := make([]byte, 8+len(body))
	binary.BigEndian.PutUint64(tagged, m.sequence)
	copy(tagged[8:], body)
	m.keys.Store(key, uint64(0))
	if err := m.Store.Set(ctx, key, tagged, ttl); err != nil {
		return err
	}
	m.keys.Store(key, m.sequence)
	return nil
}
