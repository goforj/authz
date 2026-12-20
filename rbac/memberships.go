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
	pending     map[string]chan struct{}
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

// admission reserves both ends of an eviction while the driver performs I/O.
// The old entry remains tracked until its deletion is acknowledged.
type admission struct {
	old     string
	slot    int
	version uint64
	done    chan struct{}
}

// Set serializes operations on the same slot without blocking unrelated Redis
// writes. A driver can fail after storing a value, so keep unacknowledged keys
// in the capacity limit and require a fresh read before using them.
func (m *memberships) Set(ctx context.Context, key string, body []byte, ttl time.Duration) error {
	slot, err := m.acquire(ctx, key)
	if err != nil {
		return err
	}
	defer m.finish(key, slot)
	if slot.old != "" {
		if err := m.Store.Delete(ctx, slot.old); err != nil {
			return err
		}
		m.keys.Delete(slot.old)
	}
	tagged := make([]byte, 8+len(body))
	binary.BigEndian.PutUint64(tagged, slot.version)
	copy(tagged[8:], body)
	m.keys.Store(key, uint64(0))
	if err := m.Store.Set(ctx, key, tagged, ttl); err != nil {
		return err
	}
	m.keys.Store(key, slot.version)
	return nil
}

// acquire waits only when a competing write holds this key or its eviction
// slot. Never hold the index mutex across calls to a cache driver.
func (m *memberships) acquire(ctx context.Context, key string) (admission, error) {
	for {
		m.mu.Lock()
		slot, wait := m.reserve(key)
		m.mu.Unlock()
		if wait == nil {
			return slot, nil
		}
		select {
		case <-ctx.Done():
		case <-wait:
		}
		if err := ctx.Err(); err != nil {
			return admission{}, err
		}
	}
}

// reserve runs under mu. A caller that wraps the ring must wait for the
// previous write to finish before it can evict that slot.
func (m *memberships) reserve(key string) (admission, <-chan struct{}) {
	if wait := m.pending[key]; wait != nil {
		return admission{}, wait
	}
	var a admission
	if _, exists := m.keys.Load(key); !exists {
		if len(m.order) < m.limit {
			m.order = append(m.order, key)
		} else {
			a.slot = m.next
			a.old = m.order[a.slot]
			if wait := m.pending[a.old]; wait != nil {
				return admission{}, wait
			}
			m.next = (m.next + 1) % m.limit
		}
	}
	if m.pending == nil {
		m.pending = make(map[string]chan struct{})
	}
	m.sequence++
	a.version = m.sequence
	a.done = make(chan struct{})
	m.pending[key] = a.done
	if a.old != "" {
		m.pending[a.old] = a.done
	}
	return a, nil
}

// finish releases the reservation even when a driver panics. A failed deletion
// leaves its victim in the ring so the key cannot escape the capacity limit.
func (m *memberships) finish(key string, a admission) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.old != "" {
		if _, admitted := m.keys.Load(key); admitted {
			m.order[a.slot] = key
		} else if m.next == (a.slot+1)%m.limit {
			m.next = a.slot
		}
		delete(m.pending, a.old)
	}
	delete(m.pending, key)
	close(a.done)
}
