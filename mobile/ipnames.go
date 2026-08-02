package mobile

import (
	"net/netip"
	"sync"
	"time"
)

const ipNameMaxEntries = 4096

type ipNameEntry struct {
	name    string
	expires time.Time
}

type ipNames struct {
	mu      sync.Mutex
	entries map[netip.Addr]ipNameEntry
}

func newIPNames() *ipNames {
	return &ipNames{entries: make(map[netip.Addr]ipNameEntry)}
}

func (m *ipNames) put(ip netip.Addr, name string, ttl time.Duration, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) >= ipNameMaxEntries {
		m.expireLocked(now)
	}
	if len(m.entries) >= ipNameMaxEntries {
		for victim := range m.entries {
			delete(m.entries, victim)
			break
		}
	}
	m.entries[ip] = ipNameEntry{name: name, expires: now.Add(ttl)}
}

func (m *ipNames) lookup(ip netip.Addr, now time.Time) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[ip]
	if !ok {
		return "", false
	}
	if !now.Before(e.expires) {
		delete(m.entries, ip)
		return "", false
	}
	return e.name, true
}

func (m *ipNames) expireLocked(now time.Time) {
	for ip, e := range m.entries {
		if !now.Before(e.expires) {
			delete(m.entries, ip)
		}
	}
}
