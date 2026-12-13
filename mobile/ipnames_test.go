package mobile

import (
	"net/netip"
	"testing"
	"time"
)

func TestIPNamesPutLookupExpire(t *testing.T) {
	m := newIPNames()
	now := time.Now()
	ip := netip.MustParseAddr("192.0.2.1")

	if _, ok := m.lookup(ip, now); ok {
		t.Fatal("unexpected hit on empty map")
	}
	m.put(ip, "example.com", time.Minute, now)
	if name, ok := m.lookup(ip, now); !ok || name != "example.com" {
		t.Fatalf("want example.com, got %q, %v", name, ok)
	}
	if _, ok := m.lookup(ip, now.Add(2*time.Minute)); ok {
		t.Fatal("mapping must expire after its TTL")
	}
	if _, ok := m.lookup(ip, now); ok {
		t.Fatal("expired mapping must be deleted on lookup")
	}
}

func TestIPNamesOverwrite(t *testing.T) {
	m := newIPNames()
	now := time.Now()
	ip := netip.MustParseAddr("192.0.2.1")

	m.put(ip, "a.example", time.Minute, now)
	m.put(ip, "b.example", time.Minute, now)
	if name, ok := m.lookup(ip, now); !ok || name != "b.example" {
		t.Fatalf("latest mapping must win, got %q, %v", name, ok)
	}
}

func TestIPNamesBound(t *testing.T) {
	m := newIPNames()
	now := time.Now()
	for i := range ipNameMaxEntries + 100 {
		ip := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		m.put(ip, "example.com", time.Minute, now)
	}
	m.mu.Lock()
	n := len(m.entries)
	m.mu.Unlock()
	if n > ipNameMaxEntries {
		t.Fatalf("map exceeds bound: %d entries", n)
	}
}
