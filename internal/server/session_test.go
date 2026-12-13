package server

import (
	"testing"
	"time"
)

func TestSessionAdmitAndJoin(t *testing.T) {
	r := newSessionRegistry(time.Minute)
	now := time.Now()

	res := r.admit("key", "sess-a", "203.0.113.1", now)
	if res.busy || res.takeover {
		t.Fatalf("first admit: want plain ok, got %+v", res)
	}

	res = r.admit("key", "sess-a", "203.0.113.1", now)
	if res.busy || res.takeover {
		t.Fatalf("same session id: want join, got %+v", res)
	}
}

func TestSessionBusy(t *testing.T) {
	r := newSessionRegistry(time.Minute)
	now := time.Now()

	r.admit("key", "sess-a", "203.0.113.1", now)
	res := r.admit("key", "sess-b", "203.0.113.2", now)
	if !res.busy || res.holderIP != "203.0.113.1" {
		t.Fatalf("other session id: want busy held by 203.0.113.1, got %+v", res)
	}
}

func TestSessionExpiry(t *testing.T) {
	r := newSessionRegistry(time.Minute)
	now := time.Now()

	r.admit("key", "sess-a", "203.0.113.1", now)
	r.release("key", "sess-a", now)

	res := r.admit("key", "sess-b", "203.0.113.2", now.Add(30*time.Second))
	if !res.busy {
		t.Fatalf("within grace: want busy, got %+v", res)
	}

	res = r.admit("key", "sess-b", "203.0.113.2", now.Add(61*time.Second))
	if !res.takeover {
		t.Fatalf("after grace: want takeover, got %+v", res)
	}
}

func TestSessionReleaseWrongID(t *testing.T) {
	r := newSessionRegistry(time.Minute)
	now := time.Now()

	r.admit("key", "sess-a", "203.0.113.1", now)
	r.release("key", "sess-b", now)

	res := r.admit("key", "sess-b", "203.0.113.2", now.Add(2*time.Minute))
	if !res.busy {
		t.Fatalf("release with wrong id must not free the session, got %+v", res)
	}
}

func TestSessionEnd(t *testing.T) {
	r := newSessionRegistry(time.Minute)
	now := time.Now()

	r.admit("key", "sess-a", "203.0.113.1", now)
	r.release("key", "sess-a", now)
	r.end("key", "sess-a")

	res := r.admit("key", "sess-b", "203.0.113.2", now.Add(30*time.Second))
	if res.busy {
		t.Fatalf("end with matching id must free the session within grace, got %+v", res)
	}
}

func TestSessionEndWrongID(t *testing.T) {
	r := newSessionRegistry(time.Minute)
	now := time.Now()

	r.admit("key", "sess-a", "203.0.113.1", now)
	r.release("key", "sess-a", now)
	r.end("key", "sess-b")

	res := r.admit("key", "sess-b", "203.0.113.2", now.Add(30*time.Second))
	if !res.busy {
		t.Fatalf("end with wrong id must keep the session busy within grace, got %+v", res)
	}
}
