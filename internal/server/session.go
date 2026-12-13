package server

import (
	"sync"
	"time"
)

type session struct {
	id       string
	ip       string
	streams  int
	lastSeen time.Time
}

type admitResult struct {
	busy     bool
	holderIP string
	takeover bool
}

type sessionRegistry struct {
	mu       sync.Mutex
	grace    time.Duration
	sessions map[string]*session
}

func newSessionRegistry(grace time.Duration) *sessionRegistry {
	return &sessionRegistry{
		grace:    grace,
		sessions: make(map[string]*session),
	}
}

func (r *sessionRegistry) admit(key, id, ip string, now time.Time) admitResult {
	r.mu.Lock()
	defer r.mu.Unlock()

	s, ok := r.sessions[key]
	if ok && (s.streams > 0 || now.Sub(s.lastSeen) < r.grace) {
		if s.id == id {
			s.streams++
			s.lastSeen = now
			return admitResult{}
		}
		return admitResult{busy: true, holderIP: s.ip}
	}

	r.sessions[key] = &session{id: id, ip: ip, streams: 1, lastSeen: now}
	return admitResult{takeover: ok}
}

func (r *sessionRegistry) release(key, id string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()

	s, ok := r.sessions[key]
	if !ok || s.id != id {
		return
	}
	s.streams--
	s.lastSeen = now
}

func (r *sessionRegistry) end(key, id string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if s, ok := r.sessions[key]; ok && s.id == id {
		delete(r.sessions, key)
	}
}
