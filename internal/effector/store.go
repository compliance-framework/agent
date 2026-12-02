package effector

import (
	"maps"
	"slices"
	"sync"
)

// Offer is the outcome of offering a delivered generation to the store.
type Offer int

const (
	// OfferStored: a new or higher generation; it was stored and must be processed.
	OfferStored Offer = iota
	// OfferDuplicate: the same generation is already held (at least once delivery).
	OfferDuplicate
	// OfferStale: a higher generation is already held (answer 409).
	OfferStale
)

// Store holds the effects in memory: effect ID to the latest generation received. It is
// what the agent "holds" for the heartbeat digest; the API is the only durable store.
type Store struct {
	mu      sync.RWMutex
	entries map[string]*Entry
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{entries: map[string]*Entry{}}
}

// Offer stores e unless the same or a higher generation is held.
func (s *Store) Offer(e *Entry) Offer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.entries[e.ID()]; ok {
		switch {
		case cur.Generation() > e.Generation():
			return OfferStale
		case cur.Generation() == e.Generation():
			return OfferDuplicate
		}
	}
	s.entries[e.ID()] = e
	return OfferStored
}

// Get returns the held entry for id.
func (s *Store) Get(id string) (*Entry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.entries[id]
	return e, ok
}

// Generation returns the held generation of id (0 when not held).
func (s *Store) Generation(id string) int64 {
	if e, ok := s.Get(id); ok {
		return e.Generation()
	}
	return 0
}

// Filter returns the held entries for which keep returns true (all with a nil keep),
// sorted by ID.
func (s *Store) Filter(keep func(*Entry) bool) []*Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Entry
	for _, id := range slices.Sorted(maps.Keys(s.entries)) {
		if e := s.entries[id]; keep == nil || keep(e) {
			out = append(out, e)
		}
	}
	return out
}

// Len returns the number of held effects.
func (s *Store) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.entries)
}
