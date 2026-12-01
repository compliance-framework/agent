package effector

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strconv"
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
	seq     uint64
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
	s.seq++
	e.seq = s.seq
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

// Mark returns the store's sequence, to pass to Replace after a full fetch.
func (s *Store) Mark() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seq
}

// Replace replaces the held set with a full fetch, started when the store was at mark.
// Entries stored after mark (deliveries that raced the fetch) win over fetched ones of a
// lower or equal generation. It returns the entries that are new or changed generation
// compared to what was held before.
func (s *Store) Replace(fetched []*Entry, mark uint64) []*Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]*Entry, len(fetched))
	var changed []*Entry
	for _, e := range fetched {
		if cur, ok := s.entries[e.ID()]; ok && cur.seq > mark && cur.Generation() >= e.Generation() {
			next[e.ID()] = cur
			continue
		}
		if prev, ok := s.entries[e.ID()]; !ok || prev.Generation() != e.Generation() {
			changed = append(changed, e)
		}
		s.seq++
		e.seq = s.seq
		next[e.ID()] = e
	}
	for id, cur := range s.entries {
		if _, ok := next[id]; !ok && cur.seq > mark {
			next[id] = cur
		}
	}
	s.entries = next
	return changed
}

// HeldDigest is the heartbeat's held_digest: "sha256:" and the hex SHA-256 over the held
// (effect ID, generation) pairs sorted by effect ID, each written as "<id> <generation>\n".
// An empty set hashes the empty string.
func (s *Store) HeldDigest() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return HeldDigest(func(yield func(string, int64)) {
		for _, id := range slices.Sorted(maps.Keys(s.entries)) {
			yield(id, s.entries[id].Generation())
		}
	})
}

// HeldDigest computes the held digest over (id, generation) pairs yielded in ID order.
func HeldDigest(pairs func(yield func(string, int64))) string {
	h := sha256.New()
	pairs(func(id string, gen int64) {
		h.Write([]byte(id))
		h.Write([]byte{' '})
		h.Write([]byte(strconv.FormatInt(gen, 10)))
		h.Write([]byte{'\n'})
	})
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}
