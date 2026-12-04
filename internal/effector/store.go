package effector

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	sdktypes "github.com/compliance-framework/api/sdk/types"
)

// DefaultDroppedTTL is how long the store remembers the generation of an effect it dropped
// after a final status, so a late redelivery of it (the API retries deliveries for up to 24
// hours) is answered 409 instead of being applied again.
const DefaultDroppedTTL = 25 * time.Hour

// withApplied returns a copy of e whose applied block has a status report for generation gen
// merged in, the way the API stores it (wire-interface.md "Status"): status and message
// replaced, links replaced when the report has some, refs merged key by key (a null value
// removes the key). A report for an older generation than the applied one only merges refs.
// The rest of the document is kept byte for byte.
func (e *Entry) withApplied(gen int64, res *proto.Result, at time.Time) (*Entry, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(e.Doc, &doc); err != nil {
		return nil, fmt.Errorf("decode effect document: %w", err)
	}
	applied := map[string]any{}
	if raw, ok := doc["applied"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&applied); err != nil {
			return nil, fmt.Errorf("decode applied: %w", err)
		}
		if applied == nil {
			applied = map[string]any{}
		}
	}
	if gen >= e.AppliedGeneration() {
		applied["generation"] = gen
		applied["status"] = res.GetStatus()
		if res.GetMessage() != "" {
			applied["message"] = res.GetMessage()
		} else {
			delete(applied, "message")
		}
		if len(res.GetLinks()) > 0 {
			links := make([]sdktypes.EffectLink, 0, len(res.GetLinks()))
			for _, l := range res.GetLinks() {
				links = append(links, sdktypes.EffectLink{Rel: l.GetRel(), Href: l.GetHref(), Title: l.GetTitle()})
			}
			applied["links"] = links
		}
		applied["at"] = at.UTC().Format(time.RFC3339Nano)
	}
	if res.GetRefs() != nil {
		refs, _ := applied["refs"].(map[string]any)
		if refs == nil {
			refs = map[string]any{}
		}
		for k, v := range res.GetRefs().AsMap() {
			if v == nil {
				delete(refs, k)
				continue
			}
			refs[k] = v
		}
		if len(refs) > 0 {
			applied["refs"] = refs
		} else {
			delete(applied, "refs")
		}
	}
	raw, err := json.Marshal(applied)
	if err != nil {
		return nil, fmt.Errorf("encode applied: %w", err)
	}
	doc["applied"] = raw
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode effect document: %w", err)
	}
	next, err := ParseEntry(out)
	if err != nil {
		return nil, err
	}
	next.seq = e.seq
	// Re-encoding through a map drops exact duplicate keys: a document refused for them, or
	// for a wrapper, stays refused after a merge.
	next.ambiguous = next.ambiguous || e.ambiguous
	next.wrapped = next.wrapped || e.wrapped
	return next, nil
}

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
	// Now and DroppedTTL are test seams (nil, 0: time.Now, DefaultDroppedTTL).
	Now        func() time.Time
	DroppedTTL time.Duration

	mu      sync.RWMutex
	entries map[string]*Entry
	seq     uint64
	// dropped remembers, per effect dropped after a final status, the generation dropped and
	// when, so deliveries at or below it are answered 409.
	dropped   map[string]droppedGen
	lastPrune time.Time
}

type droppedGen struct {
	gen int64
	at  time.Time
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{entries: map[string]*Entry{}, dropped: map[string]droppedGen{}}
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Store) droppedTTL() time.Duration {
	if s.DroppedTTL > 0 {
		return s.DroppedTTL
	}
	return DefaultDroppedTTL
}

// droppedAtLocked reports whether id was dropped at generation gen or higher, within the TTL.
func (s *Store) droppedAtLocked(id string, gen int64) bool {
	d, ok := s.dropped[id]
	if !ok {
		return false
	}
	if s.now().Sub(d.at) > s.droppedTTL() {
		delete(s.dropped, id)
		return false
	}
	return gen <= d.gen
}

// pruneLocked forgets expired dropped generations, at most once a minute.
func (s *Store) pruneLocked() {
	now := s.now()
	if now.Sub(s.lastPrune) < time.Minute {
		return
	}
	s.lastPrune = now
	ttl := s.droppedTTL()
	for id, d := range s.dropped {
		if now.Sub(d.at) > ttl {
			delete(s.dropped, id)
		}
	}
}

// Offer stores e unless the same or a higher generation is held, or a generation at or above
// it was dropped after a final status (stale).
func (s *Store) Offer(e *Entry) Offer {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.droppedAtLocked(e.ID(), e.Generation()) {
		return OfferStale
	}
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

// Remove drops id if it is still held at generation gen (a final status for it was
// reported, so the API no longer holds it either) and remembers gen, so a late delivery of
// it is stale.
func (s *Store) Remove(id string, gen int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.entries[id]; ok && e.Generation() == gen {
		delete(s.entries, id)
		s.pruneLocked()
		if d, ok := s.dropped[id]; !ok || d.gen <= gen {
			s.dropped[id] = droppedGen{gen: gen, at: s.now()}
		}
	}
}

// MergeApplied merges a status report the API accepted for generation gen into the held
// entry's applied block (see Entry.withApplied), so replays and Reconcile give plugins the
// current applied refs and links. It does nothing when id isn't held.
func (s *Store) MergeApplied(id string, gen int64, res *proto.Result, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.entries[id]
	if !ok {
		return nil
	}
	next, err := cur.withApplied(gen, res, at)
	if err != nil {
		return err
	}
	s.seq++
	next.mergeSeq = s.seq
	s.entries[id] = next
	return nil
}

// Mark returns the store's sequence, to pass to Replace after a full fetch.
func (s *Store) Mark() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seq
}

// Replace replaces the held set with a full fetch, started when the store was at mark.
// Entries stored after mark (deliveries that raced the fetch), or with a report merged
// after it (the fetch may have read the effect before the API accepted the report), win
// over fetched ones of a lower or equal generation; only a delivery after mark keeps an
// entry the fetch doesn't have. It returns the entries that are new or changed generation
// compared to what was held before.
func (s *Store) Replace(fetched []*Entry, mark uint64) []*Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]*Entry, len(fetched))
	var changed []*Entry
	for _, e := range fetched {
		if s.droppedAtLocked(e.ID(), e.Generation()) {
			continue // dropped after a final status the fetch raced
		}
		if cur, ok := s.entries[e.ID()]; ok && max(cur.seq, cur.mergeSeq) > mark && cur.Generation() >= e.Generation() {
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
