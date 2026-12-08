package effector

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"google.golang.org/protobuf/types/known/structpb"
)

// DefaultDroppedTTL is how long the store remembers the generation of an effect it dropped
// after a final status, so a late redelivery of it (the API retries deliveries for up to 24
// hours) is answered 409 instead of being applied again.
const DefaultDroppedTTL = 25 * time.Hour

// withApplied returns a copy of e whose applied block has a status report for generation gen
// merged in, the way the API stores it (wire-interface.md "Status"): status and message
// replaced, links replaced when the report has some (those the API keeps, apiLinks, and
// the message noting the others), refs merged key by key (a null value removes the key). A
// report for an older generation than the applied one only merges refs. The rest of the
// document is kept byte for byte.
func (e *Entry) withApplied(gen int64, res *proto.Result, at time.Time) (*Entry, error) {
	doc, applied, err := e.appliedBlock()
	if err != nil {
		return nil, err
	}
	if gen >= e.AppliedGeneration() {
		links, dropped := apiLinks(res)
		applied["generation"] = gen
		applied["status"] = res.GetStatus()
		if msg := withDroppedLinks(storableText(res.GetMessage()), dropped); msg != "" {
			applied["message"] = msg
		} else {
			delete(applied, "message")
		}
		if links != nil {
			applied["links"] = links
		}
		applied["at"] = at.UTC().Format(time.RFC3339Nano)
	}
	mergeRefs(applied, res)
	return e.withAppliedBlock(doc, applied)
}

// withProduced returns a copy of e with the refs (merged key by key, a null value removes
// the key) and the links (replaced, when there are some) of a result the plugin produced,
// for any generation, and its applied status left alone: the API's until it accepts the
// report. e itself when the result has neither.
func (e *Entry) withProduced(res *proto.Result) (*Entry, error) {
	if res.GetRefs() == nil && len(res.GetLinks()) == 0 {
		return e, nil
	}
	doc, applied, err := e.appliedBlock()
	if err != nil {
		return nil, err
	}
	if len(res.GetLinks()) > 0 {
		applied["links"] = resultLinks(res)
	}
	mergeRefs(applied, res)
	return e.withAppliedBlock(doc, applied)
}

// reflects reports whether e's applied block has the refs and links of res: each of its
// refs with an equal value (a null one absent), and its links, when it has some. Values are
// compared as JSON, so a number the API encodes differently (2 and 2.0) is equal.
func (e *Entry) reflects(res *proto.Result) bool {
	_, applied, err := e.appliedBlock()
	if err != nil {
		return false
	}
	if res.GetRefs() != nil {
		var have, want map[string]any
		if !asJSON(applied["refs"], &have) || !asJSON(res.GetRefs().AsMap(), &want) {
			return false
		}
		for k, v := range want {
			got, ok := have[k]
			if v == nil {
				if ok {
					return false
				}
				continue
			}
			if !ok || !reflect.DeepEqual(got, v) {
				return false
			}
		}
	}
	if len(res.GetLinks()) > 0 {
		var have []sdktypes.EffectLink
		if !asJSON(applied["links"], &have) || !slices.Equal(have, resultLinks(res)) {
			return false
		}
	}
	return true
}

// asJSON decodes v's JSON encoding into out, so values compare as plain JSON values.
func asJSON(v, out any) bool {
	raw, err := json.Marshal(v)
	return err == nil && json.Unmarshal(raw, out) == nil
}

// appliedBlock decodes e's document and its applied block (empty when absent).
func (e *Entry) appliedBlock() (map[string]json.RawMessage, map[string]any, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(e.Doc, &doc); err != nil {
		return nil, nil, fmt.Errorf("decode effect document: %w", err)
	}
	applied := map[string]any{}
	if raw, ok := doc["applied"]; ok && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&applied); err != nil {
			return nil, nil, fmt.Errorf("decode applied: %w", err)
		}
		if applied == nil {
			applied = map[string]any{}
		}
	}
	return doc, applied, nil
}

// withAppliedBlock re-encodes doc with applied as its applied block, keeping what the
// store and the target check know about e.
func (e *Entry) withAppliedBlock(doc map[string]json.RawMessage, applied map[string]any) (*Entry, error) {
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
	next.produced = e.produced
	// Re-encoding through a map drops exact duplicate keys: a document refused for them, or
	// for a wrapper, stays refused after a merge.
	next.ambiguous = next.ambiguous || e.ambiguous
	next.wrapped = next.wrapped || e.wrapped
	return next, nil
}

// mergeRefs merges res's refs into applied["refs"] key by key; a null value removes the key.
func mergeRefs(applied map[string]any, res *proto.Result) {
	if res.GetRefs() == nil {
		return
	}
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

// resultLinks is res's links as the API stores them (apiLinks): empty, not nil, when it
// keeps none of them.
func resultLinks(res *proto.Result) []sdktypes.EffectLink {
	links, _ := apiLinks(res)
	if links == nil {
		links = []sdktypes.EffectLink{}
	}
	return links
}

// apiLinks is res's links as the API keeps them from a status report, and how many it
// drops, by the API's own rule (api internal/service/effector, StorableStatusReport then
// ValidLinks): each link's rel and title made storable (storableText), then kept when its
// rel isn't blank and its href parses as a URL with the https scheme and a host. nil when
// res has no links: the API then keeps the links it has.
func apiLinks(res *proto.Result) ([]sdktypes.EffectLink, int) {
	if len(res.GetLinks()) == 0 {
		return nil, 0
	}
	kept := make([]sdktypes.EffectLink, 0, len(res.GetLinks()))
	for _, l := range res.GetLinks() {
		link := sdktypes.EffectLink{Rel: storableText(l.GetRel()), Href: l.GetHref(), Title: storableText(l.GetTitle())}
		u, err := url.Parse(link.Href)
		if strings.TrimSpace(link.Rel) == "" || err != nil || u.Scheme != "https" || u.Host == "" {
			continue
		}
		kept = append(kept, link)
	}
	return kept, len(res.GetLinks()) - len(kept)
}

// storableText is s as the API stores an agent's free text (effectors.StorableText without
// a length limit): invalid UTF-8 replaced with U+FFFD, NUL bytes dropped.
func storableText(s string) string {
	return strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "")
}

// withDroppedLinks is message as the API stores it with dropped links noted.
func withDroppedLinks(message string, dropped int) string {
	if dropped == 0 {
		return message
	}
	note := fmt.Sprintf("dropped %d invalid links", dropped)
	if dropped == 1 {
		note = "dropped 1 invalid link"
	}
	if strings.TrimSpace(message) == "" {
		return note
	}
	return message + " (" + note + ")"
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
// what the agent holds; the API is the only durable store.
type Store struct {
	// Now and DroppedTTL are test seams (nil, 0: time.Now, DefaultDroppedTTL).
	Now        func() time.Time
	DroppedTTL time.Duration

	mu      sync.RWMutex
	entries map[string]*Entry
	seq     uint64
	// dropped remembers, per effect dropped after a final status, the generation dropped,
	// when, and the store sequence then, so deliveries at or below it are answered 409, and
	// the startup fetch doesn't bring it back if it started before the drop.
	dropped   map[string]droppedGen
	lastPrune time.Time
	// local holds, per effect, the refs and links the plugin returned in this process
	// (MergeProduced) until a document from the API has them: they are merged into every
	// document of the effect stored meanwhile (Offer, Replace), the API's accepting the
	// report that carried them notwithstanding, since it may have built a document before it
	// did, and sent with each of its reports (WithLocal).
	local map[string]*localRecord
	// crashes counts, per effect, the consecutive calls for its held generation during which
	// the plugin process crashed (CallCrashed). An entry goes when a call for it returns, a
	// newer generation is stored, or the effect is dropped. The counts are in memory only, so
	// a generation given up on (givenUp) is given up on until the agent restarts: the startup
	// fetch then brings it back with no count, and it can crash the plugin up to
	// maxCallCrashes more times before it is reported failed again.
	crashes map[string]callCrashes
}

// callCrashes is an effect's crash count for one generation.
type callCrashes struct {
	gen int64
	n   int
}

// localRecord is an effect's local record: the refs and links the plugin returned. A
// document from the API reflects it when its applied block has them (Entry.reflects). Its
// generation can't tell: a call that runs a generation again (a retry, a replay after a
// crash, a call a configuration change owes after a restart) returns refs while the API
// already has a status for that generation, from an earlier report.
type localRecord struct {
	res *proto.Result
}

type droppedGen struct {
	gen int64
	at  time.Time
	seq uint64 // the store's sequence at the drop (compared with a fetch's Mark)
}

// NewStore returns an empty store.
func NewStore() *Store {
	return &Store{entries: map[string]*Entry{}, dropped: map[string]droppedGen{}, local: map[string]*localRecord{}, crashes: map[string]callCrashes{}}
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
	if cur, ok := s.entries[e.ID()]; ok {
		e.produced = cur.produced
	}
	e = s.withLocalLocked(e)
	s.seq++
	e.seq = s.seq
	s.entries[e.ID()] = e
	delete(s.crashes, e.ID()) // a newer generation starts with none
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
		delete(s.local, id)
		delete(s.crashes, id)
		s.pruneLocked()
		if d, ok := s.dropped[id]; !ok || d.gen <= gen {
			s.seq++
			s.dropped[id] = droppedGen{gen: gen, at: s.now(), seq: s.seq}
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

// MergeProduced records a result the plugin returned for generation gen of effect id, at
// once, whatever generation is held now: its refs and links are merged into the held entry
// (Entry.withProduced) and kept as the effect's local record, so the next call for the
// effect (a newer generation, a replay after a crash, Reconcile) gets them whether or not
// the API has accepted the report, even when the API built the newer generation's document
// before it did (Offer, Replace). When gen is the held generation, it is recorded as
// produced. Like MergeApplied, the merge survives a startup fetch that read the effect before
// it (Replace).
func (s *Store) MergeProduced(id string, gen int64, res *proto.Result) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.entries[id]
	if !ok {
		return nil
	}
	next, err := cur.withProduced(res)
	if err != nil {
		return err
	}
	if next != cur {
		s.seq++
		next.mergeSeq = s.seq
		s.recordLocked(id, res)
	}
	if gen == cur.Generation() {
		if next == cur {
			c := *cur
			next = &c
		}
		next.produced = max(next.produced, gen)
	}
	s.entries[id] = next
	return nil
}

// recordLocked merges the refs and links of res, a result the plugin returned, into effect
// id's local record. The links are those the API keeps (apiLinks): one it drops would never
// appear in its documents, so the record would never be reflected, and every later report
// would send the link again. When the result has links but the API keeps none of them, the
// record keeps no links either. A record left with neither refs nor links is dropped. s.mu
// is held.
func (s *Store) recordLocked(id string, res *proto.Result) {
	next := &proto.Result{Refs: res.GetRefs()}
	links, _ := apiLinks(res)
	for _, l := range links {
		next.Links = append(next.Links, &proto.Link{Rel: l.Rel, Href: l.Href, Title: l.Title})
	}
	var prev *proto.Result
	if rec := s.local[id]; rec != nil {
		prev = rec.res
	}
	merged := overResult(prev, next)
	if len(res.GetLinks()) > 0 {
		merged.Links = next.Links
	}
	if merged.GetRefs() == nil && len(merged.GetLinks()) == 0 {
		delete(s.local, id)
		return
	}
	s.local[id] = &localRecord{res: merged}
}

// withLocalLocked returns e, a document from the API, with the effect's local record merged
// in (e itself when there is none). A document that already has the record's refs and links
// reflects it, and the record is forgotten: the API's document is the record from then on.
// s.mu is held.
func (s *Store) withLocalLocked(e *Entry) *Entry {
	l := s.local[e.ID()]
	if l == nil {
		return e
	}
	if e.reflects(l.res) {
		delete(s.local, e.ID())
		return e
	}
	next, err := e.withProduced(l.res)
	if err != nil {
		return e // ParseEntry decoded the document already: not expected
	}
	return next
}

// WithLocal returns res with effect id's local record under its own (res's refs win key by
// key; its links, when it has some), for a report, and the record it used, to pass to
// Settle if the API refuses the report for good.
func (s *Store) WithLocal(id string, res *proto.Result) (*proto.Result, *localRecord) {
	s.mu.RLock()
	l := s.local[id]
	s.mu.RUnlock()
	if l == nil {
		return res, nil
	}
	return overResult(l.res, res), l
}

// Settle forgets effect id's local record when the API refused a report that carried it for
// good, so later reports aren't refused for it again: l, as WithLocal returned it. A record
// changed since is kept. A report the API accepted settles nothing: the record is kept until
// a document from the API reflects it (withLocalLocked).
func (s *Store) Settle(id string, l *localRecord) {
	if l == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.local[id] == l {
		delete(s.local, id)
	}
}

// overResult is next with prev's refs and links under its own: next's refs win key by key,
// and its links when it has some. A new result unless prev is nil.
func overResult(prev, next *proto.Result) *proto.Result {
	if prev == nil {
		return next
	}
	out := &proto.Result{Status: next.GetStatus(), Message: next.GetMessage(), Links: next.GetLinks(), Refs: next.GetRefs()}
	if len(out.Links) == 0 {
		out.Links = prev.GetLinks()
	}
	if prev.GetRefs() != nil {
		merged := map[string]*structpb.Value{}
		for k, v := range prev.GetRefs().GetFields() {
			merged[k] = v
		}
		for k, v := range next.GetRefs().GetFields() {
			merged[k] = v
		}
		out.Refs = &structpb.Struct{Fields: merged}
	}
	return out
}

// Mark returns the store's sequence, to pass to Replace after the startup fetch.
func (s *Store) Mark() uint64 {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.seq
}

// Replace replaces the held set with the startup fetch, started when the store was at mark.
// The fetch races deliveries (the listener is up, and the API delivers once the agent has
// registered, before the fetch) and the helper's reports (plugins run while their queues are
// held), and, after the runtime is stopped and started again in one process, the store
// still holds the previous run's effects. Entries stored after mark (deliveries that raced
// the fetch), or with a report merged after it (the fetch may have read the effect before
// the API accepted the report), win over fetched ones of a lower or equal generation; only
// a delivery after mark keeps an entry the fetch doesn't have. An effect dropped after mark,
// at the fetched generation or higher, stays dropped: the fetch may have read it before the
// API took the final status. One dropped before mark is held again, and its drop forgotten:
// the API still held it after the drop (the drop followed a 404 that didn't come from the
// API's effect route, a proxy's or an instance's mid-rollout).
func (s *Store) Replace(fetched []*Entry, mark uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := make(map[string]*Entry, len(fetched))
	for _, e := range fetched {
		if s.droppedAtLocked(e.ID(), e.Generation()) {
			if s.dropped[e.ID()].seq > mark {
				continue // dropped after a final status the fetch raced
			}
			delete(s.dropped, e.ID())
		}
		if cur, ok := s.entries[e.ID()]; ok && max(cur.seq, cur.mergeSeq) > mark && cur.Generation() >= e.Generation() {
			next[e.ID()] = cur
			continue
		}
		if prev, held := s.entries[e.ID()]; held {
			e.produced = max(e.produced, prev.produced) // what the plugin has acted on stays known
		}
		e = s.withLocalLocked(e)
		s.seq++
		e.seq = s.seq
		next[e.ID()] = e
	}
	for id, cur := range s.entries {
		if _, ok := next[id]; !ok && cur.seq > mark {
			next[id] = cur
		}
	}
	for id := range s.local {
		if _, ok := next[id]; !ok {
			delete(s.local, id)
		}
	}
	for id, c := range s.crashes {
		if e, ok := next[id]; !ok || e.Generation() != c.gen {
			delete(s.crashes, id)
		}
	}
	s.entries = next
}

// CallCrashed counts a crash of the plugin process during a call for id's generation gen and
// returns the consecutive crashes counted for it. Only the held generation is counted (0
// otherwise).
func (s *Store) CallCrashed(id string, gen int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.entries[id]; !ok || e.Generation() != gen {
		return 0
	}
	c := s.crashes[id]
	if c.gen != gen {
		c = callCrashes{gen: gen}
	}
	c.n++
	s.crashes[id] = c
	return c.n
}

// CallReturned resets the crash count of id's generation gen: a call for it returned.
func (s *Store) CallReturned(id string, gen int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.crashes[id]; ok && c.gen == gen {
		delete(s.crashes, id)
	}
}

// Crashes returns the consecutive crashes counted for id's generation gen.
func (s *Store) Crashes(id string, gen int64) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if c, ok := s.crashes[id]; ok && c.gen == gen {
		return c.n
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
