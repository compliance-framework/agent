package effector

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStore_OfferKeepsTheNewestGeneration(t *testing.T) {
	s := NewStore()
	assert.Equal(t, OfferStored, s.Offer(effectDoc("a", 2, "activated", "active", "x:y")))
	assert.Equal(t, OfferDuplicate, s.Offer(effectDoc("a", 2, "activated", "active", "x:y")))
	assert.Equal(t, OfferStale, s.Offer(effectDoc("a", 1, "activated", "active", "x:y")))
	assert.Equal(t, OfferStored, s.Offer(effectDoc("a", 3, "updated", "active", "x:y")))
	assert.Equal(t, OfferStored, s.Offer(effectDoc("b", 1, "activated", "active", "x:y")))

	assert.Equal(t, int64(3), s.Generation("a"))
	assert.Equal(t, int64(0), s.Generation("missing"))
	e, ok := s.Get("a")
	assert.True(t, ok)
	assert.Equal(t, "updated", e.Effect.Transition)
	assert.Equal(t, 2, s.Len())

	var ids []string
	for _, e := range s.Filter(func(e *Entry) bool { return e.Generation() < 3 }) {
		ids = append(ids, e.ID())
	}
	assert.Equal(t, []string{"b"}, ids)
	assert.Len(t, s.Filter(nil), 2)
}

// TestStore_CrashCountsAreBounded: a crash count is kept only for an effect's held
// generation: a call that returns resets it, and it goes when a newer generation is stored,
// the effect is dropped, or a fetch replaces it with another generation or without it.
func TestStore_CrashCountsAreBounded(t *testing.T) {
	s := NewStore()
	s.Offer(effectDoc("a", 1, "activated", "active", "x:y"))
	assert.Zero(t, s.CallCrashed("a", 2), "not the held generation")
	assert.Zero(t, s.CallCrashed("b", 1), "not held")
	assert.Equal(t, 1, s.CallCrashed("a", 1))
	assert.Equal(t, 2, s.CallCrashed("a", 1))
	s.CallReturned("a", 1)
	assert.Zero(t, s.Crashes("a", 1), "a call that returns resets it")
	s.CallCrashed("a", 1)
	s.Offer(effectDoc("a", 2, "updated", "active", "x:y"))
	assert.Zero(t, s.Crashes("a", 1))
	s.CallCrashed("a", 2)
	s.Remove("a", 2)
	s.Offer(effectDoc("c", 1, "activated", "active", "x:y"))
	s.Offer(effectDoc("d", 1, "activated", "active", "x:y"))
	s.CallCrashed("c", 1)
	s.CallCrashed("d", 1)
	s.Replace([]*Entry{effectDoc("c", 2, "updated", "active", "x:y")}, s.Mark())
	assert.Empty(t, s.crashes, "dropped, replaced by another generation, or no longer fetched")
}

func TestStore_ReplaceKeepsRacingDeliveries(t *testing.T) {
	s := NewStore()
	s.Offer(effectDoc("a", 1, "activated", "active", "x:y"))
	s.Offer(effectDoc("gone", 1, "activated", "active", "x:y"))
	mark := s.Mark()
	s.Offer(effectDoc("b", 5, "activated", "active", "x:y")) // delivered during the fetch
	s.Replace([]*Entry{
		effectDoc("a", 2, "updated", "active", "x:y"),
		effectDoc("b", 4, "activated", "active", "x:y"),
		effectDoc("c", 1, "activated", "active", "x:y"),
	}, mark)
	assert.Equal(t, int64(2), s.Generation("a"))
	assert.Equal(t, int64(5), s.Generation("b"), "the racing delivery wins")
	assert.Equal(t, int64(1), s.Generation("c"))
	_, ok := s.Get("gone")
	assert.False(t, ok, "an effect missing from the fetch is dropped")
	assert.Equal(t, 3, s.Len())
}

func TestEntry_Method(t *testing.T) {
	for _, tc := range []struct{ transition, state, want string }{
		{"activated", "active", MethodApply}, {"updated", "active", MethodApply}, {"repeated", "active", MethodApply},
		{"finished", "finished", MethodApply}, {"redelivered", "active", MethodApply}, {"occurred", "occurred", MethodApply},
		{"cleared", "inactive", MethodClear}, {"disabled", "inactive", MethodClear}, {"removed", "inactive", MethodClear},
		{"redelivered", "inactive", MethodClear},
	} {
		assert.Equal(t, tc.want, effectDoc("e", 1, tc.transition, tc.state, "x:y").Method(), "%s/%s", tc.transition, tc.state)
	}
	assert.True(t, effectDoc("e", 1, "occurred", "occurred", "x:y").IsEvent())
	assert.False(t, effectDoc("e", 1, "activated", "active", "x:y").IsEvent())
	_, err := ParseEntry([]byte(`{"id":"e","action":{}}`))
	assert.ErrorContains(t, err, "no action.effector-action")
}

// TestStore_ReportMergedDuringAFetchSurvivesReplace: a report the API accepted after the
// startup fetch started (the fetch read the effect before the API stored the report) is kept over
// the fetched copy of the same generation. It doesn't keep an effect the fetch no longer
// has: only a delivery after the mark does.
func TestStore_ReportMergedDuringAFetchSurvivesReplace(t *testing.T) {
	s := NewStore()
	s.Offer(effectDoc("a", 1, "activated", "active", "x:y"))
	s.Offer(effectDoc("gone", 1, "activated", "active", "x:y"))
	mark := s.Mark()
	applied := &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"ts": "2.2"})}
	require.NoError(t, s.MergeApplied("a", 1, applied, time.Now()))
	require.NoError(t, s.MergeApplied("gone", 1, applied, time.Now()))
	s.Replace([]*Entry{effectDoc("a", 1, "activated", "active", "x:y")}, mark)

	held, ok := s.Get("a")
	require.True(t, ok)
	a := appliedOf(t, held)
	assert.Equal(t, "applied", a["status"], "the merged report survives the fetch")
	assert.Equal(t, map[string]any{"ts": "2.2"}, a["refs"])
	_, ok = s.Get("gone")
	assert.False(t, ok, "a merged report doesn't keep an effect the fetch no longer has")

	// A later fetch (the next startup's, marked after the merge) replaces it as usual.
	mark = s.Mark()
	s.Replace([]*Entry{effectDoc("a", 2, "updated", "active", "x:y")}, mark)
	assert.Equal(t, int64(2), s.Generation("a"))
}

// subjectsEffect is an effect document of about size bytes, most of it in its trigger's
// subject documents, as the API sends a rule with large subjects.
func subjectsEffect(t testing.TB, id string, size int) []byte {
	t.Helper()
	e := apiEffect(id, 1, 0, "activated", "active")
	var subjects []any
	for i := 0; i*5000 < size; i++ {
		subjects = append(subjects, map[string]any{"id": fmt.Sprintf("s%d", i), "title": "subject",
			"document": map[string]any{"blob": strings.Repeat("x", 4800)}})
	}
	e["trigger"] = map[string]any{"source": "evidence", "subjects": subjects, "event": map[string]any{"type": "t", "document": map[string]any{"blob": "y"}}}
	e["exceptions"] = []any{map[string]any{"kind": "risk", "ref": "r1"}}
	raw, err := json.Marshal(e)
	require.NoError(t, err)
	return raw
}

// TestStore_HeldEffectsKeepTheirDocumentOnce: an entry keeps the document as the API sent
// it and parses only what the agent reads, not the trigger's subjects and their documents,
// so the store holds about one copy of every document: 2.16 copies before (Z5).
func TestStore_HeldEffectsKeepTheirDocumentOnce(t *testing.T) {
	raw := subjectsEffect(t, "e0", 30000)
	e, err := ParseEntry(raw)
	require.NoError(t, err)
	assert.Equal(t, raw, []byte(e.Doc))
	assert.Equal(t, "evidence", e.Effect.Trigger.Source)
	assert.Nil(t, e.Effect.Trigger.Subjects)
	assert.Nil(t, e.Effect.Trigger.Event)
	assert.Nil(t, e.Effect.Exceptions)
	assert.Equal(t, "notify-platform", e.Action())
	assert.Equal(t, "slack-channel:#platform-a", e.Effect.Target.Identity)

	const n, size = 300, 30000
	docs := make([][]byte, n)
	total := 0
	for i := range docs {
		docs[i] = subjectsEffect(t, fmt.Sprintf("e%d", i), size)
		total += len(docs[i])
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	s := NewStore()
	for _, doc := range docs {
		e, err := ParseEntry(doc)
		require.NoError(t, err)
		s.Offer(e)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	held := float64(after.HeapAlloc) - float64(before.HeapAlloc)
	t.Logf("%d documents, %.1f MiB: the store holds %.1f MiB (%.2fx)", n, float64(total)/(1<<20), held/(1<<20), held/float64(total))
	assert.Less(t, held/float64(total), 1.4, "the store holds more than one copy of the documents")
	runtime.KeepAlive(docs)
	runtime.KeepAlive(s)
}
