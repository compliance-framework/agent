package effector

import (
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

func TestStore_ReplaceKeepsRacingDeliveriesAndDigest(t *testing.T) {
	s := NewStore()
	s.Offer(effectDoc("a", 1, "activated", "active", "x:y"))
	s.Offer(effectDoc("gone", 1, "activated", "active", "x:y"))
	mark := s.Mark()
	s.Offer(effectDoc("b", 5, "activated", "active", "x:y")) // delivered during the fetch
	changed := s.Replace([]*Entry{
		effectDoc("a", 2, "updated", "active", "x:y"),
		effectDoc("b", 4, "activated", "active", "x:y"),
		effectDoc("c", 1, "activated", "active", "x:y"),
	}, mark)
	assert.Equal(t, int64(2), s.Generation("a"))
	assert.Equal(t, int64(5), s.Generation("b"), "the racing delivery wins")
	assert.Equal(t, int64(1), s.Generation("c"))
	_, ok := s.Get("gone")
	assert.False(t, ok, "an effect missing from the fetch is dropped")
	var ids []string
	for _, e := range changed {
		ids = append(ids, e.ID())
	}
	assert.Equal(t, []string{"a", "c"}, ids)

	want := HeldDigest(func(yield func(string, int64)) {
		yield("a", 2)
		yield("b", 5)
		yield("c", 1)
	})
	assert.Equal(t, want, s.HeldDigest())
	// Pinned vector: sha256("a 2\nb 5\nc 1\n"). The API's comparison must produce the same.
	assert.Equal(t, "sha256:7b423cd736ec8fb0c21dd1f16d577b85986648ed3df0d7b785543dca39ab5945", want)
	assert.Equal(t, "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", NewStore().HeldDigest(), "empty set")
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

// TestStore_ReportMergedDuringAFetchSurvivesReplace: a report the API accepted after a full
// fetch started (the fetch read the effect before the API stored the report) is kept over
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

	// A later fetch (marked after the merge) replaces it as usual.
	mark = s.Mark()
	s.Replace([]*Entry{effectDoc("a", 2, "updated", "active", "x:y")}, mark)
	assert.Equal(t, int64(2), s.Generation("a"))
}
