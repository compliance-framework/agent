package effector

import (
	"testing"

	"github.com/stretchr/testify/assert"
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
