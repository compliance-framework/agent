package effector

import (
	"context"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRuntime_AcceptedEffectsAreCalledOnce: an accepted delivery is applied and reported;
// a duplicate or older one is not called again.
func TestRuntime_AcceptedEffectsAreCalledOnce(t *testing.T) {
	p := &fakePlugin{}
	rep := &recordingReporter{}
	r, _ := newTestRuntime(t, p, rep)
	require.Equal(t, 202, r.Accept(effectDoc("e1", 2, "activated", "active", "slack-channel:#platform-a")).Status)
	require.Equal(t, 202, r.Accept(effectDoc("e1", 2, "activated", "active", "slack-channel:#platform-a")).Status)
	require.Equal(t, 409, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "report", func() bool { return len(rep.Reports()) == 1 })
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, []string{"e1:2:applied:"}, rep.Reports())
	assert.Equal(t, 1, countPrefix(p.Calls(), "Apply:e1"), "calls = %v", p.Calls())
}

func TestRuntime_TransitionsMapToApplyOrClear(t *testing.T) {
	p := &fakePlugin{}
	rep := &recordingReporter{}
	r, _ := newTestRuntime(t, p, rep)
	for i, tr := range []struct{ transition, state string }{
		{"activated", "active"}, {"updated", "active"}, {"repeated", "active"}, {"finished", "finished"},
		{"redelivered", "active"}, {"cleared", "inactive"}, {"disabled", "inactive"}, {"removed", "inactive"},
	} {
		r.Accept(effectDoc("t-"+tr.transition, int64(i+1), tr.transition, tr.state, "slack-channel:#platform-a"))
	}
	waitUntil(t, "all reports", func() bool { return len(rep.Reports()) == 8 })
	calls := p.Calls()
	for _, want := range []string{"Apply:t-activated", "Apply:t-updated", "Apply:t-repeated", "Apply:t-finished", "Apply:t-redelivered", "Clear:t-cleared", "Clear:t-disabled", "Clear:t-removed"} {
		assert.Equal(t, 1, countPrefix(calls, want+":"), "%s in %v", want, calls)
	}
}

func TestRuntime_TimeoutIsFailedAndRetried(t *testing.T) {
	p := &fakePlugin{}
	var calls int
	p.apply = func(ctx context.Context, _ map[string]any) (*proto.Result, error) {
		calls++ // calls for one effect never overlap
		if calls == 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return &proto.Result{Status: ef.StatusApplied}, nil
	}
	rep := &recordingReporter{}
	cfg := testConfig(t)
	cfg.Plugins["slack"].ApplyTimeout = 30 * time.Millisecond
	r, _ := newTestRuntimeWith(t, p, rep, cfg)
	r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a"))
	waitUntil(t, "retry succeeded", func() bool { return len(rep.Reports()) == 2 })
	assert.Equal(t, []string{"e1:1:failed:timeout", "e1:1:applied:"}, rep.Reports())
}

func TestRuntime_EventEffectsAreNotRetried(t *testing.T) {
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		return &proto.Result{Status: ef.StatusFailed, Message: "nope"}, nil
	}}
	rep := &recordingReporter{}
	r, _ := newTestRuntime(t, p, rep)
	r.Accept(effectDoc("ev", 1, "occurred", "occurred", "slack-channel:#platform-a"))
	waitUntil(t, "report", func() bool { return len(rep.Reports()) == 1 })
	time.Sleep(80 * time.Millisecond)
	assert.Equal(t, []string{"ev:1:failed:nope"}, rep.Reports(), "an event effect is not retried")
}

func TestRuntime_InvalidResultsAreFailed(t *testing.T) {
	results := []*proto.Result{nil, {Status: "done"}}
	p := &fakePlugin{}
	p.apply = func(_ context.Context, doc map[string]any) (*proto.Result, error) {
		return results[int(doc["generation"].(float64))-1], nil
	}
	rep := &recordingReporter{}
	r, _ := newTestRuntime(t, p, rep)
	r.Accept(effectDoc("ev1", 1, "occurred", "occurred", "slack-channel:#platform-a"))
	r.Accept(effectDoc("ev2", 2, "occurred", "occurred", "slack-channel:#platform-a"))
	waitUntil(t, "reports", func() bool { return len(rep.Reports()) == 2 })
	assert.ElementsMatch(t, []string{"ev1:1:failed:the plugin returned no result", `ev2:2:failed:the plugin returned an unknown status "done"`}, rep.Reports())
}

// TestRuntime_EffectRequestOnClear: EffectRequest.on_clear carries the action's on_clear,
// else the capability's default.
func TestRuntime_EffectRequestOnClear(t *testing.T) {
	p := &fakePlugin{}
	r, _ := newTestRuntime(t, p, nil)
	r.Accept(effectDoc("e1", 1, "cleared", "inactive", "slack-channel:#platform-a"))
	waitUntil(t, "clear", func() bool { return len(p.OnClears()) == 1 })
	assert.Equal(t, "resolve", p.OnClears()[0], "the capability default")

	cfg := testConfig(t)
	cfg.Plugins["slack"].Actions["notify-platform"].OnClear = "none"
	p2 := &fakePlugin{}
	r2, _ := newTestRuntimeWith(t, p2, nil, cfg)
	r2.Accept(effectDoc("e1", 1, "cleared", "inactive", "slack-channel:#platform-a"))
	waitUntil(t, "clear", func() bool { return len(p2.OnClears()) == 1 })
	assert.Equal(t, "none", p2.OnClears()[0], "the action's")
}

// TestRuntime_StartupAppliesWhatIsBehind: after the startup fetch, only effects the API has
// no status for at their current generation are applied or cleared, before /readyz.
func TestRuntime_StartupAppliesWhatIsBehind(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{
		apiEffect("e-behind", 2, 1, "updated", "active"),
		apiEffect("e-current", 1, 1, "activated", "active"),
		apiEffect("e-cleared", 3, 2, "cleared", "inactive"),
	}
	p := &fakePlugin{}
	rep := &recordingReporter{}
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: rep})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	assert.ElementsMatch(t, []string{"e-behind:2:applied:", "e-cleared:3:applied:"}, rep.Reports())
	calls := p.Calls()
	assert.Equal(t, 0, countPrefix(calls, "Apply:e-current"), "calls = %v", calls)
	assert.Equal(t, 1, countPrefix(calls, "Apply:e-behind:2"), "calls = %v", calls)
	assert.Equal(t, 1, countPrefix(calls, "Clear:e-cleared:3"), "calls = %v", calls)
}

// TestRuntime_FetchedEffectsAreTargetChecked: fetched effects get the same target checks as
// deliveries. One outside the action's targets, or whose target.value differs from its
// identity, is reported failed without calling the plugin, and stays held.
func TestRuntime_FetchedEffectsAreTargetChecked(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	excluded := apiEffect("e-excluded", 1, 0, "activated", "active")
	excluded["target"] = map[string]any{"identity": "slack-channel:#platform-exec", "scheme": "slack-channel", "value": "#platform-exec"}
	mismatch := apiEffect("e-mismatch", 1, 0, "activated", "active")
	mismatch["target"] = map[string]any{"identity": "slack-channel:#platform-a", "scheme": "slack-channel", "value": "#platform-exec"}
	f.effects = []map[string]any{apiEffect("e-ok", 1, 0, "activated", "active"), excluded, mismatch}
	p := &fakePlugin{}
	rep := &recordingReporter{}
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: rep})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	assert.ElementsMatch(t, []string{
		"e-ok:1:applied:",
		"e-excluded:1:failed:target refused by the agent: target-not-allowed",
		"e-mismatch:1:failed:target refused by the agent: target-mismatch",
	}, rep.Reports())
	calls := p.Calls()
	assert.Equal(t, 1, countPrefix(calls, "Apply:e-ok:1"), "calls = %v", calls)
	assert.Equal(t, 0, countPrefix(calls, "Apply:e-excluded"), "calls = %v", calls)
	assert.Equal(t, 0, countPrefix(calls, "Apply:e-mismatch"), "calls = %v", calls)
	assert.Equal(t, 3, r.Store().Len(), "refused effects stay held, so the held digest matches the API's")
}
