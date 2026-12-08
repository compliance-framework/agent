package effector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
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
	assert.Equal(t, 3, r.Store().Len(), "refused effects stay held, as the API holds them")
}

// TestRuntime_EffectAndRuleKindAreCheckedAgainstTheAction: an effect whose action.effect
// isn't the action's effect, or whose rule.kind isn't one of the action's rule kinds (its
// rule_kinds, or what the plugin declares for the effect), is refused like a target the
// action doesn't allow: delivered (403) or fetched (reported failed, held, never applied) (Y9).
func TestRuntime_EffectAndRuleKindAreCheckedAgainstTheAction(t *testing.T) {
	for name, tc := range map[string]struct {
		ruleKinds []string                // the action's rule_kinds
		manifest  func(m *proto.Manifest) // what the plugin declares
	}{
		"the action's rule_kinds":  {ruleKinds: []string{"state"}},
		"what the plugin declares": {manifest: func(m *proto.Manifest) { m.Capabilities[0].RuleKinds = []string{"state"} }},
	} {
		t.Run(name, func(t *testing.T) {
			otherEffect := func(e map[string]any) map[string]any {
				e["action"].(map[string]any)["effect"] = "page"
				return e
			}
			event := func(e map[string]any) map[string]any {
				e["rule"].(map[string]any)["kind"] = "event"
				return e
			}
			f := &fakeAPI{t: t, signer: newTestSigner(t)}
			f.effects = []map[string]any{
				apiEffect("f-ok", 1, 0, "activated", "active"),
				otherEffect(apiEffect("f-effect", 1, 0, "activated", "active")),
				event(apiEffect("f-kind", 1, 0, "activated", "active")),
			}
			p := &fakePlugin{manifest: tc.manifest}
			rep := &recordingReporter{}
			r, _ := newAPIRuntime(t, p, f, Options{Reporter: rep})
			block, plugins := testPluginConfig()
			act := plugins["slack"].Actions["notify-platform"]
			act.RuleKinds = tc.ruleKinds
			plugins["slack"].Actions["notify-platform"] = act
			cfg, err := BuildConfig(block, plugins, "test", nil)
			require.NoError(t, err)
			require.NoError(t, r.Apply(t.Context(), cfg))
			waitUntil(t, "ready", r.Ready)

			deliver := func(doc map[string]any) DeliveryOutcome {
				raw, err := json.Marshal(doc)
				require.NoError(t, err)
				e, err := ParseEntry(raw)
				require.NoError(t, err)
				return r.Accept(e)
			}
			assert.Equal(t, DeliveryOutcome{http.StatusForbidden, "effect-mismatch"}, deliver(otherEffect(apiEffect("d-effect", 1, 0, "activated", "active"))))
			assert.Equal(t, DeliveryOutcome{http.StatusForbidden, "rule-kind-not-allowed"}, deliver(event(apiEffect("d-kind", 1, 0, "activated", "active"))))
			assert.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, deliver(apiEffect("d-ok", 1, 0, "activated", "active")))
			waitUntil(t, "d-ok applied", func() bool { return countPrefix(p.Calls(), "Apply:d-ok:1") == 1 })

			assert.ElementsMatch(t, []string{
				"f-ok:1:applied:",
				"f-effect:1:failed:effect refused by the agent: effect-mismatch",
				"f-kind:1:failed:effect refused by the agent: rule-kind-not-allowed",
				"d-ok:1:applied:",
			}, rep.Reports())
			calls := p.Calls()
			for _, id := range []string{"f-effect", "f-kind", "d-effect", "d-kind"} {
				assert.Zero(t, countPrefix(calls, "Apply:"+id), "calls = %v", calls)
			}
			_, held := r.Store().Get("f-effect") // f-kind, an event effect, is final once reported failed
			assert.True(t, held, "the refused fetched effect stays held, as the API holds it")
			for _, e := range r.entriesFor(r.registry.Load(), "slack") {
				assert.Contains(t, []string{"f-ok", "d-ok"}, e.ID(), "entriesFor gives the plugin a refused effect")
			}
		})
	}
}

// TestRuntime_CallOnGoneProcessIsNotReported: a call that fails because the plugin process
// died under it (gRPC Unavailable, process exited) is not reported: no failed status, and
// none carrying gRPC's transport text with the plugin's local socket path. The watcher is
// woken (its interval is an hour here) and the restart's replay delivers the effect, so an
// event effect, final once reported failed, isn't lost.
func TestRuntime_CallOnGoneProcessIsNotReported(t *testing.T) {
	l := &fakeLauncher{}
	var calls atomic.Int32
	l.plugin = &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		if calls.Add(1) == 1 {
			l.lastProc().Kill() // the process dies under the call
			return nil, status.Error(codes.Unavailable, `connection error: desc = "transport: error while dialing: dial unix /tmp/plugin3973833201: connect: connection refused"`)
		}
		return &proto.Result{Status: ef.StatusApplied, Message: "posted"}, nil
	}}
	rep := &recordingReporter{}
	r := New(Options{
		Launcher:               l,
		Reporter:               rep,
		RetryBase:              time.Hour, // only the replay can deliver it again in time
		RestartBase:            10 * time.Millisecond,
		CheckInterval:          time.Hour,
		PingTimeout:            50 * time.Millisecond,
		SkipListenerForTests:   true,
		DisableReconcileTimers: true,
	})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	waitUntil(t, "ready", r.Ready)

	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("ev", 7, "occurred", "occurred", "slack-channel:#platform-a")).Status)
	waitUntil(t, "replayed after the restart", func() bool { return countPrefix(rep.Reports(), "ev:7:applied:posted") == 1 })
	assert.Equal(t, []string{"ev:7:applied:posted"}, rep.Reports())
	assert.Equal(t, 2, l.Launches())
}

// crashTestRuntime starts a runtime over l whose watcher only restarts the plugin when a call
// or a delivery finds its process gone (its interval is an hour), reporting to rep.
func crashTestRuntime(t *testing.T, l *fakeLauncher, rep Reporter) *Runtime {
	t.Helper()
	r := New(Options{
		Launcher:               l,
		Reporter:               rep,
		RetryBase:              20 * time.Millisecond,
		RetryMax:               40 * time.Millisecond,
		RestartBase:            10 * time.Millisecond,
		CheckInterval:          time.Hour,
		PingTimeout:            50 * time.Millisecond,
		DrainTimeoutOverride:   50 * time.Millisecond,
		SkipListenerForTests:   true,
		DisableReconcileTimers: true,
	})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	waitUntil(t, "ready", r.Ready)
	return r
}

// reconciledAfter waits for a Reconcile call after the first n calls (a restart's replay
// ends with one, once the effects it queued are done) and returns it.
func reconciledAfter(t *testing.T, p *fakePlugin, n int) string {
	t.Helper()
	var got string
	waitUntil(t, "a Reconcile after the replay", func() bool {
		calls := p.Calls()
		for _, c := range calls[min(n, len(calls)):] {
			if strings.HasPrefix(c, "Reconcile:") {
				got = c
				return true
			}
		}
		return false
	})
	return got
}

// TestRuntime_EffectThatKeepsCrashingThePluginIsReportedFailed: an effect whose Apply kills
// the plugin process every time is delivered again (retry, restart replay) until the process
// has crashed during 3 calls for its generation. Then it is reported failed once, with a
// fixed message, and the plugin isn't called for that generation again: no retry, and a
// restart's replay and Reconcile leave it out. The other effects keep working, and a new
// generation of it is called.
func TestRuntime_EffectThatKeepsCrashingThePluginIsReportedFailed(t *testing.T) {
	l := &fakeLauncher{distinct: true}
	p := &fakePlugin{apply: func(_ context.Context, doc map[string]any) (*proto.Result, error) {
		if doc["id"] == "poison" && doc["generation"] == float64(1) {
			l.lastProc().Kill() // the process dies under the call
			return nil, status.Error(codes.Unavailable, "error reading from server: EOF")
		}
		return &proto.Result{Status: ef.StatusApplied, Message: "posted"}, nil
	}}
	l.plugin = p
	rep := &recordingReporter{}
	r := crashTestRuntime(t, l, rep)

	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("ok", 1, "activated", "active", "slack-channel:#platform-b")).Status)
	waitUntil(t, "ok applied", func() bool { return countPrefix(rep.Reports(), "ok:1:applied") == 1 })
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("poison", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "poison reported failed", func() bool {
		return countPrefix(rep.Reports(), "poison:1:failed:the effector plugin exited during the call 3 times") == 1
	})
	assert.Equal(t, 3, countPrefix(p.Calls(), "Apply:poison:1"))

	// The replay after the third crash, then one after a crash outside any call: each calls
	// ok again, not poison, and reconciles ok alone.
	third := slices.Index(p.Calls(), "Apply:poison:1") // the first; find the third
	for range 2 {
		third += 1 + slices.Index(p.Calls()[third+1:], "Apply:poison:1")
	}
	assert.Equal(t, "Reconcile:1", reconciledAfter(t, p, third))
	n := len(p.Calls())
	l.lastProc().Kill()
	_, _ = r.sup.Client("slack") // finds it gone and wakes the watcher
	assert.Equal(t, "Reconcile:1", reconciledAfter(t, p, n))
	assert.Contains(t, p.Calls()[n:], "Apply:ok:1", "the replay ran")
	assert.Equal(t, 3, countPrefix(p.Calls(), "Apply:poison:1"), "not called again for that generation")
	assert.Equal(t, 1, countPrefix(rep.Reports(), "poison:1:failed"), "reported failed once")

	// Other effects keep working; a new generation is called.
	waitUntil(t, "the plugin back", func() bool { return r.sup.Ready("slack") })
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("ok2", 1, "activated", "active", "slack-channel:#platform-c")).Status)
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("poison", 2, "updated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "ok2 and the new generation applied", func() bool {
		return countPrefix(rep.Reports(), "ok2:1:applied") == 1 && countPrefix(rep.Reports(), "poison:2:applied") == 1
	})
	assert.Zero(t, r.store.Crashes("poison", 1), "the count went with the generation")
}

// TestRuntime_ACallInFlightDuringAnotherEffectsCrashIsCleared: every call in flight when
// the process crashes counts the crash (the agent can't tell which one caused it), but an
// effect with a crash counted runs alone next. A bystander in flight when another effect
// crashed the process is applied on its own call; only the effect that crashes the process
// by itself is reported failed.
func TestRuntime_ACallInFlightDuringAnotherEffectsCrashIsCleared(t *testing.T) {
	l := &fakeLauncher{distinct: true}
	var bystanders atomic.Int32 // bystander calls in flight
	l.plugin = &fakePlugin{apply: func(_ context.Context, doc map[string]any) (*proto.Result, error) {
		proc := l.lastProc()
		if doc["id"] == "poison" {
			// Crash once the bystander's call is in flight, or after a while when it runs alone.
			for deadline := time.Now().Add(100 * time.Millisecond); bystanders.Load() == 0 && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
			proc.Kill()
			return nil, status.Error(codes.Unavailable, "error reading from server: EOF")
		}
		bystanders.Add(1)
		defer bystanders.Add(-1)
		for deadline := time.Now().Add(200 * time.Millisecond); !proc.Exited() && time.Now().Before(deadline); {
			time.Sleep(time.Millisecond)
		}
		if proc.Exited() {
			return nil, status.Error(codes.Unavailable, "error reading from server: EOF")
		}
		return &proto.Result{Status: ef.StatusApplied, Message: "posted"}, nil
	}}
	rep := &recordingReporter{}
	r := crashTestRuntime(t, l, rep)

	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("bystander", 1, "activated", "active", "slack-channel:#platform-b")).Status)
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("poison", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "poison failed and the bystander applied", func() bool {
		// The bystander is applied again by each restart's replay.
		return countPrefix(rep.Reports(), "poison:1:failed") == 1 && countPrefix(rep.Reports(), "bystander:1:applied") > 0
	})
	assert.Zero(t, countPrefix(rep.Reports(), "bystander:1:failed"), "reports = %v", rep.Reports())
	assert.Zero(t, r.store.Crashes("bystander", 1), "its call returned: the count is reset")
}

// TestRuntime_RestartForAConfigChangeIsNotACrash: a call killed by a configuration change's
// restart (its drain timed out) isn't counted against its effect: after more such kills
// than maxCallCrashes, the effect is still delivered again and applied, never reported
// failed.
func TestRuntime_RestartForAConfigChangeIsNotACrash(t *testing.T) {
	l := &fakeLauncher{distinct: true}
	var released atomic.Bool
	started := make(chan struct{}, 8)
	l.plugin = &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		proc := l.lastProc() // the process this call runs on
		started <- struct{}{}
		for !proc.Exited() && !released.Load() {
			time.Sleep(time.Millisecond)
		}
		if proc.Exited() {
			return nil, status.Error(codes.Unavailable, "error reading from server: EOF")
		}
		return &proto.Result{Status: ef.StatusApplied, Message: "posted"}, nil
	}}
	rep := &recordingReporter{}
	r := crashTestRuntime(t, l, rep)
	waitStarted := func() {
		t.Helper()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("the call didn't start")
		}
	}

	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("slow", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	for i := range maxCallCrashes + 1 {
		waitStarted()
		cfg := testConfig(t)
		cfg.Plugins["slack"].Config = map[string]string{"token": fmt.Sprintf("t%d", i+2)}
		require.NoError(t, r.Apply(t.Context(), cfg)) // the drain times out and the restart kills the call
	}
	waitStarted()
	assert.Zero(t, r.store.Crashes("slow", 1), "a kill by the agent isn't a crash")
	released.Store(true)
	waitUntil(t, "slow applied", func() bool { return countPrefix(rep.Reports(), "slow:1:applied") == 1 })
	assert.Zero(t, countPrefix(rep.Reports(), "slow:1:failed"), "reports = %v", rep.Reports())
}

// TestNormalizeResult_UnavailableHidesTransportText: an Unavailable error's text (gRPC's
// transport error, with the local socket path) never reaches a status message.
func TestNormalizeResult_UnavailableHidesTransportText(t *testing.T) {
	err := status.Error(codes.Unavailable, `connection error: desc = "transport: error while dialing: dial unix /tmp/plugin1: connect: connection refused"`)
	res := normalizeResult(t.Context(), nil, err)
	assert.Equal(t, ef.StatusFailed, res.GetStatus())
	assert.Equal(t, "the plugin is unavailable", res.GetMessage())
}

// TestRuntime_WrappedEffectDocumentsAreRefused: an effect document with a top-level
// "effect" member, in any letter case, is refused, delivered (403 target-mismatch) or
// fetched (reported failed and held). Plugins that unwrap an "effect" member through
// encoding/json, which matches field names case-insensitively, would otherwise act on the
// inner target, which the agent never checked.
func TestRuntime_WrappedEffectDocumentsAreRefused(t *testing.T) {
	for _, key := range []string{"effect", "Effect", "EFFECT", "eFfEcT"} {
		t.Run(key, func(t *testing.T) {
			wrap := func(doc map[string]any) map[string]any {
				doc[key] = map[string]any{
					"id": doc["id"], "generation": doc["generation"], "transition": "activated", "state": "active",
					"action": map[string]any{"effector-action": "notify-platform", "effect": "notify"},
					"target": map[string]any{"identity": "slack-channel:#platform-exec", "scheme": "slack-channel", "value": "#platform-exec"},
				}
				return doc
			}
			f := &fakeAPI{t: t, signer: newTestSigner(t)}
			f.effects = []map[string]any{apiEffect("e-ok", 1, 0, "activated", "active"), wrap(apiEffect("e-fetched", 1, 0, "activated", "active"))}
			p := &fakePlugin{}
			rep := &recordingReporter{}
			r, _ := newAPIRuntime(t, p, f, Options{Reporter: rep})
			require.NoError(t, r.Apply(t.Context(), testConfig(t)))
			waitUntil(t, "ready", r.Ready)

			raw, err := json.Marshal(wrap(apiEffect("e-delivered", 1, 0, "activated", "active")))
			require.NoError(t, err)
			e, err := ParseEntry(raw)
			require.NoError(t, err)
			assert.Equal(t, DeliveryOutcome{http.StatusForbidden, "target-mismatch"}, r.Accept(e))

			assert.ElementsMatch(t, []string{
				"e-ok:1:applied:",
				"e-fetched:1:failed:target refused by the agent: target-mismatch",
			}, rep.Reports())
			calls := p.Calls()
			assert.Equal(t, 1, countPrefix(calls, "Apply:e-ok:1"), "calls = %v", calls)
			assert.Equal(t, 0, countPrefix(calls, "Apply:e-fetched"), "calls = %v", calls)
			assert.Equal(t, 0, countPrefix(calls, "Apply:e-delivered"), "calls = %v", calls)
			_, held := r.Store().Get("e-fetched")
			assert.True(t, held, "the refused fetched effect stays held, as the API holds it")
		})
	}
}

// ambiguousDocs are effect documents (ids a1..a6) the agent and a plugin can read two ways:
// an object with two keys equal under case folding, at the top level, inside target and
// deeper. The excluded target is first or lower-case, the allowed one later or upper-case:
// encoding/json checks the allowed one, a map, Python's json or a first-wins parser reads
// the excluded one.
func ambiguousDocs() map[string]string {
	common := `"generation":1,"transition":"activated","state":"active","action":{"rule-action-id":"ra1","effector-action":"notify-platform","effect":"notify"},"trigger":{"source":"evidence","subjects":[]}`
	rule := `"rule":{"id":"r1","name":"Rule","kind":"state"}`
	allowed := `{"identity":"slack-channel:#platform-a","scheme":"slack-channel","value":"#platform-a"}`
	excluded := `{"identity":"slack-channel:#platform-exec","scheme":"slack-channel","value":"#platform-exec"}`
	return map[string]string{
		"top-level case variant": `{"id":"a1",` + common + `,` + rule + `,"target":` + excluded + `,"Target":` + allowed + `}`,
		"top-level duplicate":    `{"id":"a2",` + common + `,` + rule + `,"target":` + excluded + `,"target":` + allowed + `}`,
		"inside target":          `{"id":"a3",` + common + `,` + rule + `,"target":{"identity":"slack-channel:#platform-exec","IDENTITY":"slack-channel:#platform-a"}}`,
		"deeper":                 `{"id":"a4",` + common + `,"rule":{"id":"r1","name":"Rule","kind":"state","Kind":"event"},"target":` + allowed + `}`,
		"in an array":            `{"id":"a5","generation":1,"transition":"activated","state":"active","action":{"rule-action-id":"ra1","effector-action":"notify-platform","effect":"notify"},"trigger":{"source":"evidence","subjects":[{"id":"s1","id":"s2"}]},` + rule + `,"target":` + allowed + `}`,
		"duplicate id":           `{"id":"a6","id":"a6",` + common + `,` + rule + `,"target":` + allowed + `}`,
	}
}

// TestRuntime_AmbiguousKeysAreRefused: a document with two keys equal under case folding in
// an object the agent decodes into a struct, or an exact duplicate key anywhere, is refused: delivered (403 target-mismatch) or fetched
// (reported failed, held), and the plugin is never called for it, also after the failed
// report is merged into it (the merge re-encodes the document, dropping exact duplicates).
func TestRuntime_AmbiguousKeysAreRefused(t *testing.T) {
	docs := ambiguousDocs()
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	for _, raw := range docs {
		f.rawEffects = append(f.rawEffects, json.RawMessage(strings.ReplaceAll(raw, `"id":"a`, `"id":"f`)))
	}
	p := &fakePlugin{}
	rep := &recordingReporter{}
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: rep})
	l := r.opts.Launcher.(*fakeLauncher)
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)

	for name, raw := range docs {
		e, err := ParseEntry([]byte(raw))
		require.NoError(t, err, name)
		assert.Equal(t, DeliveryOutcome{http.StatusForbidden, "target-mismatch"}, r.Accept(e), name)
	}
	var want []string
	for id := 1; id <= len(docs); id++ {
		want = append(want, "f"+strconv.Itoa(id)+":1:failed:target refused by the agent: target-mismatch")
	}
	waitUntil(t, "fetched ones reported", func() bool { return len(rep.Reports()) == len(docs) })
	assert.ElementsMatch(t, want, rep.Reports())
	for id := 1; id <= len(docs); id++ {
		r.store.MergeApplied("f"+strconv.Itoa(id), 1, &proto.Result{Status: ef.StatusFailed}, time.Now()) //nolint:errcheck // as the outbox does
	}
	l.lastProc().Kill() // a crash restart replays what the plugin holds
	waitUntil(t, "restarted", func() bool { return l.Launches() >= 2 && r.sup.Ready("slack") })
	r.Reconcile(t.Context(), "slack", true)
	time.Sleep(50 * time.Millisecond)
	assert.Zero(t, countPrefix(p.Calls(), "Apply:"), "calls = %v", p.Calls())
	for _, e := range r.entriesFor(r.registry.Load(), "slack") {
		t.Errorf("entriesFor gives the plugin %s", e.ID())
	}
}

// TestHasAmbiguousKeys: in an object decoded into a struct, two keys that fold the same are
// ambiguous; in any other object (a map, json.RawMessage, a member the type doesn't have),
// only an exact duplicate is. The same key in different objects or array elements, or keys
// that only look alike, aren't.
func TestHasAmbiguousKeys(t *testing.T) {
	type doc struct {
		A int `json:"a"`
		X struct {
			Y []struct {
				K int `json:"k"`
			} `json:"y"`
			S int `json:"s"`
		} `json:"x"`
		M   map[string]any  `json:"m"`
		Raw json.RawMessage `json:"raw"`
		T   *time.Time      `json:"t"`
	}
	for d, want := range map[string]bool{
		`{"a":1,"x":{"y":[{"k":1},{"k":2}]},"m":{"a":1}}`: false,
		`{"a":1,"A":2}`:                      true,
		`{"a":1,"a":2}`:                      true,
		`{"x":{"y":[1,{"k":1,"\u212a":2}]}}`: true, // the Kelvin sign folds to k
		`{"x":{"y":[{"s":1},{"\u017f":1}]}}`: false,
		`{"x":{"s":1,"\u017f":1}}`:           true, // the long s folds to s
		`{"e":{},"E":[]}`:                    true, // the struct's own keys, known or not
		`{"m":{"k":1,"K":2}}`:                false,
		`{"m":{"k":1,"k":2}}`:                true,
		`{"m":{"deep":[{"a":1,"A":2}]}}`:     false,
		`{"m":{"deep":[{"a":1,"a":2}]}}`:     true,
		`{"raw":{"a":1,"A":2}}`:              false,
		`{"other":{"a":1,"A":2}}`:            false,
		`{"other":{"a":1,"\u0061":2}}`:       true,  // equal once unescaped
		`{"x":[{"s":1,"S":2}]}`:              false, // not the type's shape: not decoded
	} {
		got, err := ambiguousKeys([]byte(d), shapeOf(reflect.TypeFor[doc]()))
		require.NoError(t, err, d)
		assert.Equal(t, want, got, d)
	}
	// The effect document's shape, from effectFields and the SDK's types.
	for d, want := range map[string]bool{
		`{"target":{},"Target":{}}`:                                                                true,
		`{"target":{"identity":"a","IDENTITY":"b"}}`:                                               true,
		`{"action":{"effect":"a","Effect":"b"}}`:                                                   true,
		`{"rule":{"kind":"state","Kind":"event"}}`:                                                 true,
		`{"trigger":{"source":"a","Source":"b"}}`:                                                  true,
		`{"applied":{"status":"ok","STATUS":"failed"}}`:                                            true,
		`{"applied":{"links":[{"href":"a","HREF":"b"}]}}`:                                          true,
		`{"action":{"params":{"Mode":"a","mode":"b"}}}`:                                            false,
		`{"applied":{"refs":{"ts":"1","TS":"2"}}}`:                                                 false,
		`{"applied":{"refs":{"ts":"1","ts":"2"}}}`:                                                 true,
		`{"trigger":{"subjects":[{"document":{"labels":{"Environment":"a","environment":"b"}}}]}}`: false,
		`{"trigger":{"subjects":[{"id":"s1","ID":"s2"}]}}`:                                         false,
		`{"trigger":{"subjects":[{"id":"s1","id":"s2"}]}}`:                                         true,
		`{"exceptions":[{"a":1,"A":2}]}`:                                                           false,
		`{"effect":{"target":{},"Target":{}}}`:                                                     false, // a wrapper: refused as one
		`{"effect":{},"Effect":"x"}`:                                                               true,
	} {
		got, err := hasAmbiguousKeys([]byte(d))
		require.NoError(t, err, d)
		assert.Equal(t, want, got, d)
	}
}

// TestRuntime_CaseVariantLabelsAreData: evidence labels that differ only in case (the API
// stores label names as given) reach an effect's trigger subjects. They are map keys, which
// every parser matches exactly, so the effect is accepted and applied, delivered or
// fetched.
func TestRuntime_CaseVariantLabelsAreData(t *testing.T) {
	var eff sdktypes.Effect
	require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &eff))
	subject, err := json.Marshal(map[string]any{
		"id": "6f1c1b8e-0000-4000-8000-000000000001", "title": "S3 bucket", "status": "failure",
		"labels": map[string]string{"Environment": "prod", "environment": "staging"},
	})
	require.NoError(t, err)
	eff.Trigger.Subjects = []sdktypes.EffectSubject{{ID: "6f1c1b8e-0000-4000-8000-000000000001", Title: "S3 bucket", Document: subject}}
	doc, err := json.Marshal(eff)
	require.NoError(t, err)
	require.Contains(t, string(doc), `"Environment":"prod","environment":"staging"`)

	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.rawEffects = append(f.rawEffects, json.RawMessage(strings.Replace(string(doc), `"id":"e1"`, `"id":"f1"`, 1)))
	p := &fakePlugin{}
	rep := &recordingReporter{}
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: rep})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)

	e, err := ParseEntry(doc)
	require.NoError(t, err)
	assert.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(e))
	waitUntil(t, "both applied", func() bool { return countPrefix(p.Calls(), "Apply:") == 2 })
	var applied []string
	for _, c := range p.Calls() {
		if strings.HasPrefix(c, "Apply:") {
			applied = append(applied, c)
		}
	}
	assert.ElementsMatch(t, []string{"Apply:e1:1", "Apply:f1:1"}, applied)
	for _, r := range rep.Reports() {
		assert.NotContains(t, r, "target-mismatch")
	}
}

// TestParseEntry_WrappedAsEncodingJSONUnwraps: ParseEntry flags a document exactly when
// encoding/json, as the plugins unwrap it, finds an "effect" member: any letter case or a
// JSON escape is a wrapper, a different name isn't.
func TestParseEntry_WrappedAsEncodingJSONUnwraps(t *testing.T) {
	for _, key := range []string{"effect", "Effect", "EFFECT", "eFfEcT", `\u0045ffect`, `\u0065ffect`, "effects", "e_ffect", "e-ffect", "effect ", "effector", "efect"} {
		t.Run(key, func(t *testing.T) {
			raw := []byte(`{"id":"e1","generation":1,"action":{"effector-action":"notify-platform"},"target":{"identity":"slack-channel:#platform-a"},"` +
				key + `":{"target":{"identity":"slack-channel:#platform-exec"}}}`)
			var plugin struct {
				Effect json.RawMessage `json:"effect"`
			}
			require.NoError(t, json.Unmarshal(raw, &plugin))
			e, err := ParseEntry(raw)
			require.NoError(t, err)
			assert.Equal(t, len(plugin.Effect) > 0, e.wrapped, "encoding/json unwraps %q: %v", key, len(plugin.Effect) > 0)
		})
	}
}

// TestParseEntry_OnlyAnEffectObjectIsWrapped: a top-level "effect" member is wrapped only
// when its value is an object, which a plugin could unwrap into an effect; a string, a
// number, a boolean, an array or null isn't, so the API can add such a member later. Two
// "effect" keys equal under case folding stay ambiguous whatever their values (Z3).
func TestParseEntry_OnlyAnEffectObjectIsWrapped(t *testing.T) {
	doc := func(member string) []byte {
		return []byte(`{"id":"e1","generation":1,"transition":"activated","state":"active",` +
			`"rule":{"id":"r1","name":"Rule","kind":"state"},"action":{"rule-action-id":"ra1","effector-action":"notify-platform","effect":"notify"},` +
			`"target":{"identity":"slack-channel:#platform-a","scheme":"slack-channel","value":"#platform-a"},` + member + `}`)
	}
	for value, wrapped := range map[string]bool{
		`"notify"`: false, `42`: false, `true`: false, `null`: false, `[]`: false,
		`{}`: true, ` {"target":{"identity":"slack-channel:#platform-exec"}}`: true,
	} {
		e, err := ParseEntry(doc(`"Effect":` + value))
		require.NoError(t, err, value)
		assert.Equal(t, wrapped, e.wrapped, value)
		assert.False(t, e.ambiguous, value)
	}
	e, err := ParseEntry(doc(`"effect":"notify","Effect":{}`))
	require.NoError(t, err)
	assert.True(t, e.ambiguous)

	r, _ := newTestRuntime(t, &fakePlugin{}, &recordingReporter{})
	e, err = ParseEntry(doc(`"effect":"notify"`))
	require.NoError(t, err)
	assert.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(e))
}

// TestRuntime_RefusedDeliveriesAreHeldNotQueued: a delivery refused for its target (403) or
// its action (410) is still held, without being queued, as the API keeps holding it (a
// configuration change that makes it actionable applies it), and the plugin is never
// called for it.
func TestRuntime_RefusedDeliveriesAreHeldNotQueued(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e-ok", 1, 1, "activated", "active")}
	p := &fakePlugin{}
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: &recordingReporter{}})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)

	excluded := effectDoc("e-excluded", 3, "activated", "active", "slack-channel:#platform-exec")
	unknown := effectDoc("e-unknown", 2, "activated", "active", "slack-channel:#platform-a")
	unknown.Effect.Action.EffectorAction = "removed-action"
	assert.Equal(t, http.StatusForbidden, r.Accept(excluded).Status)
	assert.Equal(t, http.StatusGone, r.Accept(unknown).Status)

	var held []string
	for _, e := range r.Store().Filter(nil) {
		held = append(held, fmt.Sprintf("%s:%d", e.ID(), e.Generation()))
	}
	assert.Equal(t, []string{"e-excluded:3", "e-ok:1", "e-unknown:2"}, held, "the held set is the API's")
	time.Sleep(20 * time.Millisecond)
	calls := p.Calls()
	assert.Zero(t, countPrefix(calls, "Apply:e-excluded"), "calls = %v", calls)
	assert.Zero(t, countPrefix(calls, "Apply:e-unknown"), "calls = %v", calls)
	for _, e := range r.entriesFor(r.registry.Load(), "slack") {
		assert.Equal(t, "e-ok", e.ID(), "a refused effect is never given to the plugin")
	}
}
