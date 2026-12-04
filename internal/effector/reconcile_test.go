package effector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRuntime_StartupAndReconcileOutcomes: startup ends with a Reconcile of every held
// effect, and the outcomes a plugin returns are reported.
func TestRuntime_StartupAndReconcileOutcomes(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e1", 1, 1, "activated", "active"), apiEffect("e2", 2, 1, "updated", "active")}
	p := &fakePlugin{}
	rep := &recordingReporter{}
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: rep, SkipListenerForTests: true})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	calls := p.Calls()
	assert.Equal(t, "Reconcile:2", calls[len(calls)-1], "calls = %v", calls)

	p.mu.Lock()
	p.reconcile = func(*proto.ReconcileRequest) *proto.ReconcileResponse {
		return &proto.ReconcileResponse{Outcomes: []*proto.ReconcileOutcome{
			{EffectId: "e1", Result: &proto.Result{Status: ef.StatusDismissed, Message: "closed by hand"}},
			{EffectId: "unknown", Result: &proto.Result{Status: ef.StatusApplied}},
			{EffectId: "e2"}, // no result: nothing to report
		}}
	}
	p.mu.Unlock()
	r.Reconcile(t.Context(), "slack", true)
	waitUntil(t, "outcome reported", func() bool { return countPrefix(rep.Reports(), "e1:1:dismissed:closed by hand") == 1 })
	assert.Equal(t, 0, countPrefix(rep.Reports(), "unknown"))
}

// TestRuntime_RestartReplaysAndReconciles: after a crash, the plugin is restarted, every
// held effect is replayed with its merged applied block, then the plugin is reconciled.
func TestRuntime_RestartReplaysAndReconciles(t *testing.T) {
	var mu sync.Mutex
	var docs []map[string]any
	p := &fakePlugin{apply: func(_ context.Context, doc map[string]any) (*proto.Result, error) {
		mu.Lock()
		docs = append(docs, doc)
		mu.Unlock()
		return &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"ts": "1.1"})}, nil
	}}
	rep := &recordingReporter{}
	r, l := newTestRuntime(t, p, rep)
	r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a"))
	waitUntil(t, "first apply merged", func() bool { held, _ := r.Store().Get("e1"); return held.AppliedGeneration() == 1 })

	l.lastProc().Kill() // crash
	waitUntil(t, "replay", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 2 })
	waitUntil(t, "reconcile after replay", func() bool { c := p.Calls(); return c[len(c)-1] == "Reconcile:1" })
	assert.Equal(t, 2, l.Launches())
	assert.Equal(t, 2, countPrefix(p.Calls(), "Configure"), "configured once per process")
	mu.Lock()
	replayed := docs[1]["applied"].(map[string]any)["refs"].(map[string]any)
	mu.Unlock()
	assert.Equal(t, "1.1", replayed["ts"], "the replay carries the refs the API accepted")
}

// TestRuntime_RestartFailureKeepsSupervising: when both the new and the previous
// configuration fail to start, the plugin stays supervised and comes back (with its
// previous configuration) once it can start, replaying its effects.
func TestRuntime_RestartFailureKeepsSupervising(t *testing.T) {
	p := &fakePlugin{}
	r, l := newTestRuntime(t, p, &recordingReporter{})
	r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a"))
	waitUntil(t, "applied", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 1 })

	block, plugins := testPluginConfig()
	plugins["slack"].Config = map[string]string{"token": "rotated"}
	next, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	l.FailNext(2)
	require.Error(t, r.Apply(t.Context(), next), "a failed restart is reported")
	waitUntil(t, "supervised back up", func() bool { return r.sup.Ready("slack") })
	waitUntil(t, "replayed", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 2 })
}

func TestRuntime_ConfigChanges(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e1", 1, 1, "activated", "active")}
	p := &fakePlugin{}
	r, _ := newAPIRuntime(t, p, f, Options{SkipListenerForTests: true})
	l := r.opts.Launcher.(*fakeLauncher)
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	// Registrations are coalesced (one worker sends the latest body), so the test checks
	// that one happened after each change, and what the API was left with, not a count.
	registrations := func() int { f.mu.Lock(); defer f.mu.Unlock(); return f.registered }
	registeredPlugins := func() []string {
		f.mu.Lock()
		defer f.mu.Unlock()
		plugins, _ := f.registration["plugins"].([]any)
		names := []string{}
		for _, p := range plugins {
			names = append(names, p.(map[string]any)["name"].(string))
		}
		return names
	}

	// Unchanged: nothing happens.
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	assert.Equal(t, 1, l.Launches())
	assert.Equal(t, 1, registrations())

	// Timeouts and concurrency only: applied without touching the plugin.
	tuned := testConfig(t)
	tuned.Plugins["slack"].MaxConcurrency = 1
	require.NoError(t, r.Apply(t.Context(), tuned))
	assert.Equal(t, 1, l.Launches())
	assert.Equal(t, 1, countPrefix(p.Calls(), "ValidateAction"))

	// Actions only: ValidateAction again, no restart, registry narrowed, re-registered.
	block, plugins := testPluginConfig()
	act := plugins["slack"].Actions["notify-platform"]
	act.Targets.Exclude = append(act.Targets.Exclude, "slack-channel:#platform-a")
	plugins["slack"].Actions["notify-platform"] = act
	narrowed, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	before := registrations()
	require.NoError(t, r.Apply(t.Context(), narrowed))
	assert.Equal(t, 1, l.Launches())
	assert.Equal(t, 2, countPrefix(p.Calls(), "ValidateAction:notify-platform"))
	assert.Equal(t, http.StatusForbidden, r.Accept(effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "re-registration", func() bool { return registrations() > before })
	_, ok := r.Store().Get("e1")
	assert.True(t, ok, "effects in memory are kept through a config change")

	// Plugin config: drain and restart, Configure again, then reconcile.
	plugins["slack"].Config = map[string]string{"token": "rotated"}
	restarted, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	before = registrations()
	require.NoError(t, r.Apply(t.Context(), restarted))
	assert.Equal(t, 2, l.Launches())
	assert.Equal(t, 2, countPrefix(p.Calls(), "Configure"))
	waitUntil(t, "re-registration and reconcile", func() bool {
		c := p.Calls()
		return registrations() > before && c[len(c)-1] == "Reconcile:0" // e1's target is excluded now
	})

	// Invalid new actions: rejected, the previous actions stay.
	p.mu.Lock()
	p.validate = []string{"bad template"}
	p.mu.Unlock()
	act.Config = map[string]any{"template": "broken"}
	plugins["slack"].Actions["notify-platform"] = act
	broken, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	assert.ErrorContains(t, r.Apply(t.Context(), broken), "bad template")
	p.mu.Lock()
	p.validate = nil
	p.mu.Unlock()
	assert.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e3", 1, "activated", "active", "slack-channel:#platform-b")).Status,
		"the previous actions stay after a rejected change")

	// Plugin removed: stopped, its actions are gone (410).
	before = registrations()
	require.NoError(t, r.Apply(t.Context(), &Config{Listen: restarted.Listen, PublicURL: restarted.PublicURL, Version: "test", StaleAfter: restarted.StaleAfter, Plugins: map[string]*PluginSpec{}}))
	assert.Equal(t, http.StatusGone, r.Accept(effectDoc("e4", 1, "activated", "active", "slack-channel:#platform-b")).Status)
	assert.True(t, l.lastProc().Exited(), "the removed plugin is stopped")

	// Plugin added back: started without a restart of the runtime. The removal and the
	// add-back may be registered together; either way the API ends with the plugin.
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	assert.True(t, r.sup.Ready("slack"))
	waitUntil(t, "the plugin registered again", func() bool {
		return registrations() > before && slices.Equal(registeredPlugins(), []string{"slack"})
	})
}

// TestRuntime_NarrowedTargetsAreNotActedOn: after a config change that excludes a held
// effect's target, that effect stays held (the held digest is unchanged) but is left out of
// Reconcile, restart replay and ListEffects, and a queued call for it is reported failed
// without calling the plugin.
func TestRuntime_NarrowedTargetsAreNotActedOn(t *testing.T) {
	var mu sync.Mutex
	var reconciled [][]string
	p := &fakePlugin{reconcile: func(req *proto.ReconcileRequest) *proto.ReconcileResponse {
		var ids []string
		for _, er := range req.GetEffects() {
			ids = append(ids, effectID(t, er))
		}
		mu.Lock()
		reconciled = append(reconciled, ids)
		mu.Unlock()
		return &proto.ReconcileResponse{}
	}}
	rep := &recordingReporter{}
	r, l := newTestRuntime(t, p, rep)
	r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a"))
	r.Accept(effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-b"))
	waitUntil(t, "applied", func() bool { return len(rep.Reports()) == 2 })
	digest := r.Store().HeldDigest()
	mu.Lock()
	reconciled = nil // the startup reconcile
	mu.Unlock()

	block, plugins := testPluginConfig()
	act := plugins["slack"].Actions["notify-platform"]
	act.Targets.Exclude = append(act.Targets.Exclude, "slack-channel:#platform-a")
	plugins["slack"].Actions["notify-platform"] = act
	narrowed, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	require.NoError(t, r.Apply(t.Context(), narrowed))
	lastReconcile := func() []string {
		mu.Lock()
		defer mu.Unlock()
		if len(reconciled) == 0 {
			return nil
		}
		return reconciled[len(reconciled)-1]
	}
	reconciles := func() int { mu.Lock(); defer mu.Unlock(); return len(reconciled) }
	waitUntil(t, "reconcile after the change", func() bool { return reconciles() == 1 })
	assert.Equal(t, []string{"e2"}, lastReconcile())
	assert.Equal(t, digest, r.Store().HeldDigest(), "the excluded effect stays held")

	list, err := r.helperFor("slack").ListEffects(t.Context(), &proto.ListEffectsRequest{})
	require.NoError(t, err)
	require.Len(t, list.GetEffects(), 1)
	assert.Equal(t, "e2", effectID(t, list.GetEffects()[0]))

	l.lastProc().Kill() // crash: the restart replays and reconciles only e2
	waitUntil(t, "replay and reconcile", func() bool { return reconciles() == 2 })
	assert.Equal(t, []string{"e2"}, lastReconcile())
	assert.Equal(t, 2, countPrefix(p.Calls(), "Apply:e2:1"), "calls = %v", p.Calls())
	assert.Equal(t, 1, countPrefix(p.Calls(), "Apply:e1:1"), "calls = %v", p.Calls())

	// A call queued for it anyway (a retry, say) is reported failed, not made.
	rt := r.plugin("slack")
	rt.q.Enqueue(Task{EffectID: "e1", Generation: 1})
	waitUntil(t, "refused", func() bool {
		return countPrefix(rep.Reports(), "e1:1:failed:target refused by the agent: target-not-allowed") == 1
	})
	assert.Equal(t, 1, countPrefix(p.Calls(), "Apply:e1:1"))
}

// effectID is the id in an EffectRequest's effect document.
func effectID(t *testing.T, er *proto.EffectRequest) string {
	t.Helper()
	var doc struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(er.GetEffectDocument(), &doc))
	return doc.ID
}

// TestRuntime_ReconcileIntervalChange: the reconcile timer runs every reconcile_interval
// and a changed interval resets it.
func TestRuntime_ReconcileIntervalChange(t *testing.T) {
	p := &fakePlugin{}
	r := New(Options{Launcher: &fakeLauncher{plugin: p}, Reporter: &recordingReporter{}, SkipListenerForTests: true})
	cfg := testConfig(t)
	cfg.Plugins["slack"].ReconcileInterval = time.Hour
	require.NoError(t, r.Apply(t.Context(), cfg))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	waitUntil(t, "ready", r.Ready)
	assert.Equal(t, 1, countPrefix(p.Calls(), "Reconcile"), "only the startup reconcile")

	faster := testConfig(t)
	faster.Plugins["slack"].ReconcileInterval = 20 * time.Millisecond
	require.NoError(t, r.Apply(t.Context(), faster))
	waitUntil(t, "timer reconciles", func() bool { return countPrefix(p.Calls(), "Reconcile") >= 3 })
}

// TestRuntime_ReconcileTimerEndsWithItsRun: a plugin's reconcile timer is background work
// on its own run's ctx. Apply/Shutdown cycles with the default interval don't race the next
// Apply's ctx (-race), no timer outlives Shutdown, and removing a plugin stops its timer (Y6).
func TestRuntime_ReconcileTimerEndsWithItsRun(t *testing.T) {
	timers := func() int {
		buf := make([]byte, 1<<20)
		for {
			n := runtime.Stack(buf, true)
			if n < len(buf) {
				return strings.Count(string(buf[:n]), ").reconcileTimer(")
			}
			buf = make([]byte, 2*len(buf))
		}
	}
	base := timers()
	r := New(Options{Launcher: &fakeLauncher{plugin: &fakePlugin{}}, Reporter: &recordingReporter{}, SkipListenerForTests: true})
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	for range 50 {
		require.NoError(t, r.Apply(t.Context(), testConfig(t)))
		waitUntil(t, "ready", r.Ready)
		assert.Equal(t, base+1, timers())
		r.Shutdown(context.Background())
		require.Equal(t, base, timers(), "a reconcile timer outlived Shutdown")
	}

	require.NoError(t, r.Apply(t.Context(), y8Config(t, true, nil)))
	waitUntil(t, "ready", r.Ready)
	assert.Equal(t, base+2, timers())
	require.NoError(t, r.Apply(t.Context(), y8Config(t, true, func(plugins map[string]*agentconfig.Plugin) { delete(plugins, "other") })))
	waitUntil(t, "the removed plugin's timer stopped", func() bool { return timers() == base+1 })
}

// TestRuntime_InvalidRuleParamsAreNotReconciled: a held effect whose rule params don't
// match the schema is left out of Reconcile.
func TestRuntime_InvalidRuleParamsAreNotReconciled(t *testing.T) {
	p := &fakePlugin{paramsSchema: []byte(testParamsSchema)}
	r, _ := newTestRuntimeWith(t, p, &recordingReporter{}, paramsConfig(t, nil))
	require.Equal(t, 202, r.Accept(withRuleParams(effectDoc("bad", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{"limit": 99})).Status)
	require.Equal(t, 202, r.Accept(withRuleParams(effectDoc("good", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{"limit": 2})).Status)
	var reconciled []*proto.EffectRequest
	p.mu.Lock()
	p.reconcile = func(req *proto.ReconcileRequest) *proto.ReconcileResponse {
		reconciled = req.GetEffects()
		return &proto.ReconcileResponse{}
	}
	p.mu.Unlock()
	waitUntil(t, "applied", func() bool { return countPrefix(p.Calls(), "Apply:good") == 1 })
	r.Reconcile(t.Context(), "slack", true)
	require.Len(t, reconciled, 1)
	assert.Equal(t, float64(2), reconciled[0].GetParams().AsMap()["limit"])
}

// gatedLauncher is a fakeLauncher whose launches after the first wait for gate to close.
type gatedLauncher struct {
	*fakeLauncher
	gate chan struct{}

	mu sync.Mutex
	n  int
}

func (l *gatedLauncher) Launch(ctx context.Context, spec *PluginSpec, lg hclog.Logger) (Plugin, Process, error) {
	l.mu.Lock()
	l.n++
	n := l.n
	l.mu.Unlock()
	if n > 1 {
		<-l.gate
	}
	return l.fakeLauncher.Launch(ctx, spec, lg)
}

// TestRuntime_ConfigChangeRestartChecksTargetValues: while a configuration change restarts a
// plugin (no manifest from the new process yet), deliveries are still checked against the
// scheme's value_pattern, with the manifest from before the restart: a value it refuses
// gets 403 during the restart as after it, and a valid one is queued (202) and applied.
func TestRuntime_ConfigChangeRestartChecksTargetValues(t *testing.T) {
	p := &fakePlugin{}
	rep := &recordingReporter{}
	l := &gatedLauncher{fakeLauncher: &fakeLauncher{plugin: p}, gate: make(chan struct{})}
	r := New(Options{Launcher: l, Reporter: rep, RestartBase: 10 * time.Millisecond, CheckInterval: 10 * time.Millisecond,
		SkipListenerForTests: true, DisableReconcileTimers: true})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	release := sync.OnceFunc(func() { close(l.gate) })
	t.Cleanup(release) // before Shutdown, which waits for the change
	waitUntil(t, "ready", r.Ready)

	cfg := testConfig(t)
	cfg.Plugins["slack"].Config = map[string]string{"token": "t2"} // a restart
	done := make(chan error, 1)
	go func() { done <- r.Apply(context.Background(), cfg) }()
	waitUntil(t, "the restart in progress", func() bool { return r.sup.Manifest("slack") == nil })
	refused := DeliveryOutcome{http.StatusForbidden, reasonTargetValueInvalid}
	assert.Equal(t, refused, r.Accept(effectDoc("bad", 1, "activated", "active", "slack-channel:#platform-A.b")))
	assert.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(effectDoc("ok", 1, "activated", "active", "slack-channel:#platform-a")))

	release()
	require.NoError(t, <-done)
	assert.Equal(t, refused, r.Accept(effectDoc("bad2", 1, "activated", "active", "slack-channel:#platform-A.b")))
	waitUntil(t, "the queued delivery applied", func() bool { return countPrefix(rep.Reports(), "ok:1:applied") == 1 })
	assert.Zero(t, countPrefix(rep.Reports(), "bad"), "reports = %v", rep.Reports())
	assert.Zero(t, countPrefix(p.Calls(), "Apply:bad"), "calls = %v", p.Calls())
}

// fetchGateAPI registers at once and blocks the startup fetch until release is closed.
type fetchGateAPI struct {
	nopAPI
	release chan struct{}
}

func (a *fetchGateAPI) ListAllEffects(ctx context.Context, _, _ string) ([]sdktypes.Effect, error) {
	select {
	case <-a.release:
		return nil, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// newFetchGateRuntime returns a runtime (not started) whose startup fetch blocks until the
// returned func is called.
func newFetchGateRuntime(t *testing.T, p *fakePlugin) (*Runtime, func()) {
	t.Helper()
	api := &fetchGateAPI{release: make(chan struct{})}
	r := New(Options{Launcher: &fakeLauncher{plugin: p}, Reporter: &recordingReporter{}, API: func() API { return api },
		RestartBase: 10 * time.Millisecond, BootstrapRetryBase: 10 * time.Millisecond,
		SkipListenerForTests: true, DisableReconcileTimers: true})
	release := sync.OnceFunc(func() { close(api.release) })
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	t.Cleanup(release)
	return r, release
}

// TestRuntime_NoReconcileBeforeTheStartupFetch: a configuration change registered, or a
// crash restart replayed, while the startup fetch runs doesn't call Reconcile, with or
// without deliveries queued: the agent doesn't hold every effect yet. Bootstrap reconciles
// after the fetch.
func TestRuntime_NoReconcileBeforeTheStartupFetch(t *testing.T) {
	for _, tc := range []struct {
		name    string
		trigger func(t *testing.T, r *Runtime)
	}{
		{"config change", func(t *testing.T, r *Runtime) {
			cfg := testConfig(t)
			cfg.Plugins["slack"].Config = map[string]string{"token": "t2"} // a restart
			require.NoError(t, r.Apply(t.Context(), cfg))
			waitUntil(t, "the change registered", func() bool {
				r.reg.mu.Lock()
				defer r.reg.mu.Unlock()
				return r.reg.want >= 2 && r.reg.done == r.reg.want
			})
		}},
		{"crash restart", func(t *testing.T, r *Runtime) {
			l := r.opts.Launcher.(*fakeLauncher)
			l.lastProc().Kill()
			waitUntil(t, "restarted", func() bool { return l.Launches() >= 2 && r.sup.Ready("slack") })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePlugin{}
			r, releaseFetch := newFetchGateRuntime(t, p)
			require.NoError(t, r.Apply(t.Context(), testConfig(t)))
			waitUntil(t, "registered", func() bool { return r.Revision() == 1 })

			tc.trigger(t, r)
			time.Sleep(200 * time.Millisecond)
			require.False(t, r.fetched.Load())
			assert.Zero(t, countPrefix(p.Calls(), "Reconcile:"), "Reconcile before the startup fetch: %v", p.Calls())

			releaseFetch()
			waitUntil(t, "ready", r.Ready)
			assert.Positive(t, countPrefix(p.Calls(), "Reconcile:"), "bootstrap reconciles after the fetch")
		})
	}
}

// TestRuntime_PluginAddedAfterStartupIsReleased: a plugin a configuration change adds after
// startup step 4 starts with its queue released (bootstrap released the others before it
// existed), so its deliveries are applied, as the existing plugin's still are.
func TestRuntime_PluginAddedAfterStartupIsReleased(t *testing.T) {
	p := &fakePlugin{}
	r, _ := newTestRuntime(t, p, &recordingReporter{})
	block, plugins := testPluginConfig()
	plugins["other"] = &agentconfig.Plugin{Type: agentconfig.PluginTypeEffector, Source: "./fake", Actions: map[string]agentconfig.Action{
		"notify-other": {Effect: "notify", Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#other-*"}}},
	}}
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	require.NoError(t, r.Apply(t.Context(), cfg))

	e := effectDoc("e-added", 1, "activated", "active", "slack-channel:#other-a")
	e.Effect.Action.EffectorAction = "notify-other"
	require.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(e))
	waitUntil(t, "the added plugin's delivery applied", func() bool { return countPrefix(p.Calls(), "Apply:e-added:1") == 1 })
	require.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(effectDoc("e-slack", 1, "activated", "active", "slack-channel:#platform-a")))
	waitUntil(t, "the existing plugin's delivery applied", func() bool { return countPrefix(p.Calls(), "Apply:e-slack:1") == 1 })
}

// TestRuntime_ConfigChangeDuringStartupFetchKeepsQueuesHeld: deliveries accepted while the
// startup fetch runs are processed after it (startup step 4), even when a configuration
// change restarts their plugin, or adds a plugin, before it finishes.
func TestRuntime_ConfigChangeDuringStartupFetchKeepsQueuesHeld(t *testing.T) {
	p := &fakePlugin{}
	r, releaseFetch := newFetchGateRuntime(t, p)
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "registered", func() bool { return r.Revision() == 1 })
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)

	block, plugins := testPluginConfig()
	plugins["slack"].Config = map[string]string{"token": "t2"} // a restart
	plugins["other"] = &agentconfig.Plugin{Type: agentconfig.PluginTypeEffector, Source: "./fake", Actions: map[string]agentconfig.Action{
		"notify-other": {Effect: "notify", Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#other-*"}}},
	}}
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	require.NoError(t, r.Apply(t.Context(), cfg))
	e2 := effectDoc("e2", 1, "activated", "active", "slack-channel:#other-a")
	e2.Effect.Action.EffectorAction = "notify-other"
	require.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(e2))
	time.Sleep(50 * time.Millisecond)
	require.False(t, r.fetched.Load())
	assert.Zero(t, countPrefix(p.Calls(), "Apply:"), "nothing is applied before the startup fetch: %v", p.Calls())

	releaseFetch()
	waitUntil(t, "ready", r.Ready)
	waitUntil(t, "both applied", func() bool {
		return countPrefix(p.Calls(), "Apply:e1:1") == 1 && countPrefix(p.Calls(), "Apply:e2:1") == 1
	})
}

// TestRuntime_StartupFetchDuringRestartKeepsItPaused: when the startup fetch finishes while a
// configuration change restarts a plugin, startup doesn't resume its queue: a delivery
// accepted during the restart is applied once the plugin is back, not dropped by a call to
// a plugin that is between stop and start.
func TestRuntime_StartupFetchDuringRestartKeepsItPaused(t *testing.T) {
	describeGate := make(chan struct{})
	releaseDescribe := sync.OnceFunc(func() { close(describeGate) })
	t.Cleanup(releaseDescribe)
	var armed atomic.Bool
	p := &fakePlugin{manifest: func(*proto.Manifest) {
		if armed.Load() {
			<-describeGate // the restart's Describe
		}
	}}
	r, releaseFetch := newFetchGateRuntime(t, p)
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "registered", func() bool { return r.Revision() == 1 })

	armed.Store(true)
	cfg := testConfig(t)
	cfg.Plugins["slack"].Config = map[string]string{"token": "t2"} // a restart
	done := make(chan error, 1)
	go func() { done <- r.Apply(context.Background(), cfg) }()
	waitUntil(t, "the restart in progress", func() bool { return r.plugin("slack").changing.Load() && !r.sup.Ready("slack") })
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)

	releaseFetch() // the startup fetch finishes during the restart
	waitUntil(t, "fetched", r.fetched.Load)
	time.Sleep(50 * time.Millisecond)
	armed.Store(false)
	releaseDescribe()
	require.NoError(t, <-done)
	waitUntil(t, "ready", r.Ready)
	waitUntil(t, "e1 applied", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 1 })
}

// y8Config is testPluginConfig with edit applied, and an "other" plugin when withOther.
func y8Config(t *testing.T, withOther bool, edit func(plugins map[string]*agentconfig.Plugin)) *Config {
	t.Helper()
	block, plugins := testPluginConfig()
	if withOther {
		plugins["other"] = &agentconfig.Plugin{Type: agentconfig.PluginTypeEffector, Source: "./fake", Actions: map[string]agentconfig.Action{
			"notify-other": {Effect: "notify", Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#other-*"}}},
		}}
	}
	if edit != nil {
		edit(plugins)
	}
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	return cfg
}

func withExclude(exclude ...string) func(map[string]*agentconfig.Plugin) {
	return func(plugins map[string]*agentconfig.Plugin) {
		act := plugins["slack"].Actions["notify-platform"]
		act.Targets.Exclude = exclude
		plugins["slack"].Actions["notify-platform"] = act
	}
}

// TestRuntime_ConfigChangeCallsWhatItMakesActionable: a configuration change applies or
// clears, as its state says, every held effect it makes actionable, without a restart or a
// new generation (Y8): a target allowed since its 403, or since the agent refused it at a
// fetch; an action moved to another plugin with a delivery queued on the old one; a plugin
// enabled again after its deliveries got 410. A result the plugin already returned isn't
// asked for again while its report is pending.
func TestRuntime_ConfigChangeCallsWhatItMakesActionable(t *testing.T) {
	t.Run("targets widened after a 403", func(t *testing.T) {
		p := &fakePlugin{}
		r, _ := newTestRuntime(t, p, &recordingReporter{})
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-b")).Status)
		waitUntil(t, "e2 applied", func() bool { return countPrefix(p.Calls(), "Apply:e2:1") == 1 })
		require.NoError(t, r.Apply(t.Context(), y8Config(t, false, withExclude("slack-channel:#platform-exec", "slack-channel:#platform-b"))))
		// An active effect, and a clear of an applied one, both refused for their target.
		assert.Equal(t, http.StatusForbidden, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-exec")).Status)
		assert.Equal(t, http.StatusForbidden, r.Accept(effectDoc("e2", 2, "cleared", "inactive", "slack-channel:#platform-b")).Status)
		// Refused by the agent at a fetch: the API holds its failed report.
		refused := effectDoc("e3", 1, "activated", "active", "slack-channel:#platform-b")
		refused.Effect.Applied = &sdktypes.EffectApplied{Generation: 1, Status: ef.StatusFailed}
		require.Equal(t, OfferStored, r.store.Offer(refused))

		require.NoError(t, r.Apply(t.Context(), y8Config(t, false, withExclude())))
		waitUntil(t, "applied and cleared", func() bool {
			c := p.Calls()
			return countPrefix(c, "Apply:e1:1") == 1 && countPrefix(c, "Clear:e2:2") == 1 && countPrefix(c, "Apply:e3:1") == 1
		})
	})

	t.Run("an action moved with a delivery queued on the old plugin", func(t *testing.T) {
		release := make(chan struct{})
		p := &fakePlugin{apply: func(_ context.Context, doc map[string]any) (*proto.Result, error) {
			if doc["id"] == "e-busy" {
				<-release
			}
			return &proto.Result{Status: ef.StatusApplied}, nil
		}}
		r, _ := newTestRuntimeWith(t, p, &recordingReporter{}, y8Config(t, true, nil))
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e-busy", 1, "activated", "active", "slack-channel:#platform-b")).Status)
		waitUntil(t, "e-busy running", func() bool { return countPrefix(p.Calls(), "Apply:e-busy:1") == 1 })
		moved := y8Config(t, true, func(plugins map[string]*agentconfig.Plugin) {
			plugins["other"].Actions["notify-platform"] = plugins["slack"].Actions["notify-platform"]
			plugins["slack"].Actions = map[string]agentconfig.Action{"keep": {Effect: "notify",
				Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#keep-*"}}}}
		})
		done := make(chan error, 1)
		go func() { done <- r.Apply(context.Background(), moved) }()
		waitUntil(t, "slack draining", func() bool { return r.plugin("slack").changing.Load() })
		// Queued on slack, which waits for e-busy; the change moves its action to other.
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
		close(release)
		require.NoError(t, <-done)
		waitUntil(t, "e1 applied", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") >= 1 })
		time.Sleep(50 * time.Millisecond)
		assert.Equal(t, 1, countPrefix(p.Calls(), "Apply:e1:1"), "once: %v", p.Calls())
	})

	t.Run("a plugin enabled again after 410s", func(t *testing.T) {
		p := &fakePlugin{}
		r, _ := newTestRuntimeWith(t, p, &recordingReporter{}, y8Config(t, true, nil))
		require.NoError(t, r.Apply(t.Context(), y8Config(t, false, nil)))
		e := effectDoc("e-o", 1, "activated", "active", "slack-channel:#other-a")
		e.Effect.Action.EffectorAction = "notify-other"
		assert.Equal(t, http.StatusGone, r.Accept(e).Status)
		require.NoError(t, r.Apply(t.Context(), y8Config(t, true, nil)))
		waitUntil(t, "e-o applied", func() bool { return countPrefix(p.Calls(), "Apply:e-o:1") == 1 })
	})

	t.Run("a task queued on a plugin that no longer has the action", func(t *testing.T) {
		p := &fakePlugin{}
		r, _ := newTestRuntimeWith(t, p, &recordingReporter{}, y8Config(t, true, nil))
		require.Equal(t, OfferStored, r.store.Offer(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")))
		assert.False(t, r.execFor("other")(t.Context(), Task{EffectID: "e1", Generation: 1}))
		waitUntil(t, "applied through slack's queue", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 1 })
	})

	t.Run("no second call while the report is pending", func(t *testing.T) {
		p := &fakePlugin{}
		rep := &funcReporter{fn: func(int, string, int64, *proto.Result) error { return errors.New("503") }}
		r, _ := newTestRuntime(t, p, rep)
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
		waitUntil(t, "e1 reported", func() bool { return len(rep.Attempts()) >= 1 })
		require.NoError(t, r.Apply(t.Context(), y8Config(t, false, withExclude("slack-channel:#platform-x"))))
		require.NoError(t, r.Apply(t.Context(), y8Config(t, true, withExclude())))
		time.Sleep(100 * time.Millisecond)
		assert.Equal(t, 1, countPrefix(p.Calls(), "Apply:e1:1"), "calls = %v", p.Calls())
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		r.Shutdown(ctx) // the report never goes through
	})
}

// TestRuntime_ReconcileInFlightFinishesBeforeTheKill: a configuration-change restart and
// Shutdown wait for a Reconcile in flight, as they wait for calls, within the drain timeout:
// the process isn't killed mid-Reconcile (Y4).
func TestRuntime_ReconcileInFlightFinishesBeforeTheKill(t *testing.T) {
	for _, mode := range []string{"restart", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			p := &fakePlugin{}
			r, l := newTestRuntime(t, p, nil)
			started := make(chan struct{})
			var first sync.Once
			var killedDuring atomic.Bool
			p.mu.Lock()
			p.reconcile = func(*proto.ReconcileRequest) *proto.ReconcileResponse {
				first.Do(func() {
					proc := l.lastProc()
					close(started)
					time.Sleep(200 * time.Millisecond)
					killedDuring.Store(proc.Exited())
				})
				return &proto.ReconcileResponse{}
			}
			p.mu.Unlock()
			done := make(chan struct{})
			go func() { defer close(done); r.Reconcile(context.Background(), "slack", false) }() // the timer's
			<-started
			if mode == "restart" {
				cfg := testConfig(t)
				cfg.Plugins["slack"].Config = map[string]string{"token": "t2"}
				require.NoError(t, r.Apply(t.Context(), cfg))
				assert.Equal(t, 2, l.Launches())
			} else {
				r.Shutdown(t.Context())
			}
			<-done
			assert.False(t, killedDuring.Load(), "the plugin was killed while its Reconcile was in flight")
		})
	}
}

// listAPI lists docs; while gate is open (not nil), the list waits for it to close.
type listAPI struct {
	nopAPI
	mu    sync.Mutex
	gate  chan struct{}
	docs  []json.RawMessage
	at    []time.Time // when each list started
	lists atomic.Int32
}

func (a *listAPI) ListAllEffectsRaw(ctx context.Context, _, _ string) ([]json.RawMessage, error) {
	a.lists.Add(1)
	a.mu.Lock()
	a.at = append(a.at, time.Now())
	gate := a.gate
	a.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.docs), nil
}

// TestRuntime_RemovingAPluginDoesntHangStartupOrAResync: a configuration change removing a
// plugin with calls queued while startup or a resync waits for its queue lets them go on:
// the stopped queue is idle (Y5). Startup then reports ready, and later resyncs run.
func TestRuntime_RemovingAPluginDoesntHangStartupOrAResync(t *testing.T) {
	setup := func(t *testing.T, api *listAPI) (*Runtime, *fakePlugin) {
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		p := &fakePlugin{apply: func(ctx context.Context, doc map[string]any) (*proto.Result, error) {
			if doc["id"] == "e1" {
				select {
				case <-release:
				case <-ctx.Done():
				}
			}
			return &proto.Result{Status: ef.StatusApplied}, nil
		}}
		r := New(Options{Launcher: &fakeLauncher{plugin: p}, Reporter: &recordingReporter{}, API: func() API { return api },
			SkipListenerForTests: true, DisableReconcileTimers: true, BootstrapRetryBase: 10 * time.Millisecond,
			DrainTimeoutOverride: 100 * time.Millisecond, ResyncIntervalOverride: time.Millisecond})
		t.Cleanup(func() { r.Shutdown(context.Background()) })
		cfg := y8Config(t, true, nil)
		cfg.Plugins["slack"].MaxConcurrency = 1
		require.NoError(t, r.Apply(t.Context(), cfg))
		return r, p
	}
	deliver := func(t *testing.T, r *Runtime, p *fakePlugin) {
		for _, id := range []string{"e1", "e2"} { // e1 runs and blocks, e2 is queued behind it
			require.Equal(t, http.StatusAccepted, r.Accept(effectDoc(id, 1, "activated", "active", "slack-channel:#platform-a")).Status)
		}
	}
	withoutSlack := func(t *testing.T) *Config {
		return y8Config(t, true, func(plugins map[string]*agentconfig.Plugin) { delete(plugins, "slack") })
	}

	t.Run("startup", func(t *testing.T) {
		api := &listAPI{gate: make(chan struct{})}
		r, p := setup(t, api)
		waitUntil(t, "the startup fetch", func() bool { return api.lists.Load() == 1 })
		deliver(t, r, p)
		close(api.gate)
		waitUntil(t, "e1 running", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 1 })
		time.Sleep(20 * time.Millisecond) // bootstrap waits for slack's queue
		require.NoError(t, r.Apply(t.Context(), withoutSlack(t)))
		waitUntil(t, "ready", r.Ready)
	})

	t.Run("resync", func(t *testing.T) {
		api := &listAPI{}
		r, p := setup(t, api)
		waitUntil(t, "ready", r.Ready)
		deliver(t, r, p)
		api.mu.Lock()
		for _, id := range []string{"e1", "e2"} {
			api.docs = append(api.docs, effectDoc(id, 1, "activated", "active", "slack-channel:#platform-a").Doc)
		}
		api.mu.Unlock()
		waitUntil(t, "e1 running", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 1 })
		r.Resync()
		waitUntil(t, "the resync's fetch", func() bool { return api.lists.Load() == 2 })
		time.Sleep(20 * time.Millisecond) // the resync waits for slack's queue
		require.NoError(t, r.Apply(t.Context(), withoutSlack(t)))
		waitUntil(t, "the resync done", func() bool { return !r.apiState.resyncing.Load() })
		r.Resync()
		waitUntil(t, "a later resync's fetch", func() bool { return api.lists.Load() == 3 })
	})
}

// TestRuntime_ReconcileDoesntWaitOnARemovedPluginsCalls: a Reconcile waiting for a
// plugin's calls in flight (startup's, a resync's) gives up when the plugin is removed, as
// the plugin's queue does (Y5): a call that hasn't returned yet can't hold up the rest.
func TestRuntime_ReconcileDoesntWaitOnARemovedPluginsCalls(t *testing.T) {
	p := &fakePlugin{}
	r := New(Options{Launcher: &fakeLauncher{plugin: p}, Reporter: &recordingReporter{}, SkipListenerForTests: true,
		DisableReconcileTimers: true, DrainTimeoutOverride: 50 * time.Millisecond})
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	require.NoError(t, r.Apply(t.Context(), y8Config(t, true, nil)))
	waitUntil(t, "ready", r.Ready)
	reconciles := countPrefix(p.Calls(), "Reconcile") // startup's, of each plugin
	rt := r.plugin("slack")
	rt.gate.RLock() // a call in flight that doesn't return
	defer rt.gate.RUnlock()

	done := make(chan struct{})
	go func() { defer close(done); r.Reconcile(t.Context(), "slack", true) }()
	select {
	case <-done:
		t.Fatal("Reconcile didn't wait for the call in flight")
	case <-time.After(20 * time.Millisecond):
	}
	require.NoError(t, r.Apply(t.Context(), y8Config(t, true, func(plugins map[string]*agentconfig.Plugin) { delete(plugins, "slack") })))
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Reconcile still waits on the removed plugin's call")
	}
	assert.Equal(t, reconciles, countPrefix(p.Calls(), "Reconcile"), "slack isn't reconciled: %v", p.Calls())
}

// TestRuntime_ResyncsAreRateLimited: resync requests in quick succession (each heartbeat of
// a churning held set can ask for one) start at most one resync per interval: the first at
// once, the rest coalesced into one that starts when the interval has passed (Z4).
func TestRuntime_ResyncsAreRateLimited(t *testing.T) {
	const interval = 500 * time.Millisecond
	api := &listAPI{}
	r := New(Options{Launcher: &fakeLauncher{plugin: &fakePlugin{}}, Reporter: &recordingReporter{}, API: func() API { return api },
		SkipListenerForTests: true, DisableReconcileTimers: true, BootstrapRetryBase: 10 * time.Millisecond,
		ResyncIntervalOverride: interval})
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	require.EqualValues(t, 1, api.lists.Load(), "the startup fetch")

	for range 5 {
		r.Resync()
		time.Sleep(20 * time.Millisecond) // each resync here is done well within this
	}
	waitUntil(t, "the coalesced resync", func() bool { return api.lists.Load() >= 3 })
	time.Sleep(2 * interval)
	api.mu.Lock()
	at := slices.Clone(api.at)
	api.mu.Unlock()
	require.Len(t, at, 3, "5 requests: 2 fetches")
	assert.GreaterOrEqual(t, at[2].Sub(at[1]), interval-10*time.Millisecond, "the second started an interval after the first")
}
