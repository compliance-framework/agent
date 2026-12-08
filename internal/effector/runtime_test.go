package effector

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestRuntime starts a runtime over fakeLaunchers of p, without the listener or an API,
// reporting results to rep.
func newTestRuntime(t *testing.T, p *fakePlugin, rep Reporter) (*Runtime, *fakeLauncher) {
	t.Helper()
	return newTestRuntimeWith(t, p, rep, testConfig(t))
}

func newTestRuntimeWith(t *testing.T, p *fakePlugin, rep Reporter, cfg *Config) (*Runtime, *fakeLauncher) {
	t.Helper()
	l := &fakeLauncher{plugin: p}
	r := New(Options{
		Launcher:               l,
		Reporter:               rep,
		RetryBase:              20 * time.Millisecond,
		RetryMax:               40 * time.Millisecond,
		RestartBase:            10 * time.Millisecond,
		CheckInterval:          10 * time.Millisecond,
		PingTimeout:            50 * time.Millisecond,
		SkipListenerForTests:   true,
		DisableReconcileTimers: true,
	})
	require.NoError(t, r.Apply(t.Context(), cfg))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	waitUntil(t, "ready", r.Ready)
	return r, l
}

func TestRuntime_AcceptOutcomes(t *testing.T) {
	r, _ := newTestRuntime(t, &fakePlugin{}, nil)
	unknown := effectDoc("e4", 1, "activated", "active", "slack-channel:#platform-a")
	unknown.Effect.Action.EffectorAction = "nope"
	cases := []struct {
		name   string
		e      *Entry
		status int
		reason string
	}{
		{"accepted", effectDoc("e1", 2, "activated", "active", "slack-channel:#platform-a"), http.StatusAccepted, ""},
		{"duplicate", effectDoc("e1", 2, "activated", "active", "slack-channel:#platform-a"), http.StatusAccepted, ""},
		{"older generation", effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a"), http.StatusConflict, "older-generation"},
		{"excluded target", effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-exec"), http.StatusForbidden, "target-not-allowed"},
		{"target not included", effectDoc("e3", 1, "activated", "active", "slack-channel:#ops"), http.StatusForbidden, "target-not-allowed"},
		// Allowed by the glob #platform-*, but the plugin's value pattern is ^#[a-z0-9_-]+$.
		{"value outside the scheme's pattern", effectDoc("e5", 1, "activated", "active", "slack-channel:#platform-A.b"), http.StatusForbidden, "target-value-invalid"},
		{"unknown action", unknown, http.StatusGone, "unknown-action"},
		// Plugins act on target.scheme/target.value: both must agree with the identity.
		{"value differs from the identity", withTarget(effectDoc("e8", 1, "activated", "active", "slack-channel:#platform-a"), "slack-channel", "#platform-exec"), http.StatusForbidden, "target-mismatch"},
		{"scheme differs from the identity", withTarget(effectDoc("e9", 1, "activated", "active", "slack-channel:#platform-a"), "github-repo", "#platform-a"), http.StatusForbidden, "target-mismatch"},
		{"scheme and value agree", withTarget(effectDoc("e10", 1, "activated", "active", "slack-channel:#platform-a"), "slack-channel", "#platform-a"), http.StatusAccepted, ""},
	}
	for _, tc := range cases {
		got := r.Accept(tc.e)
		assert.Equal(t, DeliveryOutcome{tc.status, tc.reason}, got, tc.name)
	}
	assert.Equal(t, int64(2), r.Store().Generation("e1"))
	assert.Equal(t, 8, r.Store().Len(), "the refused deliveries are held too (holdRefused)")

	r.sup.Stop("slack")
	assert.Equal(t, http.StatusServiceUnavailable, r.Accept(effectDoc("e6", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	r.Shutdown(t.Context())
	assert.Equal(t, DeliveryOutcome{http.StatusServiceUnavailable, "shutting-down"}, r.Accept(effectDoc("e7", 1, "activated", "active", "slack-channel:#platform-a")))
	assert.False(t, r.Ready())
}

// TestRuntime_StopAcceptingDuringConfigChange: StopAccepting takes effect at once, even
// while a configuration change holds the runtime waiting for a plugin's call to finish, so
// a shutdown refuses deliveries (503) and fails /readyz before that wait is over.
func TestRuntime_StopAcceptingDuringConfigChange(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		once.Do(func() { close(started) })
		<-release
		return &proto.Result{Status: ef.StatusApplied}, nil
	}}
	r, _ := newTestRuntime(t, p, nil)
	releaseCall := sync.OnceFunc(func() { close(release) })
	t.Cleanup(releaseCall) // before the runtime's Shutdown, if the test fails
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the call never started")
	}

	// A plugin config change: the runtime waits for e1's call before restarting the plugin.
	block, plugins := testPluginConfig()
	plugins["slack"].Config = map[string]string{"token": "rotated"}
	restarted, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	changed := make(chan error, 1)
	go func() { changed <- r.Apply(context.Background(), restarted) }()
	waitUntil(t, "the change to wait for the call", func() bool { return r.plugin("slack").changing.Load() })

	stopped := make(chan struct{})
	go func() {
		r.StopAccepting()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("StopAccepting waited for the configuration change")
	}
	assert.False(t, r.Ready())
	assert.Equal(t, DeliveryOutcome{http.StatusServiceUnavailable, "shutting-down"}, r.Accept(effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-b")))
	releaseCall()
	require.NoError(t, <-changed)
}

// slowReporter takes took per report, as an HTTP round trip does, and gives up when its ctx
// is done.
type slowReporter struct {
	took     time.Duration
	mu       sync.Mutex
	accepted []string
}

func (r *slowReporter) Report(ctx context.Context, id string, _ int64, res *proto.Result, _ time.Time) error {
	select {
	case <-time.After(r.took):
	case <-ctx.Done():
		return ctx.Err()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.accepted = append(r.accepted, id+":"+res.GetStatus())
	return nil
}

func (r *slowReporter) Accepted() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.accepted)
}

// TestRuntime_ShutdownSendsTheDrainedCallsReports: Shutdown waits for the calls in flight,
// and their status reports reach the API before it stops.
func TestRuntime_ShutdownSendsTheDrainedCallsReports(t *testing.T) {
	inCall := make(chan struct{})
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		close(inCall)
		time.Sleep(200 * time.Millisecond)
		return &proto.Result{Status: ef.StatusApplied, Message: "posted"}, nil
	}}
	rep := &slowReporter{took: 50 * time.Millisecond}
	r, _ := newTestRuntime(t, p, rep)
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	<-inCall
	r.StopAccepting()
	r.Shutdown(context.Background())
	assert.Equal(t, []string{"e1:applied"}, rep.Accepted(), "the drained call's report was sent")
}

// TestRuntime_ReadyOnlyOnceThisRunsStartupCompletes: a startup that finishes while a
// Shutdown is under way doesn't leave the runtime ready, and Apply starts not ready: after
// the restart, the runtime isn't ready until the new startup's fetch completes (Y7).
func TestRuntime_ReadyOnlyOnceThisRunsStartupCompletes(t *testing.T) {
	inReconcile, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	p := &fakePlugin{}
	p.reconcile = func(*proto.ReconcileRequest) *proto.ReconcileResponse {
		once.Do(func() { close(inReconcile); <-release }) // startup's Reconcile is in flight
		return &proto.ReconcileResponse{}
	}
	api := &listAPI{}
	r := New(Options{Launcher: &fakeLauncher{plugin: p}, Reporter: &recordingReporter{}, API: func() API { return api },
		SkipListenerForTests: true, DisableReconcileTimers: true, BootstrapRetryBase: 10 * time.Millisecond,
		DrainTimeoutOverride: 5 * time.Second})
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	<-inReconcile

	// Shutdown waits for the Reconcile in flight; startup finishes once it returns.
	done := make(chan struct{})
	go func() { defer close(done); r.Shutdown(context.Background()) }()
	waitUntil(t, "shutting down", r.closing.Load)
	close(release)
	<-done
	assert.False(t, r.ready.Load(), "a startup that finished during Shutdown left the runtime ready")

	// Restart with a slow API: not ready while the startup fetch is pending, even with ready
	// left set by an earlier run (Apply resets it).
	api.mu.Lock()
	api.gate = make(chan struct{})
	api.mu.Unlock()
	r.ready.Store(true)
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "the new startup's fetch", func() bool { return api.lists.Load() == 2 })
	assert.False(t, r.Ready(), "ready before the startup fetch")
	close(api.gate)
	waitUntil(t, "ready", r.Ready)
}

// TestRuntime_ValuePatternAnchored: a value_pattern written without anchors still has to
// match the whole value, as the API matches it.
func TestRuntime_ValuePatternAnchored(t *testing.T) {
	r, _ := newTestRuntime(t, &fakePlugin{valuePattern: "#[a-z-]+"}, nil)
	assert.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-ok")))
	assert.Equal(t, DeliveryOutcome{http.StatusForbidden, "target-value-invalid"}, r.Accept(effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-ok.evil")))
}

// withTarget sets target.scheme and target.value in e's document.
func withTarget(e *Entry, scheme, value string) *Entry {
	var doc map[string]any
	if err := json.Unmarshal(e.Doc, &doc); err != nil {
		panic(err)
	}
	target := doc["target"].(map[string]any)
	target["scheme"], target["value"] = scheme, value
	raw, err := json.Marshal(doc)
	if err != nil {
		panic(err)
	}
	out, err := ParseEntry(raw)
	if err != nil {
		panic(err)
	}
	return out
}

func TestRuntime_StartFailsOnInvalidAction(t *testing.T) {
	p := &fakePlugin{validate: []string{"template is required"}}
	l := &fakeLauncher{plugin: p}
	r := New(Options{Launcher: l, SkipListenerForTests: true})
	err := r.Apply(t.Context(), testConfig(t))
	require.ErrorContains(t, err, "template is required")
	assert.False(t, r.Running(), "nothing runs after a failed start")
	assert.True(t, l.lastProc().Exited())
}

// TestRuntime_ListenerServes: the runtime starts the listener on effector.listen and stops
// it on shutdown.
func TestRuntime_ListenerServes(t *testing.T) {
	r := New(Options{Launcher: &fakeLauncher{plugin: &fakePlugin{}}})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	addr := r.ListenAddr()
	require.NotEmpty(t, addr)
	waitUntil(t, "ready", r.Ready)
	resp, err := http.Get("http://" + addr + "/readyz")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	r.Shutdown(t.Context())
	assert.Empty(t, r.ListenAddr())
	if resp, err = http.Get("http://" + addr + "/healthz"); err == nil {
		_ = resp.Body.Close()
	}
	assert.Error(t, err, "the listener stopped")
}

// hungReconcile is a fakePlugin whose Reconcile doesn't return until release is closed.
type hungReconcile struct {
	*fakePlugin
	entered chan struct{}
	release chan struct{}
}

func (h hungReconcile) Reconcile(ctx context.Context, _ *proto.ReconcileRequest) (*proto.ReconcileResponse, error) {
	close(h.entered)
	select {
	case <-h.release:
		return &proto.ReconcileResponse{}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type byNameLauncher map[string]Plugin

func (l byNameLauncher) Launch(_ context.Context, spec *PluginSpec, _ hclog.Logger) (Plugin, Process, error) {
	return l[spec.Name], &fakeProc{}, nil
}

// TestRuntime_AHungStartupReconcileDoesntDelayTheOthers: startup reconciles every plugin
// concurrently: a plugin whose Reconcile hangs doesn't delay a healthy plugin's, and the
// runtime is ready once both are done (Z6).
func TestRuntime_AHungStartupReconcileDoesntDelayTheOthers(t *testing.T) {
	block, plugins := testPluginConfig()
	plugins["a-hangs"] = plugins["slack"]
	delete(plugins, "slack")
	plugins["b-healthy"] = &agentconfig.Plugin{Type: agentconfig.PluginTypeEffector, Source: "./fake", Actions: map[string]agentconfig.Action{
		"notify-b": {Effect: "notify", Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#b-*"}}},
	}}
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	hung := hungReconcile{fakePlugin: &fakePlugin{}, entered: make(chan struct{}), release: make(chan struct{})}
	healthy := &fakePlugin{}
	r := New(Options{Launcher: byNameLauncher{"a-hangs": hung, "b-healthy": healthy}, Reporter: &recordingReporter{},
		SkipListenerForTests: true, DisableReconcileTimers: true})
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	require.NoError(t, r.Apply(t.Context(), cfg))

	<-hung.entered
	waitUntil(t, "the healthy plugin's startup Reconcile", func() bool { return countPrefix(healthy.Calls(), "Reconcile") == 1 })
	assert.False(t, r.Ready(), "ready before every startup Reconcile is done")
	close(hung.release)
	waitUntil(t, "ready", r.Ready)
}
