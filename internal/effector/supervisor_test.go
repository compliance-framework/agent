package effector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// newTestSupervisor returns a supervisor over a fakeLauncher with fast restarts, recording
// the plugins OnRestart was called for.
func newTestSupervisor(t *testing.T, p *fakePlugin) (*Supervisor, *fakeLauncher, func() []string) {
	t.Helper()
	l := &fakeLauncher{plugin: p}
	var mu sync.Mutex
	var restarted []string
	s := &Supervisor{
		Launcher:      l,
		Helper:        func(string) ef.HelperServer { return nopHelper{} },
		RestartBase:   5 * time.Millisecond,
		RestartMax:    20 * time.Millisecond,
		CheckInterval: 5 * time.Millisecond,
		PingTimeout:   50 * time.Millisecond,
		OnRestart: func(name string) {
			mu.Lock()
			restarted = append(restarted, name)
			mu.Unlock()
		},
	}
	t.Cleanup(func() {
		for _, name := range s.Names() {
			s.Stop(name)
		}
	})
	return s, l, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), restarted...)
	}
}

func TestSupervisor_StartInitializesAndStop(t *testing.T) {
	p := &fakePlugin{}
	s, l, _ := newTestSupervisor(t, p)
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))

	assert.Equal(t, []string{"Describe", "Configure", "ValidateAction:notify-platform"}, p.Calls())
	assert.True(t, s.Ready("slack"))
	assert.Equal(t, "fake", s.Manifest("slack").GetName())
	assert.Equal(t, []string{"slack"}, s.Names())
	p.mu.Lock()
	assert.NotNil(t, p.helper, "Configure got the helper")
	p.mu.Unlock()
	_, err := s.Client("other")
	assert.ErrorIs(t, err, ErrPluginUnavailable)

	assert.ErrorContains(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]), "already running")
	assert.Equal(t, 1, l.Launches())

	s.Stop("slack")
	assert.False(t, s.Ready("slack"))
	assert.True(t, l.lastProc().Exited(), "Stop kills the process")
	assert.Empty(t, s.Names())
}

// TestSupervisor_StartChecksActions: an action the plugin can't serve fails the start and
// leaves nothing running.
func TestSupervisor_StartChecksActions(t *testing.T) {
	cases := []struct {
		name   string
		plugin *fakePlugin
		change func(a *ActionSpec)
		want   string
	}{
		{"plugin rejects the action config", &fakePlugin{validate: []string{"template is required"}}, nil, "action notify-platform: template is required"},
		{"effect not declared", &fakePlugin{}, func(a *ActionSpec) { a.Effect = "block" }, `does not declare effect "block"`},
		{"scheme not declared", &fakePlugin{}, func(a *ActionSpec) { a.Include = []string{"github-repo:acme/*"} }, `uses scheme "github-repo"`},
		{"rule kind not supported", &fakePlugin{}, func(a *ActionSpec) { a.RuleKinds = []string{"schedule"} }, `rule kind "schedule"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, l, _ := newTestSupervisor(t, tc.plugin)
			spec := testConfig(t).Plugins["slack"]
			if tc.change != nil {
				tc.change(spec.Actions["notify-platform"])
			}
			err := s.Start(t.Context(), spec)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.False(t, s.Ready("slack"))
			assert.Empty(t, s.Names())
			assert.True(t, l.lastProc().Exited(), "the process is killed")
		})
	}

	t.Run("launch failure", func(t *testing.T) {
		s, l, _ := newTestSupervisor(t, &fakePlugin{})
		l.FailNext(1)
		assert.ErrorContains(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]), "launch failed")
		assert.Empty(t, s.Names())
	})
}

// TestSupervisor_RestartsCrashedPlugin: an exited process is relaunched with backoff (here
// after two failed launches), configured again, and OnRestart is called once it is up.
func TestSupervisor_RestartsCrashedPlugin(t *testing.T) {
	p := &fakePlugin{}
	s, l, restarted := newTestSupervisor(t, p)
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))

	l.FailNext(2)
	l.lastProc().Kill() // crash
	waitUntil(t, "restart", func() bool { return len(restarted()) == 1 })
	assert.True(t, s.Ready("slack"))
	assert.Equal(t, 2, l.Launches(), "two failed launches, then one that worked")
	assert.Equal(t, 2, countCalls(p.Calls(), "Configure"), "configured once per process")
	assert.Equal(t, []string{"slack"}, restarted())
}

// TestSupervisor_RestartBackoffAcrossCrashes: a plugin that crashes right after each
// successful start is relaunched with a growing delay (base doubling up to max), not every
// base interval; after it stays up for max, the delay starts from the base again.
func TestSupervisor_RestartBackoffAcrossCrashes(t *testing.T) {
	const base, max = 20 * time.Millisecond, 160 * time.Millisecond
	l := &fakeLauncher{plugin: &fakePlugin{}}
	var mu sync.Mutex
	var ups []time.Time
	crash := true
	s := &Supervisor{
		Launcher: l, Helper: func(string) ef.HelperServer { return nopHelper{} },
		RestartBase: base, RestartMax: max, CheckInterval: time.Millisecond, PingTimeout: time.Second,
		OnRestart: func(string) {
			mu.Lock()
			ups = append(ups, time.Now())
			c := crash
			mu.Unlock()
			if c {
				l.lastProc().Kill() // crash right after the restart
			}
		},
	}
	t.Cleanup(func() { s.Stop("slack") })
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))
	crashedAt := time.Now()
	l.lastProc().Kill()
	restarts := func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		return append([]time.Time(nil), ups...)
	}
	waitUntil(t, "five restarts", func() bool {
		if len(restarts()) < 5 {
			return false
		}
		mu.Lock()
		crash = false
		mu.Unlock()
		return true
	})
	got := restarts()
	prev, want := crashedAt, base
	for i, at := range got[:5] {
		assert.GreaterOrEqual(t, at.Sub(prev), want, "gap before restart %d", i+1)
		prev, want = at, min(want*2, max)
	}

	// Up for longer than max: the next crash restarts after the base delay again.
	waitUntil(t, "stable", func() bool { return s.Ready("slack") && time.Since(restarts()[len(restarts())-1]) > 2*max })
	n := len(restarts())
	crashedAt = time.Now()
	l.lastProc().Kill()
	waitUntil(t, "restart after a healthy period", func() bool { return len(restarts()) > n })
	assert.Less(t, restarts()[n].Sub(crashedAt), max, "the delay was reset to the base")
}

func TestSupervisor_HungPingRestarts(t *testing.T) {
	s, l, restarted := newTestSupervisor(t, &fakePlugin{})
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))
	l.lastProc().hang.Store(true)
	waitUntil(t, "restart", func() bool { return len(restarted()) == 1 && s.Ready("slack") })
	assert.Equal(t, 2, l.Launches())
}

// TestSupervisor_Supervise: a plugin that failed to start is still supervised: the watcher
// starts it with the restart backoff and calls OnRestart.
func TestSupervisor_Supervise(t *testing.T) {
	s, _, restarted := newTestSupervisor(t, &fakePlugin{})
	s.Supervise(testConfig(t).Plugins["slack"])
	waitUntil(t, "started by the watcher", func() bool { return s.Ready("slack") })
	assert.Equal(t, []string{"slack"}, restarted())
}

func TestSupervisor_UpdateActions(t *testing.T) {
	p := &fakePlugin{}
	s, l, _ := newTestSupervisor(t, p)
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))

	next := testConfig(t).Plugins["slack"]
	next.Actions["notify-platform"].Effect = "block"
	assert.ErrorContains(t, s.UpdateActions(t.Context(), next), `does not declare effect "block"`)

	next = testConfig(t).Plugins["slack"]
	require.NoError(t, s.UpdateActions(t.Context(), next))
	assert.Equal(t, 2, countCalls(p.Calls(), "ValidateAction:notify-platform"))
	assert.Equal(t, 1, l.Launches(), "no restart")

	missing := testConfig(t).Plugins["slack"]
	missing.Name = "other"
	assert.True(t, errors.Is(s.UpdateActions(t.Context(), missing), ErrPluginUnavailable))

	// UpdateActions racing restarts (run with -race).
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			_ = s.UpdateActions(context.Background(), next)
			time.Sleep(time.Millisecond)
		}
	}()
	for i := range 3 {
		l.lastProc().Kill()
		waitUntil(t, "restart", func() bool { return l.Launches() == i+2 && s.Ready("slack") })
	}
	<-done
}

func countCalls(calls []string, want string) int {
	n := 0
	for _, c := range calls {
		if c == want {
			n++
		}
	}
	return n
}

// TestSupervisor_ExitedProcessIsNotReady: a process that exited is not ready before the
// watcher's next check (an hour away here). Client and Ready say so at once and wake the
// watcher, which restarts it.
func TestSupervisor_ExitedProcessIsNotReady(t *testing.T) {
	s, l, restarted := newTestSupervisor(t, &fakePlugin{})
	s.CheckInterval = time.Hour
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))
	require.True(t, s.Ready("slack"))

	l.lastProc().exited.Store(true) // the process died; the watcher hasn't looked yet
	assert.False(t, s.Ready("slack"))
	_, err := s.Client("slack")
	assert.ErrorIs(t, err, ErrPluginUnavailable)
	waitUntil(t, "restarted", func() bool { return len(restarted()) == 1 && s.Ready("slack") })
	assert.Equal(t, 2, l.Launches())
}

// TestSupervisor_Gone: any error from a stopped or replaced client, or gRPC Unavailable from
// a current process that is gone (exited, not answering a ping), is a gone process; the
// current plugin's own errors are not.
func TestSupervisor_Gone(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "error reading from server: EOF")
	s, l, restarted := newTestSupervisor(t, &fakePlugin{})
	s.CheckInterval = time.Hour
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))
	client, err := s.Client("slack")
	require.NoError(t, err)

	assert.False(t, s.Gone("slack", client, nil))
	assert.False(t, s.Gone("slack", client, unavailable), "the process answers pings: the plugin's answer")
	l.lastProc().exited.Store(true)
	assert.False(t, s.Gone("slack", client, status.Error(codes.Unknown, "provider down")), "not a transport error")
	assert.False(t, s.Gone("slack", client, errors.New("plain")))
	assert.True(t, s.Gone("slack", client, unavailable), "Unavailable from an exited process")
	waitUntil(t, "restarted by the wake", func() bool { return len(restarted()) == 1 })

	other := &fakePlugin{}
	closing := status.Error(codes.Canceled, "grpc: the client connection is closing")
	assert.True(t, s.Gone("slack", other, unavailable), "a client the supervisor has replaced")
	assert.True(t, s.Gone("slack", other, closing), "any error from a replaced client")
	assert.False(t, s.Gone("slack", client, closing), "not Unavailable, from the current client")
	s.Stop("slack")
	assert.True(t, s.Gone("slack", client, unavailable), "a stopped plugin")
	assert.True(t, s.Gone("slack", client, closing), "any error from a stopped plugin")
}

// TestRuntime_ApplyMarksPluginRefusals: Runtime.Apply's error is a RefusedError (IsRefused)
// when the plugin refuses the configuration, at startup and on a change: Configure's
// InvalidArgument, ValidateAction's errors or its InvalidArgument, and the agent's own
// manifest checks. A launch failure, an unavailable plugin and Configure's other errors
// are not: retrying them may work. At startup, Configure's other errors don't fail Apply at
// all: the plugin is retried with backoff (TestRuntime_StartupConfigureErrorIsRetried).
func TestRuntime_ApplyMarksPluginRefusals(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "connection refused")
	cases := []struct {
		name    string
		plugin  func() *fakePlugin
		failRun int // launches that fail
		refused bool
		retried bool // at startup, Apply succeeds and the plugin is left to retry, unconfigured
	}{
		{name: "configure invalid argument", plugin: func() *fakePlugin {
			return &fakePlugin{configureErr: status.Error(codes.InvalidArgument, "token: required")}
		}, refused: true},
		{name: "validate action errors", plugin: func() *fakePlugin { return &fakePlugin{validate: []string{"template: unknown"}} }, refused: true},
		{name: "validate action invalid argument", plugin: func() *fakePlugin {
			return &fakePlugin{validateErr: status.Error(codes.InvalidArgument, "bad")}
		}, refused: true},
		{name: "manifest check", plugin: func() *fakePlugin {
			return &fakePlugin{manifest: func(m *proto.Manifest) { m.Capabilities[0].RuleKinds = nil }}
		}, refused: true},
		{name: "configure unavailable", plugin: func() *fakePlugin { return &fakePlugin{configureErr: unavailable} }, retried: true},
		{name: "configure other error", plugin: func() *fakePlugin {
			return &fakePlugin{configureErr: status.Error(codes.Unknown, "slack is down")}
		}, retried: true},
		{name: "validate action unavailable", plugin: func() *fakePlugin { return &fakePlugin{validateErr: unavailable} }},
		{name: "launch failure", plugin: func() *fakePlugin { return &fakePlugin{} }, failRun: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := &fakeLauncher{plugin: tc.plugin()}
			l.FailNext(tc.failRun)
			r := New(Options{Launcher: l, SkipListenerForTests: true, DisableReconcileTimers: true})
			t.Cleanup(func() { r.Shutdown(context.Background()) })
			err := r.Apply(t.Context(), testConfig(t))
			if tc.retried {
				require.NoError(t, err)
				assert.False(t, r.sup.Ready("slack"), "the plugin isn't configured")
			} else {
				require.Error(t, err)
				assert.Equal(t, tc.refused, IsRefused(err), "startup: %v", err)
			}

			// The same on a configuration change (a restart), from a healthy plugin.
			l2 := &fakeLauncher{plugin: &fakePlugin{}}
			r2 := New(Options{Launcher: l2, SkipListenerForTests: true, DisableReconcileTimers: true})
			t.Cleanup(func() { r2.Shutdown(context.Background()) })
			require.NoError(t, r2.Apply(t.Context(), testConfig(t)))
			l2.mu.Lock()
			l2.plugin = tc.plugin()
			l2.failNext = tc.failRun
			l2.mu.Unlock()
			cfg := testConfig(t)
			cfg.Plugins["slack"].Config = map[string]string{"token": "t2"}
			err = r2.Apply(t.Context(), cfg)
			require.Error(t, err)
			assert.Equal(t, tc.refused, IsRefused(err), "config change: %v", err)
		})
	}
}

// TestRuntime_StartupConfigureErrorIsRetried: a plugin whose Configure answers Unavailable at
// startup (slack-notify does while Slack is unreachable) doesn't stop the runtime. It is
// registered with its actions, from the manifest Describe returned, and the other plugin
// starts and works meanwhile; its deliveries get 503 and its fetched effect stays held. Its
// Configure is retried with the restart backoff, each failure counted, and once it succeeds
// the held effect is applied.
func TestRuntime_StartupConfigureErrorIsRetried(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e-slack", 1, 0, "activated", "active")}
	up := make(chan struct{})
	slack := &fakePlugin{configure: func(n int) error {
		if n <= 2 {
			return status.Error(codes.Unavailable, "slack auth.test: connection refused")
		}
		<-up // the third Configure succeeds once the test has checked the other plugin
		return nil
	}}
	other := &fakePlugin{}
	l := &fakeLauncher{byName: map[string]*fakePlugin{"slack": slack, "other": other}}
	r, _ := newAPIRuntime(t, slack, f, Options{
		Launcher: l, RestartBase: 10 * time.Millisecond, CheckInterval: 10 * time.Millisecond,
		PingTimeout: 50 * time.Millisecond, SkipListenerForTests: true,
	})
	var once sync.Once
	release := func() { once.Do(func() { close(up) }) }
	t.Cleanup(release) // before the runtime's Shutdown (cleanups run last-in first-out)

	block, plugins := testPluginConfig()
	plugins["other"] = &agentconfig.Plugin{Type: agentconfig.PluginTypeEffector, Source: "./other", Actions: map[string]agentconfig.Action{
		"notify-ops": {Effect: "notify", Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#ops*"}}},
	}}
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	require.NoError(t, r.Apply(t.Context(), cfg), "a Configure error that isn't a refusal doesn't stop the runtime")
	waitUntil(t, "ready without slack", r.Ready)

	// Registered with both plugins' actions, slack's from its manifest (its default on-clear).
	f.mu.Lock()
	reg, _ := json.Marshal(f.registration)
	f.mu.Unlock()
	for _, want := range []string{`"name":"notify-platform"`, `"on-clear":"resolve"`, `"rule-kinds":["state","event"]`, `"name":"notify-ops"`} {
		assert.Contains(t, string(reg), want)
	}

	// The other plugin works; slack's deliveries get 503 (the API retries) and its fetched
	// effect waits, held.
	ops := effectDoc("e-ops", 1, "activated", "active", "slack-channel:#ops-a")
	ops.Effect.Action.EffectorAction = "notify-ops"
	require.Equal(t, http.StatusAccepted, r.Accept(ops).Status)
	waitUntil(t, "the other plugin's effect applied", func() bool { return countPrefix(f.Statuses(), "e-ops:1:applied") == 1 })
	assert.Equal(t, DeliveryOutcome{http.StatusServiceUnavailable, "plugin-unavailable"},
		r.Accept(effectDoc("e-new", 1, "activated", "active", "slack-channel:#platform-b")))
	_, held := r.Store().Get("e-slack")
	assert.True(t, held, "the fetched effect is held")
	waitUntil(t, "both Configure failures counted", func() bool {
		return testutil.ToFloat64(r.metrics.startFails.WithLabelValues("slack")) == 2
	})
	assert.Zero(t, countPrefix(slack.Calls(), "Apply:"), "slack isn't called before it is configured")

	release()
	waitUntil(t, "the held effect applied once slack is configured", func() bool {
		return countPrefix(f.Statuses(), "e-slack:1:applied") == 1
	})
	assert.Equal(t, 3, countPrefix(slack.Calls(), "Configure"))
	assert.Equal(t, 1, countPrefix(other.Calls(), "Configure"))
}

// TestRuntime_StartupConfigureErrorStillChecksActions: a plugin left to retry its Configure
// at startup has its actions checked against its manifest first: one the agent refuses
// fails startup with a RefusedError, as it does for a configured plugin.
func TestRuntime_StartupConfigureErrorStillChecksActions(t *testing.T) {
	p := &fakePlugin{
		configureErr: status.Error(codes.Unavailable, "connection refused"),
		manifest:     func(m *proto.Manifest) { m.Capabilities[0].RuleKinds = nil },
	}
	r := New(Options{Launcher: &fakeLauncher{plugin: p}, SkipListenerForTests: true, DisableReconcileTimers: true})
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	err := r.Apply(t.Context(), testConfig(t))
	require.Error(t, err)
	assert.True(t, IsRefused(err), "%v", err)
	assert.Empty(t, r.sup.Names(), "nothing is left running")
}
