package effector

import (
	"context"
	"net/http"
	"testing"
	"time"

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
	}
	for _, tc := range cases {
		got := r.Accept(tc.e)
		assert.Equal(t, DeliveryOutcome{tc.status, tc.reason}, got, tc.name)
	}
	assert.Equal(t, int64(2), r.Store().Generation("e1"))
	assert.Equal(t, 1, r.Store().Len())

	r.sup.Stop("slack")
	assert.Equal(t, http.StatusServiceUnavailable, r.Accept(effectDoc("e6", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	r.Shutdown(t.Context())
	assert.Equal(t, DeliveryOutcome{http.StatusServiceUnavailable, "shutting-down"}, r.Accept(effectDoc("e7", 1, "activated", "active", "slack-channel:#platform-a")))
	assert.False(t, r.Ready())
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
