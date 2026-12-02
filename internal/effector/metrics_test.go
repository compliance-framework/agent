package effector

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/compliance-framework/api/pkg/agentconfig"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRuntime_Metrics: deliveries, rejections, plugin calls, held effects, restarts and the
// API contact age are exported on /metrics.
func TestRuntime_Metrics(t *testing.T) {
	r, l := newTestRuntime(t, &fakePlugin{}, &recordingReporter{})
	s := newTestSigner(t)
	require.NoError(t, r.Verifier().SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	srv := httptest.NewServer(r.Handler())
	defer srv.Close()
	now := time.Now().Unix()
	for i, gen := range []int64{2, 1} { // the second is an older generation: 409
		var doc map[string]any
		require.NoError(t, json.Unmarshal(effectDoc("e1", gen, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
		resp, err := http.DefaultClient.Do(s.request(t, srv.URL, "d"+strconv.Itoa(i), now, map[string]any{"type": "effect.apply", "effect": doc}))
		require.NoError(t, err)
		_ = resp.Body.Close()
	}
	waitUntil(t, "applied", func() bool {
		return testutil.ToFloat64(r.metrics.calls.WithLabelValues("slack", MethodApply, "applied")) == 1
	})
	l.lastProc().Kill()
	waitUntil(t, "restart counted", func() bool { return testutil.ToFloat64(r.metrics.restarts.WithLabelValues("slack")) == 1 })

	resp, err := http.Get(srv.URL + "/metrics")
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	for _, want := range []string{
		`ccf_effector_deliveries_received_total 2`,
		`ccf_effector_deliveries_rejected_total{reason="older-generation"} 1`,
		`ccf_effector_plugin_calls_total{method="Apply",plugin="slack",result="applied"}`,
		`ccf_effector_effects_held{plugin="slack"} 1`,
		`ccf_effector_plugin_restarts_total{plugin="slack"} 1`,
		`ccf_effector_api_last_contact_age_seconds -1`,
	} {
		assert.Contains(t, string(body), want)
	}
}

// TestRuntime_OnStaleFailOpen: past stale_after without API contact, a fail-open action's
// active effects are cleared once; when contact comes back they are applied again.
func TestRuntime_OnStaleFailOpen(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e1", 1, 1, "activated", "active")}
	p := &fakePlugin{}
	r, _ := newAPIRuntime(t, p, f, Options{StalenessCheckInterval: 10 * time.Millisecond, SkipListenerForTests: true})
	cfg := testConfig(t)
	cfg.StaleAfter = 150 * time.Millisecond
	cfg.Plugins["slack"].Actions["notify-platform"].OnStale = agentconfig.OnStaleFailOpen
	require.NoError(t, r.Apply(t.Context(), cfg))
	waitUntil(t, "ready", r.Ready)
	waitUntil(t, "fail-open clear", func() bool { return countPrefix(p.Calls(), "Clear:e1:1") == 1 })
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 1, countPrefix(p.Calls(), "Clear:e1:1"), "on_stale applies once")
	r.Contacted() // API contact restored
	waitUntil(t, "re-applied", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 1 })
}

// TestRuntime_OnStaleKeep: the default, keep, changes nothing.
func TestRuntime_OnStaleKeep(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e1", 1, 1, "activated", "active")}
	p := &fakePlugin{}
	r, _ := newAPIRuntime(t, p, f, Options{StalenessCheckInterval: 10 * time.Millisecond, SkipListenerForTests: true})
	cfg := testConfig(t)
	cfg.StaleAfter = 50 * time.Millisecond
	require.NoError(t, r.Apply(t.Context(), cfg))
	waitUntil(t, "ready", r.Ready)
	waitUntil(t, "stale", r.apiState.stale.Load)
	assert.Equal(t, 0, countPrefix(p.Calls(), "Clear"))
}
