package effector

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"testing"
	"time"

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

// TestRuntime_OnStaleKeep: keep, the only on_stale value, changes nothing. A stale agent
// (its own API calls failing) still handles webhooks, and contact coming back only clears
// the stale flag.
func TestRuntime_OnStaleKeep(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e1", 1, 1, "activated", "active")}
	p := &fakePlugin{}
	// The recording reporter never contacts the API, so only the startup fetch counts.
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: &recordingReporter{}, StalenessCheckInterval: 10 * time.Millisecond, SkipListenerForTests: true})
	cfg := testConfig(t)
	cfg.StaleAfter = 50 * time.Millisecond
	require.NoError(t, r.Apply(t.Context(), cfg))
	waitUntil(t, "ready", r.Ready)
	waitUntil(t, "stale", r.apiState.stale.Load)
	assert.Equal(t, 0, countPrefix(p.Calls(), "Clear"), "keep clears nothing")

	require.Equal(t, 202, r.Accept(effectDoc("e1", 2, "updated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "a delivery is applied while stale", func() bool { return countPrefix(p.Calls(), "Apply:e1:2") == 1 })
	assert.Equal(t, 0, countPrefix(p.Calls(), "Clear"), "keep clears nothing")

	r.Contacted() // API contact restored
	waitUntil(t, "not stale", func() bool { return !r.apiState.stale.Load() })
	assert.Equal(t, 0, countPrefix(p.Calls(), "Clear"))
}

// TestRuntime_StaleAfterChangeTakesEffect: a configuration change of effector.stale_after
// applies to the running staleness watcher, without a restart, both ways.
func TestRuntime_StaleAfterChangeTakesEffect(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	p := &fakePlugin{}
	// The recording reporter never contacts the API, so only the startup fetch counts.
	r, _ := newAPIRuntime(t, p, f, Options{Reporter: &recordingReporter{}, StalenessCheckInterval: 10 * time.Millisecond, SkipListenerForTests: true})
	cfg := testConfig(t)
	cfg.StaleAfter = time.Hour
	require.NoError(t, r.Apply(t.Context(), cfg))
	waitUntil(t, "ready", r.Ready)
	time.Sleep(100 * time.Millisecond)
	require.False(t, r.apiState.stale.Load(), "not stale within an hour")

	shorter := testConfig(t)
	shorter.StaleAfter = 50 * time.Millisecond
	require.NoError(t, r.Apply(t.Context(), shorter))
	waitUntil(t, "stale after the shorter stale_after", r.apiState.stale.Load)

	longer := testConfig(t)
	longer.StaleAfter = time.Hour
	require.NoError(t, r.Apply(t.Context(), longer))
	waitUntil(t, "not stale after the longer stale_after", func() bool { return !r.apiState.stale.Load() })
}

// TestStaleCheckEvery: the check interval follows stale_after (a tenth of it, between a
// second and 30s) unless the options set it.
func TestStaleCheckEvery(t *testing.T) {
	r := &Runtime{}
	assert.Equal(t, time.Second, r.staleCheckEvery(5*time.Second))
	assert.Equal(t, 6*time.Second, r.staleCheckEvery(time.Minute))
	assert.Equal(t, defaultStaleCheckEvery, r.staleCheckEvery(15*time.Minute))
	r.opts.StalenessCheckInterval = 10 * time.Millisecond
	assert.Equal(t, 10*time.Millisecond, r.staleCheckEvery(15*time.Minute))
}

// TestRuntime_AcceptDoesNotWalkTheHeldSet: storing a delivery doesn't walk every held effect
// (the held gauge is counted when the metrics are scraped), so what an Accept allocates
// doesn't grow with the effects held: the same with ~5,000 held as with ~250.
func TestRuntime_AcceptDoesNotWalkTheHeldSet(t *testing.T) {
	r, _ := newTestRuntime(t, &fakePlugin{}, &recordingReporter{})
	r.forEachPlugin(func(_ string, rt *pluginRT) { rt.q.Pause() }) // Accept alone, no plugin calls
	next := 0
	accept := func(n int) {
		for range n {
			if out := r.Accept(effectDoc(fmt.Sprintf("e%06d", next), 1, "activated", "active", "slack-channel:#platform-a")); out.Status != http.StatusAccepted {
				t.Fatalf("accept e%06d: %+v", next, out)
			}
			next++
		}
	}
	const n = 200
	bytesPerAccept := func() uint64 {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		accept(n)
		runtime.ReadMemStats(&after)
		return (after.TotalAlloc - before.TotalAlloc) / n
	}
	accept(50)
	small := bytesPerAccept()
	accept(5000)
	large := bytesPerAccept()
	t.Logf("bytes per Accept: %d with ~250 held, %d with ~5,250 held", small, large)
	assert.Less(t, large, small+16<<10, "an Accept allocates for every held effect")

	held := r.heldCounts()
	assert.Equal(t, map[string]int{"slack": next}, held, "the gauge counts every held effect on scrape")
}
