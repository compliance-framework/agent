package effector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/hashicorp/go-hclog"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestRuntime_Metrics: deliveries, rejections, plugin calls, held effects, restarts and the
// API contact age are exported on /metrics.
func TestRuntime_Metrics(t *testing.T) {
	r, l := newTestRuntime(t, &fakePlugin{}, &recordingReporter{})
	r.setAgentID(testAgentID) // what a registration would have learned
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

// lockedBuffer is a bytes.Buffer safe for a logger writing from other goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestRuntime_OversizedReconcileAndListEffectsAreLoud: a Reconcile request or ListEffects
// answer over the gRPC message cap (lowered here) isn't sent: the agent logs an error with
// its size and the cap and counts it in ccf_effector_messages_too_large_total, and
// ListEffects answers ResourceExhausted (Y12).
func TestRuntime_OversizedReconcileAndListEffectsAreLoud(t *testing.T) {
	var logs lockedBuffer
	p := &fakePlugin{}
	r := New(Options{
		Logger:   hclog.New(&hclog.LoggerOptions{Output: &logs, Level: hclog.Error, JSONFormat: true}),
		Launcher: &fakeLauncher{plugin: p}, Reporter: &recordingReporter{},
		SkipListenerForTests: true, DisableReconcileTimers: true, MaxMessageBytesOverride: 4 << 10,
	})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	waitUntil(t, "ready", r.Ready)
	require.Equal(t, 1, countPrefix(p.Calls(), "Reconcile"), "startup's, under the cap")
	for i := range 20 {
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e"+strconv.Itoa(i), 1, "activated", "active", "slack-channel:#platform-a")).Status)
	}
	waitUntil(t, "applied", func() bool { return countPrefix(p.Calls(), "Apply:") == 20 })

	r.Reconcile(t.Context(), "slack", true)
	assert.Equal(t, 1, countPrefix(p.Calls(), "Reconcile"), "not sent")
	assert.Equal(t, 1.0, testutil.ToFloat64(r.metrics.tooLarge.WithLabelValues("slack", MethodReconcile)))
	var logged map[string]any
	require.NoError(t, json.Unmarshal([]byte(strings.TrimSpace(logs.String())), &logged), logs.String())
	assert.Equal(t, "error", logged["@level"])
	assert.Equal(t, MethodReconcile, logged["method"])
	assert.EqualValues(t, 20, logged["effects"])
	assert.EqualValues(t, 4<<10, logged["cap"])
	assert.Greater(t, logged["bytes"], float64(4<<10))

	_, err := r.helperFor("slack").ListEffects(t.Context(), &proto.ListEffectsRequest{})
	assert.Equal(t, codes.ResourceExhausted, status.Code(err))
	assert.Equal(t, 1.0, testutil.ToFloat64(r.metrics.tooLarge.WithLabelValues("slack", MethodListEffects)))
}
