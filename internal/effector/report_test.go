package effector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

// funcReporter reports through fn and records every attempt.
type funcReporter struct {
	mu       sync.Mutex
	attempts []reportAttempt
	fn       func(n int, id string, gen int64, res *proto.Result) error
}

type reportAttempt struct {
	id  string
	gen int64
	res *proto.Result
}

func (r *funcReporter) Report(_ context.Context, id string, gen int64, res *proto.Result, _ time.Time) error {
	r.mu.Lock()
	r.attempts = append(r.attempts, reportAttempt{id, gen, res})
	n := len(r.attempts)
	fn := r.fn
	r.mu.Unlock()
	if fn == nil {
		return nil
	}
	return fn(n, id, gen, res)
}

func (r *funcReporter) Attempts() []reportAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]reportAttempt(nil), r.attempts...)
}

func mustStruct(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func appliedOf(t *testing.T, e *Entry) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(e.Doc, &doc); err != nil {
		t.Fatal(err)
	}
	a, _ := doc["applied"].(map[string]any)
	return a
}

// an accepted report is merged into the held entry's applied block, so replays
// (and Reconcile) give the plugin the current refs. Unknown document fields are kept.
func TestRuntime_AcceptedReportMergesApplied(t *testing.T) {
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		return &proto.Result{Status: ef.StatusApplied, Links: []*proto.Link{{Rel: "message", Href: "https://x/1"}},
			Refs: mustStruct(t, map[string]any{"ts": "1.1", "gone": nil})}, nil
	}}
	rep := &funcReporter{}
	r, _ := newTestRuntime(t, p, rep)

	raw := `{"id":"e1","generation":2,"transition":"activated","state":"active","future-field":{"x":1},
		"rule":{"id":"r","name":"R","kind":"state"},"action":{"effector-action":"notify-platform","effect":"notify"},
		"target":{"identity":"slack-channel:#platform-a"},"trigger":{"subjects":[]},
		"applied":{"generation":1,"status":"applied","refs":{"gone":"x","keep":"y"},"links":[{"rel":"old","href":"https://x/0"}]}}`
	e, err := ParseEntry(json.RawMessage(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Accept(e); got.Status != http.StatusAccepted {
		t.Fatalf("accept: %+v", got)
	}
	waitUntil(t, "merged", func() bool {
		held, _ := r.Store().Get("e1")
		return held.AppliedGeneration() == 2
	})
	held, _ := r.Store().Get("e1")
	applied := appliedOf(t, held)
	refs, _ := applied["refs"].(map[string]any)
	if refs["ts"] != "1.1" || refs["keep"] != "y" || refs["gone"] != nil || len(refs) != 2 {
		t.Fatalf("refs = %v, want ts and keep (gone removed)", refs)
	}
	if links, _ := json.Marshal(applied["links"]); !strings.Contains(string(links), "https://x/1") || strings.Contains(string(links), "https://x/0") {
		t.Fatalf("links = %s", links)
	}
	if applied["status"] != "applied" || !strings.Contains(string(held.Doc), `"future-field":{"x":1}`) {
		t.Fatalf("doc = %s", held.Doc)
	}
	if held.Generation() != 2 {
		t.Fatalf("generation changed: %d", held.Generation())
	}
}

// a report that fails is retried with backoff independently of the plugin call,
// and the effect is dropped (final status) only once the API accepted it.
func TestRuntime_FailedReportIsRetried(t *testing.T) {
	p := &fakePlugin{}
	release := make(chan struct{})
	rep := &funcReporter{fn: func(n int, _ string, _ int64, _ *proto.Result) error {
		if n < 3 {
			return errors.New("api unreachable")
		}
		<-release
		return nil
	}}
	r, _ := newTestRuntime(t, p, rep)
	r.Accept(effectDoc("e1", 3, "cleared", "inactive", "slack-channel:#platform-a"))
	waitUntil(t, "third attempt", func() bool { return len(rep.Attempts()) == 3 })
	if _, ok := r.Store().Get("e1"); !ok {
		t.Fatal("effect dropped before the API accepted its final status")
	}
	close(release)
	waitUntil(t, "dropped", func() bool { _, ok := r.Store().Get("e1"); return !ok })
	if n := countPrefix(p.Calls(), "Clear:e1"); n != 1 {
		t.Fatalf("Clear ran %d times: report retries must not call the plugin again", n)
	}

	// 409 and 404 are not retried.
	stale := &funcReporter{fn: func(int, string, int64, *proto.Result) error { return ErrStaleReport }}
	r2, _ := newTestRuntime(t, &fakePlugin{}, stale)
	r2.Accept(effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-a"))
	waitUntil(t, "attempt", func() bool { return len(stale.Attempts()) == 1 })
	time.Sleep(50 * time.Millisecond)
	if n := len(stale.Attempts()); n != 1 {
		t.Fatalf("a stale report was retried: %d attempts", n)
	}
}

// deliveries at or below the generation of an effect dropped after a final
// status are answered 409, for the TTL.
func TestStore_RemembersDroppedGenerations(t *testing.T) {
	now := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	s := NewStore()
	s.Now = func() time.Time { return now }
	s.Offer(effectDoc("e1", 3, "cleared", "inactive", "x:y"))
	s.Remove("e1", 3)
	for _, gen := range []int64{2, 3} {
		if got := s.Offer(effectDoc("e1", gen, "cleared", "inactive", "x:y")); got != OfferStale {
			t.Fatalf("gen %d after drop: %v, want stale", gen, got)
		}
	}
	if s.Replace([]*Entry{effectDoc("e1", 3, "cleared", "inactive", "x:y")}, s.Mark()); s.Len() != 0 {
		t.Fatal("a fetch racing the drop brought the effect back")
	}
	now = now.Add(26 * time.Hour)
	if got := s.Offer(effectDoc("e1", 3, "cleared", "inactive", "x:y")); got != OfferStored {
		t.Fatalf("after the TTL: %v", got)
	}
	s.Remove("e1", 3)
	if got := s.Offer(effectDoc("e1", 4, "activated", "active", "x:y")); got != OfferStored {
		t.Fatalf("a newer generation: %v", got)
	}

	r, _ := newTestRuntime(t, &fakePlugin{}, &recordingReporter{})
	r.Accept(effectDoc("e9", 2, "cleared", "inactive", "slack-channel:#platform-a"))
	waitUntil(t, "dropped", func() bool { _, ok := r.Store().Get("e9"); return !ok })
	if got := r.Accept(effectDoc("e9", 2, "cleared", "inactive", "slack-channel:#platform-a")); got.Status != http.StatusConflict {
		t.Fatalf("redelivery of a dropped generation: %+v", got)
	}
}

// reports for one effect are sent in order; one made while another is in flight
// waits, and later ones replace it (carrying the refs over).
func TestRuntime_ReportsAreSerializedPerEffect(t *testing.T) {
	release := make(chan struct{})
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		return &proto.Result{Status: ef.StatusInProgress}, nil
	}}
	rep := &funcReporter{fn: func(n int, _ string, _ int64, _ *proto.Result) error {
		if n == 1 {
			<-release
		}
		return nil
	}}
	r, _ := newTestRuntime(t, p, rep)
	r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a"))
	waitUntil(t, "first report in flight", func() bool { return len(rep.Attempts()) == 1 })
	h := r.helperFor("slack")
	for _, res := range []*proto.Result{
		{Status: ef.StatusWaiting, Refs: mustStruct(t, map[string]any{"a": "1"})},
		{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"b": "2"})},
	} {
		if _, err := h.ReportStatus(t.Context(), &proto.ReportStatusRequest{EffectId: "e1", Generation: 1, Result: res}); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(rep.Attempts()); n != 1 {
		t.Fatalf("%d reports sent while the first was in flight", n)
	}
	close(release)
	waitUntil(t, "second report", func() bool { return len(rep.Attempts()) == 2 })
	time.Sleep(20 * time.Millisecond)
	got := rep.Attempts()
	if len(got) != 2 || got[0].res.GetStatus() != ef.StatusInProgress || got[1].res.GetStatus() != ef.StatusApplied {
		t.Fatalf("reports out of order: %v", got)
	}
	if refs := got[1].res.GetRefs().AsMap(); refs["a"] != "1" || refs["b"] != "2" {
		t.Fatalf("coalesced refs = %v", refs)
	}
}

// TestRuntime_FinalStatusesDropEffects: once the API accepted a final status (a finished or
// inactive state effect applied, any final status of an event), the effect is dropped.
func TestRuntime_FinalStatusesDropEffects(t *testing.T) {
	rep := &recordingReporter{}
	r, _ := newTestRuntime(t, &fakePlugin{}, rep)
	for i, tr := range []struct{ id, transition, state string }{
		{"active", "activated", "active"}, {"finished", "finished", "finished"}, {"cleared", "cleared", "inactive"},
		{"event", "occurred", "occurred"},
	} {
		r.Accept(effectDoc(tr.id, int64(i+1), tr.transition, tr.state, "slack-channel:#platform-a"))
	}
	waitUntil(t, "reports", func() bool { return len(rep.Reports()) == 4 })
	waitUntil(t, "final effects dropped", func() bool { return r.Store().Len() == 1 })
	_, ok := r.Store().Get("active")
	assert.True(t, ok, "an active effect stays held")
}

func TestRuntime_HelperReportStatusAndListEffects(t *testing.T) {
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		return &proto.Result{Status: ef.StatusInProgress}, nil
	}}
	rep := &recordingReporter{}
	r, _ := newTestRuntime(t, p, rep)
	r.Accept(effectDoc("e1", 2, "activated", "active", "slack-channel:#platform-a"))
	waitUntil(t, "in-progress", func() bool { return len(rep.Reports()) == 1 })

	h := r.helperFor("slack")
	ctx := t.Context()
	_, err := h.ReportStatus(ctx, &proto.ReportStatusRequest{EffectId: "e1", Generation: 1, Result: &proto.Result{Status: ef.StatusApplied}})
	require.NoError(t, err, "an older generation is dropped, not an error")
	_, err = h.ReportStatus(ctx, &proto.ReportStatusRequest{EffectId: "e1", Generation: 2, Result: &proto.Result{Status: ef.StatusWaiting, Message: "pr"}})
	require.NoError(t, err)
	for name, req := range map[string]*proto.ReportStatusRequest{
		"unknown effect":   {EffectId: "nope", Generation: 2, Result: &proto.Result{Status: ef.StatusWaiting}},
		"no result":        {EffectId: "e1", Generation: 2},
		"unknown status":   {EffectId: "e1", Generation: 2, Result: &proto.Result{Status: "done"}},
		"newer generation": {EffectId: "e1", Generation: 3, Result: &proto.Result{Status: ef.StatusApplied}},
	} {
		_, err := h.ReportStatus(ctx, req)
		assert.Error(t, err, name)
	}
	_, err = r.helperFor("other").ReportStatus(ctx, &proto.ReportStatusRequest{EffectId: "e1", Generation: 2, Result: &proto.Result{Status: ef.StatusApplied}})
	assert.Error(t, err, "another plugin's effect")
	waitUntil(t, "waiting report", func() bool { return len(rep.Reports()) >= 2 })
	time.Sleep(20 * time.Millisecond)
	assert.Equal(t, []string{"e1:2:in-progress:", "e1:2:waiting:pr"}, rep.Reports())

	list, err := h.ListEffects(ctx, &proto.ListEffectsRequest{Target: "slack-channel:#platform-a"})
	require.NoError(t, err)
	require.Len(t, list.GetEffects(), 1)
	assert.Equal(t, "short", list.GetEffects()[0].GetActionConfig().GetFields()["template"].GetStringValue())
	list, err = h.ListEffects(ctx, &proto.ListEffectsRequest{Action: "other"})
	require.NoError(t, err)
	assert.Empty(t, list.GetEffects())
	// A held effect whose target the config refuses (a fetched one, say) is never listed.
	r.Store().Offer(effectDoc("e-excluded", 1, "activated", "active", "slack-channel:#platform-exec"))
	list, err = h.ListEffects(ctx, &proto.ListEffectsRequest{})
	require.NoError(t, err)
	require.Len(t, list.GetEffects(), 1)
	assert.Contains(t, string(list.GetEffects()[0].GetEffectDocument()), `"id":"e1"`)
	_, err = h.Observe(ctx, &proto.ObserveRequest{})
	assert.Error(t, err, "Observe is not in phase 1")
}

// TestRuntime_APIReporter: results reach PUT /api/agent/effects/{id}/status with links and
// refs (a null ref is sent as null, to remove it); a 409 is not retried.
func TestRuntime_APIReporter(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{apiEffect("e-behind", 2, 1, "updated", "active"), apiEffect("conflict", 2, 1, "updated", "active")}
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		return &proto.Result{Status: ef.StatusApplied, Links: []*proto.Link{{Rel: "message", Href: "https://slack.example/m", Title: "Message"}},
			Refs: mustStruct(t, map[string]any{"ts": "9.9", "old": nil})}, nil
	}}
	r, _ := newAPIRuntime(t, p, f, Options{ReportRetryBase: 5 * time.Millisecond})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	waitUntil(t, "reported", func() bool { return len(f.Statuses()) == 2 })
	time.Sleep(30 * time.Millisecond)
	assert.ElementsMatch(t, []string{"e-behind:2:applied", "conflict:2:applied"}, f.Statuses(), "a 409 is not retried")

	f.mu.Lock()
	var body map[string]any
	for _, b := range f.statusBodies {
		if b["generation"].(float64) == 2 && strings.Contains(mustJSON(t, b["links"]), "slack.example") {
			body = b
		}
	}
	f.mu.Unlock()
	require.NotNil(t, body)
	refs, ok := body["refs"].(map[string]any)
	require.True(t, ok, "refs = %v", body["refs"])
	assert.Equal(t, "9.9", refs["ts"])
	v, has := refs["old"]
	assert.True(t, has, "a null ref is sent as null")
	assert.Nil(t, v)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

// resyncGateAPI answers the first raw list (startup) at once; a later one closes read (the
// API has read the effects) and waits for release.
type resyncGateAPI struct {
	rawAPI
	lists atomic.Int32
	read  chan struct{}
}

func (f *resyncGateAPI) ListAllEffectsRaw(ctx context.Context, plugin, state string) ([]json.RawMessage, error) {
	if f.lists.Add(1) == 1 {
		return f.docs, nil
	}
	close(f.read)
	return f.rawAPI.ListAllEffectsRaw(ctx, plugin, state)
}

// TestRuntime_ResyncKeepsAReportAcceptedDuringItsFetch: a resync whose fetch read an effect
// before a report for it was accepted doesn't undo the report: the held entry and the
// resync's Reconcile keep the reported refs.
func TestRuntime_ResyncKeepsAReportAcceptedDuringItsFetch(t *testing.T) {
	doc := `{"id":"e1","generation":1,"transition":"activated","state":"active",` +
		`"rule":{"id":"r","name":"R","kind":"state"},"action":{"effector-action":"notify-platform","effect":"notify"},` +
		`"target":{"identity":"slack-channel:#platform-a"},"trigger":{"subjects":[]},` +
		`"applied":{"generation":1,"status":"in-progress","refs":{"ts":"1.1"}}}`
	api := &resyncGateAPI{rawAPI: rawAPI{release: make(chan struct{}), docs: []json.RawMessage{json.RawMessage(doc)}}, read: make(chan struct{})}
	var mu sync.Mutex
	var reconciled []map[string]any // the applied block of each reconciled e1
	p := &fakePlugin{reconcile: func(req *proto.ReconcileRequest) *proto.ReconcileResponse {
		mu.Lock()
		defer mu.Unlock()
		for _, e := range req.GetEffects() {
			reconciled = append(reconciled, appliedOf(t, &Entry{Doc: e.GetEffectDocument()}))
		}
		return &proto.ReconcileResponse{}
	}}
	r := New(Options{Launcher: &fakeLauncher{plugin: p}, API: func() API { return api },
		SkipListenerForTests: true, DisableReconcileTimers: true, BootstrapRetryBase: 10 * time.Millisecond})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	release := sync.OnceFunc(func() { close(api.release) })
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	t.Cleanup(release)
	waitUntil(t, "ready", r.Ready)
	mu.Lock()
	before := len(reconciled)
	mu.Unlock()

	r.Resync()
	<-api.read // the fetch has read e1 with ts 1.1
	p.mu.Lock()
	h := p.helper
	p.mu.Unlock()
	_, err := h.ReportStatus(t.Context(), &proto.ReportStatusRequest{EffectId: "e1", Generation: 1,
		Result: &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"ts": "2.2"})}})
	require.NoError(t, err)
	waitUntil(t, "the report merged", func() bool {
		held, _ := r.Store().Get("e1")
		return appliedOf(t, held)["status"] == "applied"
	})

	release()
	waitUntil(t, "the resync's reconcile", func() bool { mu.Lock(); defer mu.Unlock(); return len(reconciled) > before })
	want := map[string]any{"ts": "2.2"}
	held, _ := r.Store().Get("e1")
	assert.Equal(t, want, appliedOf(t, held)["refs"], "held")
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, want, reconciled[len(reconciled)-1]["refs"], "reconciled")
}
