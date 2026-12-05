package effector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	sdktypes "github.com/compliance-framework/api/sdk/types"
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
	mark := s.Mark() // a fetch starts
	s.Remove("e1", 3)
	for _, gen := range []int64{2, 3} {
		if got := s.Offer(effectDoc("e1", gen, "cleared", "inactive", "x:y")); got != OfferStale {
			t.Fatalf("gen %d after drop: %v, want stale", gen, got)
		}
	}
	if s.Replace([]*Entry{effectDoc("e1", 3, "cleared", "inactive", "x:y")}, mark); s.Len() != 0 {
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

// TestRuntime_AFetchAfterADropHoldsWhatTheAPIStillHolds: a 404 on a status report drops
// the effect, though here the API still holds it (a 404 from a proxy, or from an API
// instance mid-rollout). The next startup's fetch (the runtime stopped and started again in
// the same process, which keeps the store) holds and applies it again, and forgets the
// drop, so a redelivery isn't refused. Only a fetch that started before the drop skips it
// (TestStore_RemembersDroppedGenerations) (Z1).
func TestRuntime_AFetchAfterADropHoldsWhatTheAPIStillHolds(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t), answers: map[string][]int{"e1": {http.StatusNotFound}}}
	p := &fakePlugin{}
	r, _ := newAPIRuntime(t, p, f, Options{SkipListenerForTests: true})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	f.mu.Lock()
	f.effects = []map[string]any{apiEffect("e1", 1, 0, "activated", "active")}
	f.mu.Unlock()

	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "dropped on the 404", func() bool {
		_, held := r.Store().Get("e1")
		return !held && countPrefix(f.Statuses(), "e1:1:applied") == 1
	})
	r.Shutdown(t.Context())
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready again", r.Ready)
	waitUntil(t, "held and applied again", func() bool {
		e, held := r.Store().Get("e1")
		return held && !e.Behind()
	})
	assert.Equal(t, 2, countPrefix(p.Calls(), "Apply:e1:1"))
	assert.Equal(t, DeliveryOutcome{Status: http.StatusAccepted}, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")),
		"a redelivery is a duplicate, not refused as dropped")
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

// secondListGateAPI answers the first raw list (the first startup's) at once; a later one
// closes read (the API has read the effects) and waits for release.
type secondListGateAPI struct {
	rawAPI
	lists atomic.Int32
	read  chan struct{}
}

func (f *secondListGateAPI) ListAllEffectsRaw(ctx context.Context, plugin, state string) ([]json.RawMessage, error) {
	if f.lists.Add(1) == 1 {
		return f.docs, nil
	}
	close(f.read)
	return f.rawAPI.ListAllEffectsRaw(ctx, plugin, state)
}

// TestRuntime_StartupKeepsAReportAcceptedDuringItsFetch: a startup fetch that read an effect
// before a report for it was accepted doesn't undo the report: the held entry and the
// startup's Reconcile keep the reported refs. The runtime is stopped and started again in
// the same process (which keeps the store), and the restarted plugin reports through the
// helper while its queue is held for the second startup's fetch.
func TestRuntime_StartupKeepsAReportAcceptedDuringItsFetch(t *testing.T) {
	doc := `{"id":"e1","generation":1,"transition":"activated","state":"active",` +
		`"rule":{"id":"r","name":"R","kind":"state"},"action":{"effector-action":"notify-platform","effect":"notify"},` +
		`"target":{"identity":"slack-channel:#platform-a"},"trigger":{"subjects":[]},` +
		`"applied":{"generation":1,"status":"in-progress","refs":{"ts":"1.1"}}}`
	api := &secondListGateAPI{rawAPI: rawAPI{release: make(chan struct{}), docs: []json.RawMessage{json.RawMessage(doc)}}, read: make(chan struct{})}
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
	r.Shutdown(t.Context())
	mu.Lock()
	before := len(reconciled)
	mu.Unlock()

	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	<-api.read // the second startup's fetch has read e1 with ts 1.1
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
	waitUntil(t, "the startup's reconcile", func() bool { mu.Lock(); defer mu.Unlock(); return len(reconciled) > before })
	want := map[string]any{"ts": "2.2"}
	held, _ := r.Store().Get("e1")
	assert.Equal(t, want, appliedOf(t, held)["refs"], "held")
	assert.Equal(t, "applied", appliedOf(t, held)["status"], "the accepted report's status is held, not the fetched one")
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, want, reconciled[len(reconciled)-1]["refs"], "reconciled")
}

// statelessPoster is a plugin that keeps its state only in refs, as wire-interface.md lets
// it: an Apply with no "msg" ref posts a message and returns its ref, one with it updates
// the message and returns no refs. Posts counts the posts.
type statelessPoster struct {
	mu    sync.Mutex
	posts int
	seen  []string // "generation:msg" of each Apply
	// block, when set, holds the Apply of that generation until closed.
	block map[float64]chan struct{}
}

func (s *statelessPoster) apply(_ context.Context, doc map[string]any) (*proto.Result, error) {
	gen, _ := doc["generation"].(float64)
	s.mu.Lock()
	ch := s.block[gen]
	s.mu.Unlock()
	if ch != nil {
		<-ch
	}
	applied, _ := doc["applied"].(map[string]any)
	refs, _ := applied["refs"].(map[string]any)
	msg, _ := refs["msg"].(string)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, strconv.FormatFloat(gen, 'f', -1, 64)+":"+msg)
	if msg != "" {
		return &proto.Result{Status: ef.StatusApplied}, nil // updated in place
	}
	s.posts++
	return &proto.Result{Status: ef.StatusApplied, Refs: mustStructAny(map[string]any{"msg": "m" + strconv.Itoa(s.posts)})}, nil
}

func (s *statelessPoster) Posts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.posts
}

func (s *statelessPoster) Seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seen...)
}

func mustStructAny(m map[string]any) *structpb.Struct {
	s, err := structpb.NewStruct(m)
	if err != nil {
		panic(err)
	}
	return s
}

// reportedRef is the "msg" ref of the last report the API accepted for id ("" when none).
func reportedRef(rep *funcReporter, accepted func(n int) bool, id string) string {
	msg := ""
	for i, a := range rep.Attempts() {
		if a.id == id && accepted(i+1) {
			if v, ok := a.res.GetRefs().GetFields()["msg"]; ok {
				msg = v.GetStringValue()
			}
		}
	}
	return msg
}

// TestRuntime_RefsReachTheNextCallBeforeTheAPIHasThem: the refs a plugin returns reach the
// held effect at once, whatever generation is held by then and whether or not the API has
// accepted the report (X3). A plugin that keeps its state in refs then updates its message
// rather than posting a second one, and the API ends up with the refs even when the report
// that carried them was dropped for a newer generation.
func TestRuntime_RefsReachTheNextCallBeforeTheAPIHasThem(t *testing.T) {
	const target = "slack-channel:#platform-a"

	t.Run("a newer generation delivered during the call", func(t *testing.T) {
		sp := &statelessPoster{block: map[float64]chan struct{}{1: make(chan struct{})}}
		p := &fakePlugin{apply: sp.apply}
		rep := &funcReporter{}
		r, _ := newTestRuntime(t, p, rep)
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", target)).Status)
		waitUntil(t, "g1 running", func() bool { return countPrefix(p.Calls(), "Apply:e1:1") == 1 })
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 2, "activated", "active", target)).Status)
		close(sp.block[1])
		waitUntil(t, "g2 applied", func() bool { return len(sp.Seen()) == 2 })
		assert.Equal(t, []string{"1:", "2:m1"}, sp.Seen(), "Apply(2) gets the refs Apply(1) returned")
		assert.Equal(t, 1, sp.Posts())
		// g1's report is dropped (g2 is held); g2's carries g1's refs.
		waitUntil(t, "g2 reported", func() bool {
			held, _ := r.Store().Get("e1")
			return held.AppliedGeneration() == 2
		})
		assert.Equal(t, "m1", reportedRef(rep, func(int) bool { return true }, "e1"))
	})

	t.Run("a newer generation delivered before the API accepted the report", func(t *testing.T) {
		sp := &statelessPoster{}
		p := &fakePlugin{apply: sp.apply}
		var down atomic.Bool
		down.Store(true)
		rep := &funcReporter{fn: func(int, string, int64, *proto.Result) error {
			if down.Load() {
				return errors.New("503")
			}
			return nil
		}}
		r, _ := newTestRuntime(t, p, rep)
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", target)).Status)
		waitUntil(t, "g1 reported once", func() bool { return len(rep.Attempts()) >= 1 })
		// The API built g2's document without g1's refs: it never accepted g1's report.
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 2, "activated", "active", target)).Status)
		waitUntil(t, "g2 applied", func() bool { return len(sp.Seen()) == 2 })
		assert.Equal(t, []string{"1:", "2:m1"}, sp.Seen(), "Apply(2) gets the refs Apply(1) returned")
		assert.Equal(t, 1, sp.Posts())
		down.Store(false)
		waitUntil(t, "g2 accepted", func() bool {
			held, _ := r.Store().Get("e1")
			return held.AppliedGeneration() == 2
		})
		var last reportAttempt
		for _, a := range rep.Attempts() {
			last = a
		}
		assert.Equal(t, int64(2), last.gen)
		assert.Equal(t, "m1", last.res.GetRefs().GetFields()["msg"].GetStringValue(), "the accepted report carries g1's refs")
	})

	t.Run("a crash replay while the report is pending", func(t *testing.T) {
		sp := &statelessPoster{}
		p := &fakePlugin{apply: sp.apply}
		var down atomic.Bool
		down.Store(true)
		rep := &funcReporter{fn: func(int, string, int64, *proto.Result) error {
			if down.Load() {
				return errors.New("503")
			}
			return nil
		}}
		r, l := newTestRuntime(t, p, rep)
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", target)).Status)
		waitUntil(t, "g1 reported once", func() bool { return len(rep.Attempts()) >= 1 })
		l.lastProc().Kill() // the restart replays what the agent holds
		waitUntil(t, "replayed", func() bool { return len(sp.Seen()) == 2 })
		assert.Equal(t, []string{"1:", "1:m1"}, sp.Seen(), "the replay gets the refs the plugin returned")
		assert.Equal(t, 1, sp.Posts())
		down.Store(false)
		waitUntil(t, "accepted", func() bool {
			held, _ := r.Store().Get("e1")
			return held.AppliedGeneration() == 1
		})
	})

	t.Run("an asynchronous report for an older generation", func(t *testing.T) {
		release := make(chan struct{})
		p := &fakePlugin{apply: func(_ context.Context, doc map[string]any) (*proto.Result, error) {
			if doc["generation"] == float64(2) {
				<-release
			}
			return &proto.Result{Status: ef.StatusApplied}, nil
		}}
		rep := &funcReporter{}
		r, _ := newTestRuntime(t, p, rep)
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", target)).Status)
		require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 2, "activated", "active", target)).Status)
		waitUntil(t, "g2 running", func() bool { return countPrefix(p.Calls(), "Apply:e1:2") == 1 })
		p.mu.Lock()
		h := p.helper
		p.mu.Unlock()
		_, err := h.ReportStatus(t.Context(), &proto.ReportStatusRequest{EffectId: "e1", Generation: 1,
			Result: &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"msg": "m1"})}})
		require.NoError(t, err)
		held, _ := r.Store().Get("e1")
		assert.Equal(t, map[string]any{"msg": "m1"}, appliedOf(t, held)["refs"], "merged into the held g2 at once")
		close(release)
		waitUntil(t, "g2 accepted", func() bool {
			held, _ := r.Store().Get("e1")
			return held.AppliedGeneration() == 2
		})
		assert.Equal(t, "m1", reportedRef(rep, func(int) bool { return true }, "e1"), "g2's report carries them")
	})
}

// TestStore_ProducedRefsOutliveTheAPIsDocuments: the refs a plugin returned stay on the held
// effect over a racing fetch's Replace and a newer generation's document that the API built
// before it accepted them, until a report carrying them is settled.
func TestStore_ProducedRefsOutliveTheAPIsDocuments(t *testing.T) {
	const target = "slack-channel:#platform-a"
	refOf := func(s *Store) any {
		e, _ := s.Get("e1")
		refs, _ := appliedOf(t, e)["refs"].(map[string]any)
		return refs["msg"]
	}
	s := NewStore()
	require.Equal(t, OfferStored, s.Offer(effectDoc("e1", 1, "activated", "active", target)))
	mark := s.Mark() // a full fetch starts, and reads e1 before the API has the refs
	require.NoError(t, s.MergeProduced("e1", 1, &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"msg": "m1"})}))
	held, _ := s.Get("e1")
	assert.Equal(t, int64(1), held.produced)
	s.Replace([]*Entry{effectDoc("e1", 1, "activated", "active", target)}, mark)
	assert.Equal(t, "m1", refOf(s), "kept over a fetch that read the effect before (M5)")
	s.Replace([]*Entry{effectDoc("e1", 1, "activated", "active", target)}, s.Mark())
	assert.Equal(t, "m1", refOf(s), "kept over a later fetch, the API not having accepted them")
	held, _ = s.Get("e1")
	assert.Equal(t, int64(1), held.produced)
	require.Equal(t, OfferStored, s.Offer(effectDoc("e1", 2, "activated", "active", target)))
	assert.Equal(t, "m1", refOf(s), "merged into the newer generation's document")
	res, _ := s.WithLocal("e1", &proto.Result{Status: ef.StatusApplied})
	assert.Equal(t, "m1", res.GetRefs().GetFields()["msg"].GetStringValue(), "carried by the next report")
	// The API accepted that report (2): a document it built before still lacks the refs.
	require.NoError(t, s.MergeApplied("e1", 2, res, time.Now()))
	require.Equal(t, OfferStored, s.Offer(effectDoc("e1", 3, "activated", "active", target)))
	assert.Equal(t, "m1", refOf(s), "merged into a document the API built before it accepted them")
	require.Equal(t, OfferStored, s.Offer(withAppliedDoc(t, effectDoc("e1", 4, "activated", "active", target), 1, ef.StatusApplied, map[string]any{"msg": "m1"})))
	assert.Equal(t, "m1", refOf(s), "a document reflecting a report for generation 1")
	require.Equal(t, OfferStored, s.Offer(effectDoc("e1", 5, "activated", "active", target)))
	assert.Nil(t, refOf(s), "once a document reflected them, the API's document is the record")
	_, local := s.WithLocal("e1", &proto.Result{Status: ef.StatusApplied})
	assert.Nil(t, local)

	// A report the API refused for good settles the record: later reports don't carry it.
	require.NoError(t, s.MergeProduced("e1", 5, &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"msg": "m5"})}))
	_, local = s.WithLocal("e1", &proto.Result{Status: ef.StatusApplied})
	require.NotNil(t, local)
	s.Settle("e1", local)
	res, _ = s.WithLocal("e1", &proto.Result{Status: ef.StatusApplied})
	assert.Nil(t, res.GetRefs())
}

// withAppliedDoc is e's document with an applied block at generation gen with status and
// refs (none when nil), as the API builds it once it has accepted a report for gen.
func withAppliedDoc(t *testing.T, e *Entry, gen int64, status string, refs map[string]any) *Entry {
	t.Helper()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(e.Doc, &doc))
	applied := map[string]any{"generation": gen, "status": status}
	if refs != nil {
		applied["refs"] = refs
	}
	doc["applied"] = applied
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	out, err := ParseEntry(raw)
	require.NoError(t, err)
	return out
}

// TestRuntime_RefsSurviveADocumentBuiltBeforeTheAccept: the API accepts generation 1's
// report, with the refs Apply(1) returned, and then delivers generation 2's document, which
// it built before it accepted the report (no applied block). Apply(2) still gets the refs,
// and the plugin keeping its state only in refs posts once.
func TestRuntime_RefsSurviveADocumentBuiltBeforeTheAccept(t *testing.T) {
	const target = "slack-channel:#platform-a"
	sp := &statelessPoster{}
	p := &fakePlugin{apply: sp.apply}
	rep := &funcReporter{} // accepts every report at once
	r, _ := newTestRuntime(t, p, rep)
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", target)).Status)
	waitUntil(t, "g1 accepted", func() bool {
		held, _ := r.Store().Get("e1")
		return held.AppliedGeneration() == 1
	})
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 2, "updated", "active", target)).Status)
	waitUntil(t, "g2 applied", func() bool { return len(sp.Seen()) == 2 })
	assert.Equal(t, []string{"1:", "2:m1"}, sp.Seen(), "Apply(2) gets the refs Apply(1) returned")
	assert.Equal(t, 1, sp.Posts())

	// Once a document from the API reflects them, the API's document is the record.
	require.Equal(t, http.StatusAccepted, r.Accept(withAppliedDoc(t, effectDoc("e1", 3, "updated", "active", target), 2, ef.StatusApplied, map[string]any{"msg": "m1"})).Status)
	waitUntil(t, "g3 applied", func() bool { return len(sp.Seen()) == 3 })
	assert.Equal(t, "3:m1", sp.Seen()[2])
	_, local := r.Store().WithLocal("e1", &proto.Result{})
	assert.Nil(t, local, "the record is forgotten once reflected")
	assert.Equal(t, 1, sp.Posts())
}

// TestStore_RefsOfARerunOutliveTheGenerationsEarlierStatus: a call that runs a generation
// the API already has a status for (a retry after a failure, a replay after a crash, a call
// a configuration change owed after a restart) returns refs. A document the API built
// before it accepted the report carrying them has an applied block at that generation, but
// not the refs: they are merged into it, over a fetch and a newer generation's document,
// until a document has them.
func TestStore_RefsOfARerunOutliveTheGenerationsEarlierStatus(t *testing.T) {
	const target = "slack-channel:#platform-a"
	refOf := func(s *Store) any {
		e, _ := s.Get("e1")
		refs, _ := appliedOf(t, e)["refs"].(map[string]any)
		return refs["msg"]
	}
	failed1 := func(gen int64) *Entry { // built before the API accepted the rerun's report
		return withAppliedDoc(t, effectDoc("e1", gen, "activated", "active", target), 1, ef.StatusFailed, nil)
	}
	s := NewStore()
	require.Equal(t, OfferStored, s.Offer(failed1(1)))
	require.NoError(t, s.MergeProduced("e1", 1, &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"msg": "m1", "n": 2})}))
	s.Replace([]*Entry{failed1(1)}, s.Mark())
	assert.Equal(t, "m1", refOf(s), "merged into a fetch that read the earlier status")
	require.Equal(t, OfferStored, s.Offer(failed1(2)))
	assert.Equal(t, "m1", refOf(s), "merged into a newer generation's document with the earlier status")

	// A document with some of the refs doesn't reflect them; one with all of them does,
	// whatever its generation or status, its numbers as the API encodes them included.
	require.Equal(t, OfferStored, s.Offer(withAppliedDoc(t, effectDoc("e1", 3, "activated", "active", target), 1, ef.StatusFailed, map[string]any{"msg": "m1"})))
	_, local := s.WithLocal("e1", &proto.Result{})
	require.NotNil(t, local, "n is missing")
	require.Equal(t, OfferStored, s.Offer(withAppliedDoc(t, effectDoc("e1", 4, "activated", "active", target), 2, ef.StatusApplied, map[string]any{"msg": "m1", "n": json.Number("2.0")})))
	_, local = s.WithLocal("e1", &proto.Result{})
	assert.Nil(t, local, "forgotten once reflected")

	// A null ref (a removed key) is reflected by the key's absence.
	require.NoError(t, s.MergeProduced("e1", 4, &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"msg": nil})}))
	require.Equal(t, OfferStored, s.Offer(withAppliedDoc(t, effectDoc("e1", 5, "activated", "active", target), 4, ef.StatusApplied, map[string]any{"msg": "m1", "n": 2})))
	assert.Nil(t, refOf(s), "the removal is merged into a document that still has the key")
	require.Equal(t, OfferStored, s.Offer(withAppliedDoc(t, effectDoc("e1", 6, "activated", "active", target), 4, ef.StatusApplied, map[string]any{"n": 2})))
	_, local = s.WithLocal("e1", &proto.Result{})
	assert.Nil(t, local, "forgotten once the key is gone")

	// Links: reflected when the document has the same ones.
	links := []*proto.Link{{Rel: "message", Href: "https://example.test/m6", Title: "m6"}}
	require.NoError(t, s.MergeProduced("e1", 6, &proto.Result{Status: ef.StatusApplied, Links: links}))
	require.Equal(t, OfferStored, s.Offer(withAppliedDoc(t, effectDoc("e1", 7, "activated", "active", target), 6, ef.StatusApplied, map[string]any{"n": 2})))
	_, local = s.WithLocal("e1", &proto.Result{})
	require.NotNil(t, local, "the links are missing")
	reflected := withAppliedDoc(t, effectDoc("e1", 8, "activated", "active", target), 6, ef.StatusApplied, map[string]any{"n": 2})
	reflected, err := reflected.withApplied(6, &proto.Result{Status: ef.StatusApplied, Links: links}, time.Now())
	require.NoError(t, err)
	require.Equal(t, OfferStored, s.Offer(reflected))
	_, local = s.WithLocal("e1", &proto.Result{})
	assert.Nil(t, local, "forgotten once the document has the links")
}

// TestRuntime_RefsOfARetrySurviveADocumentBuiltBeforeTheAccept: Apply(1) fails and the API
// accepts that status. The retry posts and returns refs, but its report is still pending
// when the API delivers generation 2, built before it accepted that report: its applied
// block is generation 1's failure. Apply(2) still gets the retry's refs, and the plugin
// keeping its state only in refs posts once.
func TestRuntime_RefsOfARetrySurviveADocumentBuiltBeforeTheAccept(t *testing.T) {
	const target = "slack-channel:#platform-a"
	sp := &statelessPoster{}
	var calls atomic.Int32
	p := &fakePlugin{apply: func(ctx context.Context, doc map[string]any) (*proto.Result, error) {
		if calls.Add(1) == 1 {
			return &proto.Result{Status: ef.StatusFailed, Message: "slack is down"}, nil
		}
		return sp.apply(ctx, doc)
	}}
	var down atomic.Bool
	down.Store(true)
	rep := &funcReporter{fn: func(_ int, _ string, _ int64, res *proto.Result) error {
		if res.GetStatus() == ef.StatusApplied && down.Load() {
			return errors.New("503")
		}
		return nil
	}}
	r, _ := newTestRuntime(t, p, rep)
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", target)).Status)
	waitUntil(t, "the retry posted", func() bool { return sp.Posts() == 1 })
	waitUntil(t, "its report attempted", func() bool {
		return reportedRef(rep, func(int) bool { return true }, "e1") == "m1"
	})
	require.Equal(t, http.StatusAccepted, r.Accept(withAppliedDoc(t, effectDoc("e1", 2, "updated", "active", target), 1, ef.StatusFailed, nil)).Status)
	waitUntil(t, "g2 applied", func() bool { return len(sp.Seen()) == 2 })
	assert.Equal(t, []string{"1:", "2:m1"}, sp.Seen(), "Apply(2) gets the refs the retry returned")
	assert.Equal(t, 1, sp.Posts())
	down.Store(false)
	waitUntil(t, "g2 accepted", func() bool {
		held, _ := r.Store().Get("e1")
		return held.AppliedGeneration() == 2
	})
}

// TestRuntime_LinksTheAPIDropsAreNotKept: Apply(1) returns an http link and an https one.
// The API keeps only the https link (ValidLinks) and notes the other in the message. The
// held effect mirrors that at once, a document from the API with the refs and the https
// link settles the local record, and the http link is neither sent again nor given back to
// the plugin.
func TestRuntime_LinksTheAPIDropsAreNotKept(t *testing.T) {
	const target = "slack-channel:#platform-a"
	https := map[string]any{"rel": "ui", "href": "https://chat.example/m1"}
	var mu sync.Mutex
	var seen []any // the applied links each Apply got
	p := &fakePlugin{apply: func(_ context.Context, doc map[string]any) (*proto.Result, error) {
		applied, _ := doc["applied"].(map[string]any)
		mu.Lock()
		seen = append(seen, applied["links"])
		mu.Unlock()
		if doc["generation"] == float64(1) {
			return &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"msg": "m1"}), Links: []*proto.Link{
				{Rel: "thread", Href: "http://chat.example/m1"}, {Rel: "ui", Href: "https://chat.example/m1"}}}, nil
		}
		return &proto.Result{Status: ef.StatusApplied, Message: "updated"}, nil
	}}
	rep := &funcReporter{}
	r, _ := newTestRuntime(t, p, rep)
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", target)).Status)
	waitUntil(t, "g1 accepted", func() bool {
		held, _ := r.Store().Get("e1")
		return held.AppliedGeneration() == 1
	})
	held, _ := r.Store().Get("e1")
	assert.Equal(t, []any{https}, appliedOf(t, held)["links"], "the held effect keeps the links the API keeps")
	assert.Equal(t, "dropped 1 invalid link", appliedOf(t, held)["message"])

	// Generation 2, as the API builds it after accepting that report.
	g2 := withAppliedDoc(t, effectDoc("e1", 2, "updated", "active", target), 1, ef.StatusApplied, map[string]any{"msg": "m1"})
	g2, err := g2.withApplied(1, &proto.Result{Status: ef.StatusApplied, Message: "dropped 1 invalid link",
		Links: []*proto.Link{{Rel: "ui", Href: "https://chat.example/m1"}}}, time.Now())
	require.NoError(t, err)
	require.Equal(t, http.StatusAccepted, r.Accept(g2).Status)
	waitUntil(t, "g2 reported", func() bool { return len(rep.Attempts()) == 2 })
	_, local := r.Store().WithLocal("e1", &proto.Result{})
	assert.Nil(t, local, "the record is settled once a document has what the API keeps")
	last := rep.Attempts()[1]
	assert.Empty(t, last.res.GetLinks(), "g2's report doesn't send the dropped link again")
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, []any{nil, []any{https}}, seen, "the plugin never gets the dropped link back")
}

// TestAPILinks: the links a status report keeps, by the API's rule (StorableStatusReport,
// then ValidLinks): rel and title stored without NUL and with invalid UTF-8 replaced, then
// kept when the rel isn't blank and the href parses as https with a host.
func TestAPILinks(t *testing.T) {
	res := &proto.Result{Links: []*proto.Link{
		{Rel: "ui", Href: "https://chat.example/m1", Title: "M\x001"},
		{Rel: "thread", Href: "http://chat.example/m1"},
		{Rel: " \t", Href: "https://chat.example/m2"},
		{Rel: "\x00", Href: "https://chat.example/m3"},
		{Rel: "nohost", Href: "https:///m4"},
		{Rel: "bad", Href: "https://chat.example/%zz"},
		{Rel: "upper", Href: "HTTPS://chat.example/m5"},
		{Rel: "relative", Href: "/m6"},
	}}
	links, dropped := apiLinks(res)
	assert.Equal(t, []sdktypes.EffectLink{
		{Rel: "ui", Href: "https://chat.example/m1", Title: "M1"},
		{Rel: "upper", Href: "HTTPS://chat.example/m5"},
	}, links)
	assert.Equal(t, 6, dropped)
	links, dropped = apiLinks(&proto.Result{})
	assert.Nil(t, links)
	assert.Zero(t, dropped)

	// Only dropped links: the record keeps no links, and is settled by the refs alone.
	s := NewStore()
	require.Equal(t, OfferStored, s.Offer(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")))
	require.NoError(t, s.MergeProduced("e1", 1, &proto.Result{Status: ef.StatusApplied, Refs: mustStruct(t, map[string]any{"msg": "m1"}),
		Links: []*proto.Link{{Rel: "ui", Href: "https://chat.example/m1"}}}))
	require.NoError(t, s.MergeProduced("e1", 1, &proto.Result{Status: ef.StatusApplied, Links: []*proto.Link{{Rel: "thread", Href: "http://chat.example/m1"}}}))
	held, _ := s.Get("e1")
	assert.Equal(t, []any{}, appliedOf(t, held)["links"], "the API keeps no links from that result")
	res2, local := s.WithLocal("e1", &proto.Result{})
	require.NotNil(t, local)
	assert.Empty(t, res2.GetLinks())
	require.Equal(t, OfferStored, s.Offer(withAppliedDoc(t, effectDoc("e1", 2, "activated", "active", "slack-channel:#platform-a"), 1, ef.StatusApplied, map[string]any{"msg": "m1"})))
	_, local = s.WithLocal("e1", &proto.Result{})
	assert.Nil(t, local)
}
