package effector

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/sdk"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeAgentToken is the agent JWT fakeAPI issues, for the agent testAgentID (unsigned: the
// agent doesn't check the signature).
var fakeAgentToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." +
	base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"compliance-framework","sub":"client","token_kind":"agent","agent_id":"`+testAgentID+`"}`)) +
	".c2lnbmF0dXJl"

// fakeAPI follows wire-interface.md and the sdk's shapes for the agent effector routes.
type fakeAPI struct {
	t      *testing.T
	signer *testSigner

	mu           sync.Mutex
	effects      []map[string]any  // what GET /api/agent/effects returns
	rawEffects   []json.RawMessage // returned as is after effects, on the last page
	registration map[string]any
	registered   int
	statuses     []string // "id:gen:status"
	statusBodies []map[string]any
	lists        int  // GET /api/agent/effects requests
	resync       bool // the heartbeat response asks for a resync, as an API before the resync was removed did
	// answers scripts the status route per effect ID: the HTTP status of each attempt in
	// turn, 204 once used up; 0 closes the connection (a network error).
	answers map[string][]int
}

func (f *fakeAPI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/auth/agent/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fakeAgentToken, "token_type": "Bearer", "expires_in": 3600})
	})
	mux.HandleFunc("PUT /api/agent/instances/{id}/effector", func(w http.ResponseWriter, r *http.Request) {
		f.checkAuth(r)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.registration, f.registered = body, f.registered+1
		f.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
			"revision":      3,
			"delivery-keys": []any{map[string]any{"kid": "k1", "alg": "Ed25519", "public-key": f.signer.key("k1").PublicKey, "status": "current"}},
		}})
	})
	mux.HandleFunc("GET /api/agent/effects", func(w http.ResponseWriter, r *http.Request) {
		f.checkAuth(r)
		f.mu.Lock()
		f.lists++
		all := make([]any, 0, len(f.effects)+len(f.rawEffects))
		for _, e := range f.effects {
			all = append(all, e)
		}
		for _, e := range f.rawEffects {
			all = append(all, e)
		}
		f.mu.Unlock()
		// Two pages: one effect on the first, the rest on the second.
		page, next := all, ""
		if r.URL.Query().Get("cursor") == "" && len(all) > 1 {
			page, next = all[:1], "c1"
		} else if r.URL.Query().Get("cursor") == "c1" {
			page = all[1:]
		}
		meta := map[string]any{}
		if next != "" {
			meta["next-cursor"] = next
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": page, "meta": meta})
	})
	mux.HandleFunc("PUT /api/agent/effects/{id}/status", func(w http.ResponseWriter, r *http.Request) {
		f.checkAuth(r)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		id := r.PathValue("id")
		f.mu.Lock()
		f.statuses = append(f.statuses, id+":"+strconv.Itoa(int(body["generation"].(float64)))+":"+body["status"].(string))
		f.statusBodies = append(f.statusBodies, body)
		code := http.StatusNoContent
		if script := f.answers[id]; len(script) > 0 {
			code, f.answers[id] = script[0], script[1:]
		}
		f.mu.Unlock()
		switch {
		case id == "conflict":
			w.WriteHeader(http.StatusConflict)
		case code == 0:
			conn, _, err := http.NewResponseController(w).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		case code >= 300:
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"errors":{"body":"refused"}}`))
		default:
			w.WriteHeader(code)
		}
	})
	mux.HandleFunc("POST /api/agent/heartbeat", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		resync := f.resync
		f.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"effector": map[string]any{
			"resync":        resync,
			"delivery_keys": []any{map[string]any{"kid": "k1", "alg": "Ed25519", "public_key": f.signer.key("k1").PublicKey, "status": "current"}},
		}})
	})
	return mux
}

func (f *fakeAPI) checkAuth(r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+fakeAgentToken || r.Header.Get(sdktypes.EffectorProtocolHeader) != "1" {
		f.t.Errorf("%s %s: auth %q protocol %q", r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get(sdktypes.EffectorProtocolHeader))
	}
}

func (f *fakeAPI) Lists() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lists
}

func (f *fakeAPI) Statuses() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.statuses...)
}

func apiEffect(id string, gen, applied int64, transition, state string) map[string]any {
	e := map[string]any{
		"id": id, "generation": gen, "transition": transition, "state": state,
		"rule":       map[string]any{"id": "r1", "name": "Rule", "kind": "state"},
		"action":     map[string]any{"rule-action-id": "ra1", "effector-action": "notify-platform", "effect": "notify"},
		"target":     map[string]any{"identity": "slack-channel:#platform-a", "scheme": "slack-channel", "value": "#platform-a"},
		"trigger":    map[string]any{"source": "evidence", "subjects": []any{}, "event": nil},
		"exceptions": []any{},
	}
	if applied > 0 {
		e["applied"] = map[string]any{"generation": applied, "status": "applied", "refs": map[string]any{"ts": "1.2"}}
	}
	return e
}

// newAPIRuntime returns a runtime (not started) whose API is f through the SDK, wired as the
// agent wires it (NewSDKAPI, HeaderClient), so f checks every request's auth and protocol
// header, the raw effects list's included.
func newAPIRuntime(t *testing.T, p *fakePlugin, f *fakeAPI, opts Options) (*Runtime, *sdk.Client) {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	client := sdk.NewClient(HeaderClient(srv.Client()), &sdk.Config{BaseURL: srv.URL, AgentAuth: &sdk.AgentAuthConfig{
		ClientID: "123e4567-e89b-12d3-a456-426614174000", ClientSecret: "s",
	}})
	if opts.Launcher == nil {
		opts.Launcher = &fakeLauncher{plugin: p}
	}
	api := NewSDKAPI(client.Effector, client.NewRequest)
	opts.API = func() API { return api }
	opts.InstanceID = uuid.MustParse("7d3f7a4e-8a68-4f57-9a8f-3b8f0b9d6c11")
	opts.BootstrapRetryBase = 10 * time.Millisecond
	opts.DisableReconcileTimers = true
	r := New(opts)
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	return r, client
}

// TestRuntime_RegisterFetchHeartbeat covers registration, the paged startup fetch, a signed
// delivery through the listener with the registered keys, and the heartbeat block.
func TestRuntime_RegisterFetchHeartbeat(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	f.effects = []map[string]any{
		apiEffect("e-behind", 2, 1, "updated", "active"),
		apiEffect("e-current", 1, 1, "activated", "active"),
		apiEffect("e-cleared", 3, 2, "cleared", "inactive"),
	}
	p := &fakePlugin{}
	r, client := newAPIRuntime(t, p, f, Options{})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)

	// Registration: base URL, actions with the plugin's schemes and default on-clear, no config.
	f.mu.Lock()
	reg, _ := json.Marshal(f.registration)
	f.mu.Unlock()
	for _, want := range []string{`"base-url":"https://agent.example.test"`, `"name":"notify-platform"`, `"on-clear":"resolve"`,
		`"target-schemes":[{"name":"slack-channel"`, `"include":["slack-channel:#platform-*"]`, `"rule-kinds":["state","event"]`, `"plugin":"slack"`} {
		assert.Contains(t, string(reg), want)
	}
	assert.NotContains(t, string(reg), "template", "action config is never sent")
	assert.Equal(t, int64(3), r.Revision())
	assert.True(t, r.Verifier().HasKeys())
	assert.False(t, r.LastContact().IsZero())

	// Startup fetch, both pages; e-behind applied (the accepted status merged in), e-cleared
	// cleared and dropped.
	waitUntil(t, "startup reports accepted", func() bool {
		held, ok := r.Store().Get("e-behind")
		return r.Store().Len() == 2 && ok && !held.Behind()
	})

	// A delivery signed with the registered key, through the listener.
	now := time.Now().Unix()
	raw, _ := json.Marshal(map[string]any{"type": "effect.apply", "agent-id": testAgentID, "effect": apiEffect("e-new", 1, 0, "activated", "active")})
	req, _ := http.NewRequest(http.MethodPost, "http://"+r.ListenAddr()+"/v1/webhook", bytes.NewReader(raw))
	req.Header.Set(HeaderWebhookID, "dlv-1")
	req.Header.Set(HeaderWebhookTimestamp, strconv.FormatInt(now, 10))
	req.Header.Set(HeaderWebhookSignature, f.signer.sign("dlv-1", now, raw))
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusAccepted, resp.StatusCode)
	waitUntil(t, "delivery reported", func() bool { return countPrefix(f.Statuses(), "e-new:1:applied") == 1 })

	// The heartbeat block, and the response's delivery keys.
	block := r.HeartbeatBlock()
	require.NotNil(t, block)
	assert.Equal(t, int64(3), block.RegistrationRevision)
	hb, err := client.Heartbeat.Send(t.Context(), sdktypes.Heartbeat{UUID: uuid.New(), CreatedAt: time.Now(), Effector: block})
	require.NoError(t, err)
	r.HandleHeartbeat(hb)
	assert.True(t, r.Verifier().HasKeys())
}

// TestRuntime_DeliveriesForAnotherAgentDontReachThePlugin: the runtime learns its agent's ID
// from the token its registration was accepted with, and a signed delivery addressed to
// another agent (as one captured at another agent and replayed here would be) is answered
// 421 wrong-recipient: the effect isn't held and the plugin isn't called.
func TestRuntime_DeliveriesForAnotherAgentDontReachThePlugin(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t)}
	p := &fakePlugin{}
	r, _ := newAPIRuntime(t, p, f, Options{})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	assert.Equal(t, testAgentID, r.AgentID(), "the registration token's agent_id")

	deliver := func(id, agentID string) (int, string) {
		raw, _ := json.Marshal(map[string]any{"type": "effect.apply", "agent-id": agentID, "effect": apiEffect(id, 1, 0, "activated", "active")})
		now := time.Now().Unix()
		req, _ := http.NewRequest(http.MethodPost, "http://"+r.ListenAddr()+"/v1/webhook", bytes.NewReader(raw))
		req.Header.Set(HeaderWebhookID, "dlv-"+id)
		req.Header.Set(HeaderWebhookTimestamp, strconv.FormatInt(now, 10))
		req.Header.Set(HeaderWebhookSignature, f.signer.sign("dlv-"+id, now, raw))
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	code, body := deliver("e-other", "0b6f1d2e-3c4a-4c1e-9a77-5d0c3b8e2f4a")
	assert.Equal(t, http.StatusMisdirectedRequest, code, body)
	assert.Contains(t, body, "wrong-recipient")
	code, body = deliver("e-own", testAgentID)
	assert.Equal(t, http.StatusAccepted, code, body)
	waitUntil(t, "the own delivery applied", func() bool { return countPrefix(f.Statuses(), "e-own:1:applied") == 1 })
	assert.Zero(t, countPrefix(p.Calls(), "Apply:e-other"), "calls = %v", p.Calls())
	_, held := r.Store().Get("e-other")
	assert.False(t, held, "a delivery for another agent isn't held")
}

// TestRuntime_EffectsAreFetchedAtStartupOnly: the agent fetches its effects at startup and
// never again. The heartbeat block carries the registration revision alone (no held digest),
// and a heartbeat response asking for a resync, as an API before the resync was removed
// could send, fetches nothing.
func TestRuntime_EffectsAreFetchedAtStartupOnly(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t), resync: true}
	f.effects = []map[string]any{apiEffect("e1", 1, 1, "activated", "active")}
	p := &fakePlugin{}
	r, client := newAPIRuntime(t, p, f, Options{SkipListenerForTests: true})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)
	require.Equal(t, 1, f.Lists(), "the startup fetch")
	reconciles := countPrefix(p.Calls(), "Reconcile")

	block := r.HeartbeatBlock()
	raw, err := json.Marshal(block)
	require.NoError(t, err)
	assert.JSONEq(t, `{"registration_revision":3}`, string(raw), "the heartbeat's effector block")
	for range 3 {
		hb, err := client.Heartbeat.Send(t.Context(), sdktypes.Heartbeat{UUID: uuid.New(), CreatedAt: time.Now(), Effector: block})
		require.NoError(t, err)
		r.HandleHeartbeat(hb)
	}
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, 1, f.Lists(), "a heartbeat never fetches the effects again")
	assert.Equal(t, reconciles, countPrefix(p.Calls(), "Reconcile"), "nor reconciles: %v", p.Calls())
}

// rawAPI is an in-process API with a raw effects list that blocks until released.
type rawAPI struct {
	release chan struct{}
	docs    []json.RawMessage
}

func (f *rawAPI) Register(context.Context, uuid.UUID, sdktypes.EffectorRegistration) (*sdktypes.EffectorRegistrationResult, error) {
	return &sdktypes.EffectorRegistrationResult{Revision: 1}, nil
}

func (f *rawAPI) ListAllEffects(context.Context, string, string) ([]sdktypes.Effect, error) {
	return nil, errors.New("the raw list must be used")
}

func (f *rawAPI) ListAllEffectsRaw(ctx context.Context, _, _ string) ([]json.RawMessage, error) {
	select {
	case <-f.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return f.docs, nil
}

func (f *rawAPI) ReportStatus(context.Context, string, sdktypes.EffectStatusReport) error {
	return nil
}

// TestRuntime_HeartbeatWaitsForFetchAndFetchKeepsRawDocuments: no heartbeat block before
// the startup fetch; fetched documents are kept as the API sent them (fields the SDK
// doesn't know survive).
func TestRuntime_HeartbeatWaitsForFetchAndFetchKeepsRawDocuments(t *testing.T) {
	doc := `{"id":"e1","generation":1,"transition":"activated","state":"active","future-field":[1,2],` +
		`"rule":{"id":"r","name":"R","kind":"state"},"action":{"effector-action":"notify-platform","effect":"notify","max-repeats":3},` +
		`"target":{"identity":"slack-channel:#platform-a"},"trigger":{"subjects":[]},"applied":{"generation":1,"status":"applied"}}`
	api := &rawAPI{release: make(chan struct{}), docs: []json.RawMessage{json.RawMessage(doc)}}
	r := New(Options{Launcher: &fakeLauncher{plugin: &fakePlugin{}}, API: func() API { return api },
		SkipListenerForTests: true, BootstrapRetryBase: 10 * time.Millisecond})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	time.Sleep(30 * time.Millisecond)
	assert.Nil(t, r.HeartbeatBlock(), "no block before the startup fetch")
	assert.False(t, r.Ready())

	close(api.release)
	waitUntil(t, "ready", r.Ready)
	require.NotNil(t, r.HeartbeatBlock())
	held, _ := r.Store().Get("e1")
	assert.Equal(t, doc, string(held.Doc))
}

func TestSDKAPI_ListAllEffectsRaw(t *testing.T) {
	pages := map[string]string{
		"":   `{"data":[{"id":"a","x-new":1}],"meta":{"next-cursor":"c1"}}`,
		"c1": `{"data":[{"id":"b"}],"meta":{}}`,
		"c2": `{"data":[],"meta":{"next-cursor":"c2"}}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/effects" || r.URL.Query().Get("state") == "broken" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		cursor := r.URL.Query().Get("cursor")
		if r.URL.Query().Get("plugin") == "loop" && cursor == "" {
			cursor = "c2"
		}
		_, _ = w.Write([]byte(pages[cursor]))
	}))
	defer srv.Close()
	api := NewSDKAPI(nil, func(ctx context.Context, method, path string, _ io.Reader) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
		if err != nil {
			return nil, err
		}
		return http.DefaultClient.Do(req)
	}).(RawEffectLister)
	docs, err := api.ListAllEffectsRaw(t.Context(), "", "")
	require.NoError(t, err)
	require.Len(t, docs, 2)
	assert.JSONEq(t, `{"id":"a","x-new":1}`, string(docs[0]))
	assert.JSONEq(t, `{"id":"b"}`, string(docs[1]))

	_, err = api.ListAllEffectsRaw(t.Context(), "loop", "")
	assert.ErrorContains(t, err, "repeated cursor")
	_, err = api.ListAllEffectsRaw(t.Context(), "", "broken")
	var statusErr *sdk.APIStatusError
	assert.ErrorAs(t, err, &statusErr)
}

// TestSDKAPI_EachPageGetsItsOwnDeadline: every page of the effects list gets the page
// deadline, so a list of 8 pages taking 40 s each (scaled down: 50 ms, with a 250 ms page
// deadline) completes though it outlasts any one page's deadline, and a page that stalls
// fails the list once its deadline passes (Y11).
func TestSDKAPI_EachPageGetsItsOwnDeadline(t *testing.T) {
	const pages, delay, pageTimeout = 8, 50 * time.Millisecond, 250 * time.Millisecond
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
		wait := delay
		if r.URL.Query().Get("state") == "stall" && idx == 3 {
			wait = time.Hour
		}
		select {
		case <-time.After(wait):
		case <-r.Context().Done():
			return
		}
		meta := map[string]any{}
		if idx+1 < pages {
			meta["next-cursor"] = strconv.Itoa(idx + 1)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": strconv.Itoa(idx)}}, "meta": meta})
	}))
	defer srv.Close()
	api := sdkAPI{pageTimeout: pageTimeout, request: func(ctx context.Context, method, path string, _ io.Reader) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
		if err != nil {
			return nil, err
		}
		return http.DefaultClient.Do(req)
	}}

	start := time.Now()
	docs, err := api.ListAllEffectsRaw(t.Context(), "", "")
	require.NoError(t, err)
	assert.Len(t, docs, pages)
	assert.Greater(t, time.Since(start), pageTimeout, "the list outlasted one page's deadline")

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	start = time.Now()
	_, err = api.ListAllEffectsRaw(ctx, "", "stall")
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second, "the stalled page's deadline ended the list")
}

// TestRuntime_FetchDeadlines: with the per-page deadline and the whole fetch's at their
// production values scaled down 300 times, a fetch that takes longer than the single
// 5-minute deadline did (1s here), each page well under its own deadline, completes;
// one that pages on past the whole fetch's deadline fails with it.
func TestRuntime_FetchDeadlines(t *testing.T) {
	const scale = 300
	serve := func(pages int, delay time.Duration) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			idx, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
			meta := map[string]any{}
			if pages == 0 || idx+1 < pages { // 0: pages on and on
				meta["next-cursor"] = strconv.Itoa(idx + 1)
			}
			doc := effectDoc(fmt.Sprintf("00000000-0000-0000-0000-%012d", idx), 1, "activated", "active", "slack-channel:#platform-a").Doc
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []json.RawMessage{doc}, "meta": meta})
		}))
	}
	runtimeOn := func(srv *httptest.Server, fetchTimeout time.Duration) *Runtime {
		api := sdkAPI{API: nopAPI{}, pageTimeout: fetchPageTimeout / scale, request: func(ctx context.Context, method, path string, _ io.Reader) (*http.Response, error) {
			req, err := http.NewRequestWithContext(ctx, method, srv.URL+path, nil)
			if err != nil {
				return nil, err
			}
			return srv.Client().Do(req)
		}}
		return New(Options{API: func() API { return api }, InstanceID: uuid.New(), FetchTimeoutOverride: fetchTimeout, SkipListenerForTests: true})
	}

	// Each page takes 80ms against a 400ms page deadline: 320ms of margin per page, so a
	// loaded machine (-race, -cpu=1) doesn't fail a page. 14 pages take at least 1.12s,
	// longer than the old single deadline (1s at this scale) whatever the load.
	const pages = 14
	srv := serve(pages, 80*time.Millisecond)
	defer srv.Close()
	start := time.Now()
	entries, err := runtimeOn(srv, fetchTimeout/scale).Fetch(t.Context())
	require.NoError(t, err)
	assert.Len(t, entries, pages)
	assert.Greater(t, time.Since(start), 5*time.Minute/scale, "the fetch outlasted the old single deadline")

	endless := serve(0, 10*time.Millisecond)
	defer endless.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second) // a test bound, not the one checked
	defer cancel()
	start = time.Now()
	_, err = runtimeOn(endless, 300*time.Millisecond).Fetch(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 3*time.Second, "the whole fetch's deadline ended it")
}

// nopAPI answers every call at once with nothing.
type nopAPI struct{}

func (nopAPI) Register(context.Context, uuid.UUID, sdktypes.EffectorRegistration) (*sdktypes.EffectorRegistrationResult, error) {
	return &sdktypes.EffectorRegistrationResult{Revision: 1}, nil
}

func (nopAPI) ListAllEffects(context.Context, string, string) ([]sdktypes.Effect, error) {
	return nil, nil
}

func (nopAPI) ReportStatus(context.Context, string, sdktypes.EffectStatusReport) error { return nil }

// TestOutbox_ObservedAtIsWhenThePluginSawIt: observed-at is when the plugin returned the
// status, on every attempt: a retry doesn't move it to the time the report was sent.
func TestOutbox_ObservedAtIsWhenThePluginSawIt(t *testing.T) {
	f := &fakeAPI{t: t, signer: newTestSigner(t), answers: map[string][]int{"e1": {http.StatusServiceUnavailable}}}
	var mu sync.Mutex
	var returned time.Time
	p := &fakePlugin{apply: func(context.Context, map[string]any) (*proto.Result, error) {
		mu.Lock()
		returned = time.Now()
		mu.Unlock()
		return &proto.Result{Status: ef.StatusApplied}, nil
	}}
	r, _ := newAPIRuntime(t, p, f, Options{SkipListenerForTests: true, ReportRetryBase: 300 * time.Millisecond})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	waitUntil(t, "ready", r.Ready)

	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "the retry", func() bool { return countPrefix(f.Statuses(), "e1:1:applied") == 2 })
	var observed []time.Time
	f.mu.Lock()
	for i, s := range f.statuses {
		if strings.HasPrefix(s, "e1:") {
			at, err := time.Parse(time.RFC3339Nano, f.statusBodies[i]["observed-at"].(string))
			require.NoError(t, err)
			observed = append(observed, at)
		}
	}
	f.mu.Unlock()
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, observed, 2)
	assert.True(t, observed[0].Equal(observed[1]), "the retry carries the first attempt's observed-at: %v", observed)
	assert.WithinDuration(t, returned, observed[1], 100*time.Millisecond, "observed-at is when the plugin returned")
}

// TestOutbox_APIAnswers: what the outbox does with each answer of the API's status route
// (through the sdk client): a report the API can never take (400, 422) is dropped without
// holding up other effects; 404 and 409 mean the API is done with that generation (404 drops
// the effect, 409 drops it when the status is final); 401 and 403 (token, inactive agent,
// revoked or expired key), 429, 5xx and network errors are retried with backoff until the
// API takes the report.
func TestOutbox_APIAnswers(t *testing.T) {
	const (
		dropped = "dropped"
		retried = "retried"
	)
	cases := []struct {
		name       string
		answers    []int
		transition string
		state      string
		outcome    string
		held       bool // the effect is still held afterwards
	}{
		{"400", []int{http.StatusBadRequest}, "activated", "active", dropped, true},
		{"422", []int{http.StatusUnprocessableEntity}, "activated", "active", dropped, true},
		{"404", []int{http.StatusNotFound}, "activated", "active", dropped, false},
		{"409 not final", []int{http.StatusConflict}, "activated", "active", dropped, true},
		{"409 final", []int{http.StatusConflict}, "finished", "finished", dropped, false},
		// The sdk refreshes the token once on a 401 and repeats the request.
		{"401", []int{http.StatusUnauthorized, http.StatusUnauthorized}, "activated", "active", retried, true},
		{"403", []int{http.StatusForbidden}, "activated", "active", retried, true},
		{"429", []int{http.StatusTooManyRequests, http.StatusTooManyRequests}, "activated", "active", retried, true},
		{"500", []int{http.StatusInternalServerError}, "activated", "active", retried, true},
		{"503", []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable}, "activated", "active", retried, true},
		{"network error", []int{0}, "activated", "active", retried, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeAPI{t: t, signer: newTestSigner(t), answers: map[string][]int{"e1": slices.Clone(tc.answers)}}
			r, _ := newAPIRuntime(t, &fakePlugin{}, f, Options{SkipListenerForTests: true, ReportRetryBase: 10 * time.Millisecond, ReportRetryMax: 20 * time.Millisecond})
			require.NoError(t, r.Apply(t.Context(), testConfig(t)))
			waitUntil(t, "ready", r.Ready)
			attempts := func(id string) int { return countPrefix(f.Statuses(), id+":1:applied") }

			require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, tc.transition, tc.state, "slack-channel:#platform-a")).Status)
			require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("other", 1, "activated", "active", "slack-channel:#platform-b")).Status)
			waitUntil(t, "the other effect's report accepted", func() bool {
				e, ok := r.Store().Get("other")
				return ok && !e.Behind()
			})
			switch tc.outcome {
			case dropped:
				waitUntil(t, "an attempt", func() bool { return attempts("e1") >= 1 })
				time.Sleep(150 * time.Millisecond) // many retry intervals
				assert.Equal(t, 1, attempts("e1"), "sent once: %v", f.Statuses())
				if e, ok := r.Store().Get("e1"); ok {
					assert.True(t, e.Behind(), "a dropped report is not merged")
				}
			case retried:
				waitUntil(t, "retried until accepted", func() bool { return attempts("e1") == len(tc.answers)+1 })
				e, ok := r.Store().Get("e1")
				require.True(t, ok)
				waitUntil(t, "merged", func() bool { e, _ = r.Store().Get("e1"); return !e.Behind() })
			}
			_, held := r.Store().Get("e1")
			assert.Equal(t, tc.held, held)
		})
	}
}
