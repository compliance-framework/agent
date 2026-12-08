package effector

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testSigner signs deliveries like the API: Standard Webhooks v1a, Ed25519 over
// "{webhook-id}.{webhook-timestamp}.{body}".
type testSigner struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func newTestSigner(t *testing.T) *testSigner {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return &testSigner{priv: priv, pub: pub}
}

func (s *testSigner) key(kid string) sdktypes.DeliveryKey {
	return sdktypes.DeliveryKey{Kid: kid, Alg: "Ed25519", PublicKey: base64.StdEncoding.EncodeToString(s.pub), Status: sdktypes.DeliveryKeyCurrent}
}

func (s *testSigner) sign(id string, ts int64, body []byte) string {
	msg := fmt.Sprintf("%s.%d.%s", id, ts, body)
	return "v1a," + base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(msg)))
}

// testAgentID is the agent ID fakeDeliveries answers to, and the recipient request names in
// a map body without agent-id.
const testAgentID = "5d0c3b8e-2f4a-4c1e-9a77-0b6f1d2e3c4a"

// request is a delivery of body signed as the API signs it. A map body without "agent-id" is
// addressed to testAgentID.
func (s *testSigner) request(t *testing.T, url, id string, ts int64, body any) *http.Request {
	t.Helper()
	if m, ok := body.(map[string]any); ok {
		if _, set := m["agent-id"]; !set {
			m = maps.Clone(m)
			m["agent-id"] = testAgentID
			body = m
		}
	}
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	req, err := http.NewRequest(http.MethodPost, url+"/v1/webhook", bytes.NewReader(raw))
	require.NoError(t, err)
	req.Header.Set(HeaderWebhookID, id)
	req.Header.Set(HeaderWebhookTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderWebhookSignature, s.sign(id, ts, raw))
	req.Header.Set(sdktypes.EffectorProtocolHeader, "1")
	req.Header.Set("Content-Type", "application/json")
	return req
}

// effectDoc returns an effect of notify-platform, as the API sends it.
func effectDoc(id string, gen int64, transition, state, target string) *Entry {
	raw, _ := json.Marshal(map[string]any{
		"id":         id,
		"generation": gen,
		"transition": transition,
		"state":      state,
		"rule":       map[string]any{"id": "r1", "name": "Rule", "kind": "state"},
		"action":     map[string]any{"rule-action-id": "ra1", "effector-action": "notify-platform", "effect": "notify"},
		"target":     map[string]any{"identity": target},
		"trigger":    map[string]any{"source": "evidence", "subjects": []any{}},
		"exceptions": []any{},
	})
	e, err := ParseEntry(raw)
	if err != nil {
		panic(err)
	}
	return e
}

// fakeDeliveries answers every delivery with the outcome set for its effect ID (202 by
// default) and records the accepted ones.
type fakeDeliveries struct {
	mu       sync.Mutex
	outcomes map[string]DeliveryOutcome
	accepted []string // "id:generation"
	ready    atomic.Bool
	block    chan struct{}          // when set, Accept waits until it is closed
	entered  atomic.Int32           // Accept calls started
	agentID  atomic.Pointer[string] // nil: testAgentID
}

func (d *fakeDeliveries) Accept(e *Entry) DeliveryOutcome {
	d.entered.Add(1)
	if d.block != nil {
		<-d.block
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if out, ok := d.outcomes[e.ID()]; ok {
		return out
	}
	d.accepted = append(d.accepted, fmt.Sprintf("%s:%d", e.ID(), e.Generation()))
	return DeliveryOutcome{Status: http.StatusAccepted}
}

func (d *fakeDeliveries) Ready() bool { return d.ready.Load() }

func (d *fakeDeliveries) AgentID() string {
	if id := d.agentID.Load(); id != nil {
		return *id
	}
	return testAgentID
}

func (d *fakeDeliveries) Accepted() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.accepted...)
}

func TestVerifier_Vectors(t *testing.T) {
	s := newTestSigner(t)
	other := newTestSigner(t)
	now := time.Unix(1764500000, 0)
	v := &Verifier{Now: func() time.Time { return now }}
	body := []byte(`{"type":"effector.verify","challenge":"q8Xc"}`)
	assert.ErrorIs(t, v.Verify("dlv_1", "1764500000", body, s.sign("dlv_1", 1764500000, body)), ErrNoKeys)
	assert.Error(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1"), {Kid: "bad", Alg: "RSA", PublicKey: "x"}}), "bad key reported")
	assert.True(t, v.HasKeys(), "the valid key is installed")

	cases := []struct {
		name, id, ts, sig string
		body              []byte
		ok                bool
	}{
		{"valid", "dlv_1", "1764500000", s.sign("dlv_1", 1764500000, body), body, true},
		{"several signatures, one valid", "dlv_1", "1764500000", "v1,abc= " + other.sign("dlv_1", 1764500000, body) + " " + s.sign("dlv_1", 1764500000, body), body, true},
		{"other key", "dlv_1", "1764500000", other.sign("dlv_1", 1764500000, body), body, false},
		{"tampered body", "dlv_1", "1764500000", s.sign("dlv_1", 1764500000, body), []byte(`{"type":"x"}`), false},
		{"wrong id", "dlv_2", "1764500000", s.sign("dlv_1", 1764500000, body), body, false},
		{"4m59s old", "dlv_1", "1764499701", s.sign("dlv_1", 1764499701, body), body, true},
		{"6m old", "dlv_1", "1764499640", s.sign("dlv_1", 1764499640, body), body, false},
		{"6m ahead", "dlv_1", "1764500360", s.sign("dlv_1", 1764500360, body), body, false},
		{"missing signature", "dlv_1", "1764500000", "", body, false},
	}
	for _, tc := range cases {
		err := v.Verify(tc.id, tc.ts, tc.body, tc.sig)
		assert.Equal(t, tc.ok, err == nil, "%s: err = %v", tc.name, err)
	}
	// Rotation: a heartbeat with current and next keys accepts both.
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1"), other.key("k2")}))
	assert.NoError(t, v.Verify("dlv_3", "1764500000", body, other.sign("dlv_3", 1764500000, body)))
	// An empty key list keeps the current keys.
	require.NoError(t, v.SetKeys(nil))
	assert.NoError(t, v.Verify("dlv_3", "1764500000", body, s.sign("dlv_3", 1764500000, body)))
	// webhook-id memory expires after the TTL.
	v.Remember("dlv_1")
	assert.True(t, v.Seen("dlv_1"))
	now = now.Add(11 * time.Minute)
	assert.False(t, v.Seen("dlv_1"), "remembered past the TTL")
}

// TestVerifier_SeenIsPrunedAtMostOnceAMinute: Remember doesn't walk every remembered
// webhook-id on each delivery: expired ids are pruned at most once a minute, and an expired
// id kept until then is still not Seen.
func TestVerifier_SeenIsPrunedAtMostOnceAMinute(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	t0 := now
	v := &Verifier{Now: func() time.Time { return now }}
	at := func(d time.Duration, id string) {
		now = t0.Add(d)
		v.Remember(id)
	}
	at(0, "a")                             // pruned (nothing to prune)
	at(30*time.Second, "b")                // not pruned
	at(10*time.Minute+10*time.Second, "c") // pruned: a is past the TTL
	assert.Len(t, v.seen, 2, "a pruned")
	at(10*time.Minute+40*time.Second, "d") // 30s after the last prune: b, past the TTL, is kept
	assert.Len(t, v.seen, 3, "pruned again within a minute")
	assert.False(t, v.Seen("b"), "an expired id is not Seen before it is pruned")
	assert.True(t, v.Seen("c"))
	at(11*time.Minute+10*time.Second, "e") // a minute after the last prune: b is pruned
	assert.Len(t, v.seen, 3, "b pruned")
	assert.NotContains(t, v.seen, "b")
}

// TestVerifier_SignatureCheckingIsBounded: an unsigned request can't make Verify hash its
// body once per signature in the header. A header with more than MaxSignatureParts parts is
// refused before any check, a part that isn't an Ed25519 signature's size isn't checked, and
// the checks are at most parts x keys.
func TestVerifier_SignatureCheckingIsBounded(t *testing.T) {
	var checks atomic.Int32
	orig := verifySignature
	verifySignature = func(k ed25519.PublicKey, msg, sig []byte) bool {
		checks.Add(1)
		return orig(k, msg, sig)
	}
	t.Cleanup(func() { verifySignature = orig })

	s, next := newTestSigner(t), newTestSigner(t)
	v := &Verifier{}
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("cur"), next.key("next")}))
	ts := time.Now().Unix()
	body := bytes.Repeat([]byte("x"), 1<<20)
	junk := "v1a," + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	header := func(parts ...string) string { return strings.Join(parts, " ") }
	tsText := strconv.FormatInt(ts, 10)

	// Past the cap: refused without a check, even with a valid signature among the parts.
	many := slices.Repeat([]string{junk}, MaxSignatureParts)
	assert.ErrorIs(t, v.Verify("dlv_1", tsText, body, header(append(many, s.sign("dlv_1", ts, body))...)), ErrBadSignature)
	start := time.Now()
	assert.ErrorIs(t, v.Verify("dlv_1", tsText, body, header(slices.Repeat([]string{junk}, 2000)...)), ErrBadSignature)
	assert.Less(t, time.Since(start), 100*time.Millisecond, "2000 parts are refused at once")
	assert.Zero(t, checks.Load())

	// A part of the wrong size isn't checked.
	short := "v1a," + base64.StdEncoding.EncodeToString(make([]byte, 10))
	assert.ErrorIs(t, v.Verify("dlv_1", tsText, body, short), ErrBadSignature)
	assert.Zero(t, checks.Load())

	// Up to the cap: at most parts x keys checks, and a valid signature among them passes.
	assert.ErrorIs(t, v.Verify("dlv_1", tsText, body, header(many...)), ErrBadSignature)
	assert.Equal(t, int32(MaxSignatureParts*2), checks.Load())
	assert.NoError(t, v.Verify("dlv_1", tsText, body, header(append(many[:MaxSignatureParts-1], s.sign("dlv_1", ts, body))...)))
}

// TestReceiver_DeliveriesForAnotherAgentAreRefused: every agent trusts the same signing key,
// so a delivery's agent-id, inside the signed bytes, names its recipient. A verified
// effect.apply, effect.clear or effector.verify that names another agent, names none, or
// names something that isn't an agent ID is answered 421 wrong-recipient (the API records it
// as undelivered): the runtime isn't handed the effect, the challenge isn't answered, and
// its webhook-id isn't remembered. Before a registration has told the agent its ID, a
// delivery is answered 503, which the API retries.
func TestReceiver_DeliveriesForAnotherAgentAreRefused(t *testing.T) {
	d := &fakeDeliveries{}
	v := &Verifier{}
	srv := httptest.NewServer((&Receiver{Deliveries: d, Verifier: v}).Handler())
	defer srv.Close()
	s := newTestSigner(t)
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	now := time.Now().Unix()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
	do := func(req *http.Request) (int, string) {
		t.Helper()
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	const other = "0b6f1d2e-3c4a-4c1e-9a77-5d0c3b8e2f4a"
	n := 0
	for _, typ := range []string{sdktypes.EffectEventApply, sdktypes.EffectEventClear, sdktypes.EffectorEventVerify} {
		for name, body := range map[string]any{
			"another agent": map[string]any{"type": typ, "agent-id": other, "effect": doc, "challenge": "q8Xc"},
			"no agent-id":   json.RawMessage(mustJSON(t, map[string]any{"type": typ, "effect": doc, "challenge": "q8Xc"})),
			"empty":         map[string]any{"type": typ, "agent-id": "", "effect": doc, "challenge": "q8Xc"},
			"not an ID":     map[string]any{"type": typ, "agent-id": "agent-a", "effect": doc, "challenge": "q8Xc"},
		} {
			n++
			id := fmt.Sprintf("d%d", n)
			code, answer := do(s.request(t, srv.URL, id, now, body))
			assert.Equal(t, http.StatusMisdirectedRequest, code, "%s %s: %s", typ, name, answer)
			assert.Contains(t, answer, `"error":"wrong-recipient"`, "%s %s", typ, name)
			assert.NotContains(t, answer, "q8Xc", "%s %s: the challenge isn't answered", typ, name)
			assert.False(t, v.Seen(id), "%s %s: the webhook-id isn't remembered", typ, name)
		}
	}
	assert.Empty(t, d.Accepted(), "no delivery for another agent is handed to the runtime")

	// Its own ID, in any case: accepted.
	code, answer := do(s.request(t, srv.URL, "own", now, map[string]any{"type": "effect.apply", "agent-id": strings.ToUpper(testAgentID), "effect": doc}))
	assert.Equal(t, http.StatusAccepted, code, answer)
	assert.Equal(t, []string{"e1:1"}, d.Accepted())

	// No ID yet: 503, retried by the API.
	none := ""
	d.agentID.Store(&none)
	code, answer = do(s.request(t, srv.URL, "early", now, map[string]any{"type": "effect.apply", "effect": doc}))
	assert.Equal(t, http.StatusServiceUnavailable, code, answer)
	assert.Contains(t, answer, `"error":"no-agent-id"`)
}

// TestReceiver_RecipientIsCheckedBeforeTheDedup: a delivery for another agent that reuses
// the webhook-id of one this agent accepted is answered 421 wrong-recipient, not 200
// duplicate. The recipient check comes before the webhook-id dedup, so a replayed id can't
// make a misdirected delivery look delivered.
func TestReceiver_RecipientIsCheckedBeforeTheDedup(t *testing.T) {
	d := &fakeDeliveries{}
	v := &Verifier{}
	srv := httptest.NewServer((&Receiver{Deliveries: d, Verifier: v}).Handler())
	defer srv.Close()
	s := newTestSigner(t)
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	now := time.Now().Unix()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
	do := func(req *http.Request) (int, string) {
		t.Helper()
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	for _, typ := range []string{sdktypes.EffectEventApply, sdktypes.EffectEventClear} {
		id := "x-" + typ
		code, answer := do(s.request(t, srv.URL, id, now, map[string]any{"type": typ, "agent-id": testAgentID, "effect": doc}))
		require.Equal(t, http.StatusAccepted, code, "%s: %s", typ, answer)
		require.True(t, v.Seen(id), "%s: the accepted delivery's webhook-id is remembered", typ)

		code, answer = do(s.request(t, srv.URL, id, now, map[string]any{"type": typ, "agent-id": "0b6f1d2e-3c4a-4c1e-9a77-5d0c3b8e2f4a", "effect": doc}))
		assert.Equal(t, http.StatusMisdirectedRequest, code, "%s: %s", typ, answer)
		assert.Contains(t, answer, `"error":"wrong-recipient"`, typ)
		assert.NotContains(t, answer, "duplicate", typ)
	}
	assert.Equal(t, []string{"e1:1", "e1:1"}, d.Accepted(), "only this agent's own deliveries reached the runtime")
}

func TestAgentIDFromAuthorization(t *testing.T) {
	token := func(claims string) string {
		return "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".c2ln"
	}
	for _, tc := range []struct {
		name, header, want string
	}{
		{"agent token", "Bearer " + token(`{"agent_id":"5D0C3B8E-2F4A-4C1E-9A77-0B6F1D2E3C4A","sub":"client"}`), testAgentID},
		{"lowercase scheme", "bearer " + token(`{"agent_id":"`+testAgentID+`"}`), testAgentID},
		{"padded payload", "Bearer eyJhbGciOiJSUzI1NiJ9." + base64.URLEncoding.EncodeToString([]byte(`{"agent_id":"`+testAgentID+`"}`)) + ".c2ln", testAgentID},
		{"no agent_id", "Bearer " + token(`{"sub":"client"}`), ""},
		{"nil agent_id", "Bearer " + token(`{"agent_id":"00000000-0000-0000-0000-000000000000"}`), ""},
		{"not a UUID", "Bearer " + token(`{"agent_id":"agent-a"}`), ""},
		{"not JSON", "Bearer " + token(`agent`), ""},
		{"not a JWT", "Bearer tok", ""},
		{"basic", "Basic " + base64.StdEncoding.EncodeToString([]byte("client:secret")), ""},
		{"none", "", ""},
	} {
		got, ok := agentIDFromAuthorization(tc.header)
		assert.Equal(t, tc.want, got, tc.name)
		assert.Equal(t, tc.want != "", ok, tc.name)
	}
}

// TestReceiver_LargeHeadersRefused: the listener refuses request headers over
// MaxHeaderBytes (Go's default would be 1 MiB), so a header can't carry thousands of
// signatures.
func TestReceiver_LargeHeadersRefused(t *testing.T) {
	rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: &Verifier{}}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
	t.Cleanup(func() { rc.Shutdown(t.Context()) })
	junk := "v1a," + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	req, err := http.NewRequest(http.MethodPost, "http://"+rc.Addr().String()+"/v1/webhook", strings.NewReader("{}"))
	require.NoError(t, err)
	req.Header.Set(HeaderWebhookID, "dlv_x")
	req.Header.Set(HeaderWebhookTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set(HeaderWebhookSignature, strings.Repeat(junk+" ", 2000))
	resp, err := http.DefaultClient.Do(req)
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusRequestHeaderFieldsTooLarge, resp.StatusCode)
}

func TestReceiver_Responses(t *testing.T) {
	d := &fakeDeliveries{outcomes: map[string]DeliveryOutcome{
		"stale":   {http.StatusConflict, "older-generation"},
		"gone":    {http.StatusGone, "unknown-action"},
		"blocked": {http.StatusForbidden, "target-not-allowed"},
	}}
	v := &Verifier{}
	srv := httptest.NewServer((&Receiver{Deliveries: d, Verifier: v}).Handler())
	defer srv.Close()
	s := newTestSigner(t)
	now := time.Now().Unix()

	do := func(req *http.Request) (int, string) {
		t.Helper()
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		assert.Equal(t, "1", resp.Header.Get(sdktypes.EffectorProtocolHeader))
		return resp.StatusCode, string(b)
	}
	effect := func(id string, gen int64) map[string]any {
		var doc map[string]any
		_ = json.Unmarshal(effectDoc(id, gen, "activated", "active", "slack-channel:#platform-a").Doc, &doc)
		return map[string]any{"type": "effect.apply", "effect": doc}
	}

	// Before registration there are no keys: 503 so the API retries.
	code, _ := do(s.request(t, srv.URL, "d0", now, effect("e1", 1)))
	assert.Equal(t, http.StatusServiceUnavailable, code)
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))

	// effector.verify is answered with the challenge, also when repeated.
	for range 2 {
		code, body := do(s.request(t, srv.URL, "v1", now, map[string]any{"type": "effector.verify", "challenge": "q8Xc"}))
		assert.Equal(t, http.StatusOK, code)
		assert.Contains(t, body, `"challenge":"q8Xc"`)
	}

	badProtocol := s.request(t, srv.URL, "d1", now, effect("e1", 1))
	badProtocol.Header.Set(sdktypes.EffectorProtocolHeader, "2")
	forged := s.request(t, srv.URL, "d9", now, effect("e5", 1))
	forged.Header.Set(HeaderWebhookSignature, newTestSigner(t).sign("d9", now, []byte("{}")))
	steps := []struct {
		name string
		req  *http.Request
		want int
	}{
		{"apply", s.request(t, srv.URL, "d2", now, effect("e1", 2)), http.StatusAccepted},
		{"repeated webhook-id", s.request(t, srv.URL, "d2", now, effect("e1", 2)), http.StatusOK},
		{"same effect, new id", s.request(t, srv.URL, "d3", now, effect("e1", 2)), http.StatusAccepted},
		{"runtime: older generation", s.request(t, srv.URL, "d4", now, effect("stale", 1)), http.StatusConflict},
		{"runtime: unknown action", s.request(t, srv.URL, "d5", now, effect("gone", 1)), http.StatusGone},
		{"runtime: target outside the allowlist", s.request(t, srv.URL, "d6", now, effect("blocked", 1)), http.StatusForbidden},
		{"unknown event", s.request(t, srv.URL, "d7", now, map[string]any{"type": "effect.explode"}), http.StatusUnprocessableEntity},
		{"no effect", s.request(t, srv.URL, "d8", now, map[string]any{"type": "effect.apply"}), http.StatusBadRequest},
		{"stale timestamp", s.request(t, srv.URL, "d10", now-600, effect("e3", 1)), http.StatusUnauthorized},
		{"unsupported protocol", badProtocol, http.StatusBadRequest},
		{"forged signature", forged, http.StatusUnauthorized},
	}
	for _, st := range steps {
		code, body := do(st.req)
		assert.Equal(t, st.want, code, "%s: %s", st.name, body)
	}
	assert.Equal(t, []string{"e1:2", "e1:2"}, d.Accepted(), "the repeated webhook-id is not handed over again")

	// A rejected delivery's webhook-id is not remembered: the API's retry is checked again.
	d.mu.Lock()
	delete(d.outcomes, "stale")
	d.mu.Unlock()
	code, _ = do(s.request(t, srv.URL, "d4", now, effect("stale", 1)))
	assert.Equal(t, http.StatusAccepted, code)

	tooLarge, err := http.NewRequest(http.MethodPost, srv.URL+"/v1/webhook", strings.NewReader(strings.Repeat("x", MaxWebhookBytes+1)))
	require.NoError(t, err)
	code, _ = do(tooLarge)
	assert.Equal(t, http.StatusRequestEntityTooLarge, code)

	for _, ready := range []bool{false, true} {
		d.ready.Store(ready)
		resp, err := http.Get(srv.URL + "/readyz")
		require.NoError(t, err)
		_ = resp.Body.Close()
		assert.Equal(t, map[bool]int{false: 503, true: 200}[ready], resp.StatusCode)
	}
	resp, err := http.Get(srv.URL + "/healthz")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestReceiver_StartAndShutdown(t *testing.T) {
	rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: &Verifier{}}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
	resp, err := http.Get("http://" + rc.Addr().String() + "/healthz")
	require.NoError(t, err)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	rc.Shutdown(t.Context())
	if resp, err = http.Get("http://" + rc.Addr().String() + "/healthz"); err == nil {
		_ = resp.Body.Close()
	}
	assert.Error(t, err, "stopped")

	err = (&Receiver{Deliveries: &fakeDeliveries{}, Verifier: &Verifier{}}).Start(&Config{Listen: "127.0.0.1:0", TLSCert: "/nope.crt", TLSKey: "/nope.key"})
	assert.Error(t, err, "a missing certificate fails the start")
}

// readFlag is a request body that records whether it was read.
type readFlag struct {
	io.Reader
	read atomic.Bool
}

func (b *readFlag) Read(p []byte) (int, error) {
	b.read.Store(true)
	return b.Reader.Read(p)
}

// TestReceiver_RefusesUnsignedRequestsUnread: what can be checked without the body is,
// before the body is read: a request with missing or stale headers, too many signatures,
// no delivery keys yet, a Content-Length over the cap or no room in the body budget is
// answered without reading its body. Once the budget frees, a signed delivery is accepted.
func TestReceiver_RefusesUnsignedRequestsUnread(t *testing.T) {
	s := newTestSigner(t)
	now := time.Now().Unix()
	sig := "v1a," + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	cases := []struct {
		name    string
		noKeys  bool
		length  int64
		headers map[string]string
		want    int
		reason  string
	}{
		{name: "missing signature", headers: map[string]string{HeaderWebhookID: "d1", HeaderWebhookTimestamp: strconv.FormatInt(now, 10)}, want: http.StatusUnauthorized, reason: "bad-signature"},
		{name: "stale timestamp", headers: map[string]string{HeaderWebhookID: "d1", HeaderWebhookTimestamp: strconv.FormatInt(now-3600, 10), HeaderWebhookSignature: sig}, want: http.StatusUnauthorized, reason: "bad-timestamp"},
		{name: "too many signatures", headers: map[string]string{HeaderWebhookID: "d1", HeaderWebhookTimestamp: strconv.FormatInt(now, 10), HeaderWebhookSignature: strings.Repeat(sig+" ", MaxSignatureParts+1)}, want: http.StatusUnauthorized, reason: "bad-signature"},
		{name: "no keys", noKeys: true, headers: map[string]string{HeaderWebhookID: "d1", HeaderWebhookTimestamp: strconv.FormatInt(now, 10), HeaderWebhookSignature: sig}, want: http.StatusServiceUnavailable, reason: "no-keys"},
		{name: "content length over the cap", length: MaxWebhookBytes + 1, headers: map[string]string{HeaderWebhookID: "d1", HeaderWebhookTimestamp: strconv.FormatInt(now, 10), HeaderWebhookSignature: sig}, want: http.StatusRequestEntityTooLarge, reason: "too-large"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := &Verifier{}
			if !tc.noKeys {
				require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
			}
			rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: v}
			body := &readFlag{Reader: strings.NewReader(`{"type":"effect.apply"}`)}
			req := httptest.NewRequest(http.MethodPost, "/v1/webhook", body)
			if tc.length > 0 {
				req.ContentLength = tc.length
			}
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			rc.Handler().ServeHTTP(rec, req)
			assert.Equal(t, tc.want, rec.Code, rec.Body.String())
			assert.Contains(t, rec.Body.String(), tc.reason)
			assert.False(t, body.read.Load(), "the body was read")
		})
	}

	t.Run("body budget full", func(t *testing.T) {
		v := &Verifier{}
		require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
		d := &fakeDeliveries{}
		rc := &Receiver{Deliveries: d, Verifier: v, bodyBudget: 1 << 20}
		require.NoError(t, rc.bodySemaphore().Acquire(t.Context(), 1<<20)) // deliveries being read
		var doc map[string]any
		require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
		signed := s.request(t, "", "d1", now, map[string]any{"type": "effect.apply", "effect": doc})
		raw, err := io.ReadAll(signed.Body)
		require.NoError(t, err)
		body := &readFlag{Reader: bytes.NewReader(raw)}
		req := httptest.NewRequest(http.MethodPost, "/v1/webhook", body)
		req.Header = signed.Header
		rec := httptest.NewRecorder()
		rc.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
		assert.Equal(t, "1", rec.Header().Get("Retry-After"))
		assert.False(t, body.read.Load(), "the body was read")

		rc.bodySemaphore().Release(1 << 20)
		req = httptest.NewRequest(http.MethodPost, "/v1/webhook", bytes.NewReader(raw))
		req.Header = signed.Header
		rec = httptest.NewRecorder()
		rc.Handler().ServeHTTP(rec, req)
		assert.Equal(t, http.StatusAccepted, rec.Code, rec.Body.String())
		assert.Equal(t, []string{"e1:1"}, d.Accepted())
	})
}

// TestReceiver_ConnectionsAtTheCap: at the connection cap, a connection without a verified
// delivery in progress is closed to make room, the one that has gone longest without one
// first: new or idle after a request, or with a request whose body is still arriving. Only
// connections handing a verified delivery to the agent keep their slot: a new connection
// waits until one ends.
func TestReceiver_ConnectionsAtTheCap(t *testing.T) {
	get := func(t *testing.T, addr string, timeout time.Duration) error {
		client := &http.Client{Timeout: timeout, Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get("http://" + addr + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
		}
		return err
	}
	t.Run("waiting connections make room", func(t *testing.T) {
		rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: &Verifier{}, maxConns: 2}
		require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
		t.Cleanup(func() { rc.Shutdown(t.Context()) })
		addr := rc.Addr().String()
		silent, err := net.Dial("tcp", addr) // sends nothing
		require.NoError(t, err)
		t.Cleanup(func() { _ = silent.Close() })
		idle, err := net.Dial("tcp", addr) // one request, then idle (keep-alive)
		require.NoError(t, err)
		t.Cleanup(func() { _ = idle.Close() })
		_, err = io.WriteString(idle, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
		require.NoError(t, err)
		resp, err := http.ReadResponse(bufio.NewReader(idle), nil)
		require.NoError(t, err)
		_ = resp.Body.Close()

		assert.NoError(t, get(t, addr, 2*time.Second), "a new connection at the cap")
		assert.NoError(t, get(t, addr, 2*time.Second), "another one")
		_ = silent.SetReadDeadline(time.Now().Add(2 * time.Second))
		_, err = silent.Read(make([]byte, 1))
		assert.ErrorIs(t, err, io.EOF, "the connection waiting longest was closed")
	})
	t.Run("requests without a verified delivery make room", func(t *testing.T) {
		s := newTestSigner(t)
		v := &Verifier{}
		require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
		rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: v, maxConns: 2}
		require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
		t.Cleanup(func() { rc.Shutdown(t.Context()) })
		addr := rc.Addr().String()
		var stalled []net.Conn
		for i := range 2 { // past the header checks, then the body stalls
			c, err := net.Dial("tcp", addr)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			stalled = append(stalled, c)
			_, err = io.WriteString(c, forgedHead(i, "Content-Length: 1000\r\n")+"x")
			require.NoError(t, err)
			time.Sleep(50 * time.Millisecond)
		}
		time.Sleep(100 * time.Millisecond)
		started := time.Now()
		assert.NoError(t, get(t, addr, 2*time.Second), "a new connection at the cap")
		assert.Less(t, time.Since(started), time.Second)
		_ = stalled[0].SetReadDeadline(time.Now().Add(time.Second))
		_, err := io.ReadAll(stalled[0])
		assert.NoError(t, err, "the oldest stalled request was closed")
	})
	t.Run("verified deliveries in a handler keep their slot", func(t *testing.T) {
		s := newTestSigner(t)
		v := &Verifier{}
		require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
		d := &fakeDeliveries{block: make(chan struct{})}
		rc := &Receiver{Deliveries: d, Verifier: v, maxConns: 2}
		require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
		t.Cleanup(func() { rc.Shutdown(t.Context()) })
		addr := rc.Addr().String()
		var doc map[string]any
		require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
		codes := make(chan int, 2)
		for i := range 2 {
			req := s.request(t, "http://"+addr, fmt.Sprintf("d%d", i), time.Now().Unix(), map[string]any{"type": "effect.apply", "effect": doc})
			go func() {
				resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
				if err != nil {
					codes <- 0
					return
				}
				_ = resp.Body.Close()
				codes <- resp.StatusCode
			}()
		}
		waitUntil(t, "both deliveries in Accept", func() bool { return d.entered.Load() == 2 })
		assert.Error(t, get(t, addr, 500*time.Millisecond), "a verified delivery's connection was closed")
		close(d.block)
		assert.Equal(t, http.StatusAccepted, <-codes)
		assert.Equal(t, http.StatusAccepted, <-codes)
		assert.NoError(t, get(t, addr, 2*time.Second), "served once they ended")
	})
}

// TestReceiver_SlowForgedRequestsDontTakeTheBudget: requests that look signed and announce
// bodies adding up to the whole body budget, but send a byte each, stay well under the
// connection cap, so none is closed to make room. A real signed delivery still fits: a
// request is charged for the buffers it has filled, not for its Content-Length.
func TestReceiver_SlowForgedRequestsDontTakeTheBudget(t *testing.T) {
	s := newTestSigner(t)
	v := &Verifier{}
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	d := &fakeDeliveries{}
	rc := &Receiver{Deliveries: d, Verifier: v}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		rc.Shutdown(ctx)
	})
	addr := rc.Addr().String()
	ts := time.Now().Unix()
	prefix := len(fmt.Sprintf("forged-0.%d.", ts))
	sent, forged := 0, 0
	for left := DefaultBodyBudget; left > prefix+1; forged++ { // announced: the whole budget
		cl := min(MaxWebhookBytes, left-prefix-1)
		left -= cl + 1 + prefix
		c, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		n, err := io.WriteString(c, forgedHead(forged, fmt.Sprintf("Content-Length: %d\r\n", cl))+"x")
		require.NoError(t, err)
		sent += n
	}
	require.Less(t, forged+1, DefaultMaxConnections)
	time.Sleep(200 * time.Millisecond) // every forged request is reading its body
	t.Logf("sent %d bytes on %d connections", sent, forged)

	var doc map[string]any
	require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
	req := s.request(t, "http://"+addr, "real-1", time.Now().Unix(), map[string]any{"type": "effect.apply", "effect": doc})
	resp, err := (&http.Client{Timeout: 2 * time.Second}).Do(req)
	require.NoError(t, err)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusAccepted, resp.StatusCode, string(body))
	assert.Equal(t, []string{"e1:1"}, d.Accepted())
}

// TestReceiver_StalledBodiesAreCutOffAtTheDeadline: under the connection cap, a request that
// looks signed and stalls after its first byte, or dribbles its body below MinBodyRate, is
// answered (or its connection closed) once the body grace has passed, not at the server's
// 1-minute ReadTimeout.
func TestReceiver_StalledBodiesAreCutOffAtTheDeadline(t *testing.T) {
	s := newTestSigner(t)
	v := &Verifier{}
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	const grace = 500 * time.Millisecond
	rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: v, bodyGrace: grace}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		rc.Shutdown(ctx)
	})
	addr := rc.Addr().String()
	for _, dribble := range []bool{false, true} {
		t.Run(fmt.Sprintf("dribble=%v", dribble), func(t *testing.T) {
			c, err := net.Dial("tcp", addr)
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			started := time.Now()
			_, err = io.WriteString(c, forgedHead(0, "Content-Length: 100000\r\n")+"x")
			require.NoError(t, err)
			stop := make(chan struct{})
			defer close(stop)
			if dribble { // a byte every 50ms: far below MinBodyRate
				go func() {
					for {
						select {
						case <-stop:
							return
						case <-time.After(50 * time.Millisecond):
							if _, err := io.WriteString(c, "x"); err != nil {
								return
							}
						}
					}
				}()
			}
			require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
			_, err = io.ReadAll(c) // the answer and a close, or a reset when bytes were still coming
			var ne net.Error
			assert.False(t, errors.As(err, &ne) && ne.Timeout(), "the request wasn't cut off: %v", err)
			assert.Less(t, time.Since(started), grace+time.Second)
		})
	}
}

// TestReceiver_ABodyPastItsDeadlineIsRetried: a delivery whose body doesn't arrive within
// the deadline (a slow network) is answered 503 body-timeout, which the API retries; a body
// that can't be read for another reason (a malformed chunked encoding) is still 400.
func TestReceiver_ABodyPastItsDeadlineIsRetried(t *testing.T) {
	s := newTestSigner(t)
	v := &Verifier{}
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: v, bodyGrace: 300 * time.Millisecond}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		rc.Shutdown(ctx)
	})
	answer := func(t *testing.T, req string) (int, string) {
		t.Helper()
		c, err := net.Dial("tcp", rc.Addr().String())
		require.NoError(t, err)
		defer func() { _ = c.Close() }()
		_, err = io.WriteString(c, req)
		require.NoError(t, err)
		require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		var body map[string]string
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		return resp.StatusCode, body["error"]
	}
	for name, req := range map[string]string{
		"stalled":         forgedHead(0, "Content-Length: 1000\r\n") + "x",
		"stalled chunked": forgedHead(1, "Transfer-Encoding: chunked\r\n") + "1\r\nx\r\n",
	} {
		t.Run(name, func(t *testing.T) {
			code, reason := answer(t, req)
			assert.Equal(t, http.StatusServiceUnavailable, code)
			assert.Equal(t, "body-timeout", reason)
		})
	}
	t.Run("malformed", func(t *testing.T) {
		code, reason := answer(t, forgedHead(2, "Transfer-Encoding: chunked\r\n")+"zz\r\nx\r\n")
		assert.Equal(t, http.StatusBadRequest, code)
		assert.Equal(t, "unreadable-body", reason)
	})
}

// TestReceiver_RequestsWithoutAVerifiedDeliveryDontHoldTheCap: DefaultMaxConnections
// connections, each with a request in progress that dribbles its body but carries no
// verified delivery (an unsigned delivery, answered 401 unread while the server reads the
// rest of its body; one that only looks signed; a health check with a body), cost the sender
// a few KB. A real signed delivery and /readyz are still answered at once.
func TestReceiver_RequestsWithoutAVerifiedDeliveryDontHoldTheCap(t *testing.T) {
	s := newTestSigner(t)
	v := &Verifier{}
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	d := &fakeDeliveries{}
	d.ready.Store(true)
	rc := &Receiver{Deliveries: d, Verifier: v}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		rc.Shutdown(ctx)
	})
	addr := rc.Addr().String()
	var conns []net.Conn
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	sent := 0
	for i := range DefaultMaxConnections {
		c, err := net.Dial("tcp", addr)
		require.NoError(t, err)
		conns = append(conns, c)
		head := []string{
			"POST /v1/webhook HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n",
			forgedHead(i, "Transfer-Encoding: chunked\r\n") + "1\r\nx\r\n",
			"GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\nx",
		}[i%3]
		n, err := io.WriteString(c, head)
		require.NoError(t, err)
		sent += n
	}
	time.Sleep(300 * time.Millisecond) // every request is in its handler, or past it
	t.Logf("sent %d bytes on %d connections", sent, len(conns))

	started := time.Now()
	var doc map[string]any
	require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
	client := &http.Client{Timeout: 2 * time.Second}
	req := s.request(t, "http://"+addr, "real-1", time.Now().Unix(), map[string]any{"type": "effect.apply", "effect": doc})
	resp, err := client.Do(req)
	require.NoError(t, err, "a real delivery")
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusAccepted, resp.StatusCode, string(body))
	assert.Equal(t, []string{"e1:1"}, d.Accepted())
	resp, err = client.Get("http://" + addr + "/readyz")
	require.NoError(t, err, "/readyz")
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Less(t, time.Since(started), time.Second)
}

// forgedHead is a webhook request's head that passes the header checks (fresh timestamp, a
// well-formed signature) without being signed.
func forgedHead(i int, extra string) string {
	sig := "v1a," + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	return fmt.Sprintf("POST /v1/webhook HTTP/1.1\r\nHost: x\r\nwebhook-id: forged-%d\r\nwebhook-timestamp: %d\r\n"+
		"webhook-signature: %s\r\nccf-effector-protocol: 1\r\n%s\r\n", i, time.Now().Unix(), sig, extra)
}

// TestReceiver_SlowForgedRequestsAndIdleConnectionsDontBlockDeliveries: with the default
// limits, requests that look signed and announce 10 MiB (or a chunked body) but send a
// byte, and DefaultMaxConnections idle keep-alive connections, cost the sender a few KB.
// A real signed delivery and /readyz are still answered at once, and the forged requests
// are cut off after the body grace.
func TestReceiver_SlowForgedRequestsAndIdleConnectionsDontBlockDeliveries(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%v", chunked), func(t *testing.T) {
			s := newTestSigner(t)
			v := &Verifier{}
			require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
			d := &fakeDeliveries{}
			d.ready.Store(true)
			rc := &Receiver{Deliveries: d, Verifier: v, bodyGrace: 3 * time.Second}
			require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
				defer cancel()
				rc.Shutdown(ctx)
			})
			addr := rc.Addr().String()
			var conns []net.Conn
			t.Cleanup(func() {
				for _, c := range conns {
					_ = c.Close()
				}
			})
			sent := 0
			var forged []net.Conn
			for i := range DefaultBodyBudget/MaxWebhookBytes + 2 { // announced: more than the budget
				c, err := net.Dial("tcp", addr)
				require.NoError(t, err)
				conns, forged = append(conns, c), append(forged, c)
				head := forgedHead(i, fmt.Sprintf("Content-Length: %d\r\n", MaxWebhookBytes)) + "x"
				if chunked {
					head = forgedHead(i, "Transfer-Encoding: chunked\r\n") + "1\r\nx\r\n"
				}
				n, err := io.WriteString(c, head)
				require.NoError(t, err)
				sent += n
			}
			for range DefaultMaxConnections {
				c, err := net.Dial("tcp", addr)
				require.NoError(t, err)
				conns = append(conns, c)
				n, err := io.WriteString(c, "GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
				require.NoError(t, err)
				sent += n
				require.NoError(t, c.SetReadDeadline(time.Now().Add(3*time.Second)))
				resp, err := http.ReadResponse(bufio.NewReader(c), nil)
				require.NoError(t, err)
				_ = resp.Body.Close()
			}
			t.Logf("sent %d bytes on %d connections", sent, len(conns))

			var doc map[string]any
			require.NoError(t, json.Unmarshal(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a").Doc, &doc))
			client := &http.Client{Timeout: 3 * time.Second}
			req := s.request(t, "http://"+addr, "real-1", time.Now().Unix(), map[string]any{"type": "effect.apply", "effect": doc})
			resp, err := client.Do(req)
			require.NoError(t, err, "a real delivery")
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusAccepted, resp.StatusCode, string(body))
			assert.Equal(t, []string{"e1:1"}, d.Accepted())
			resp, err = client.Get("http://" + addr + "/readyz")
			require.NoError(t, err, "/readyz")
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)

			for _, c := range forged { // cut off after the grace, answered or closed
				require.NoError(t, c.SetReadDeadline(time.Now().Add(6*time.Second)))
				_, err := io.ReadAll(c)
				assert.NoError(t, err, "a forged request still open after the body grace")
			}
		})
	}
}

// TestReceiver_UnsignedBodiesHoldBoundedMemory: concurrent unsigned 10 MiB requests (fresh
// timestamp, a well-formed wrong signature) are buffered at most DefaultBodyBudget at a
// time; the rest are answered 503. The heap grows by about the budget, not by the number
// of clients times the body (16 clients took 400 MiB before).
func TestReceiver_UnsignedBodiesHoldBoundedMemory(t *testing.T) {
	s := newTestSigner(t)
	v := &Verifier{}
	require.NoError(t, v.SetKeys([]sdktypes.DeliveryKey{s.key("k1")}))
	rc := &Receiver{Deliveries: &fakeDeliveries{}, Verifier: v}
	require.NoError(t, rc.Start(&Config{Listen: "127.0.0.1:0"}))
	t.Cleanup(func() { rc.Shutdown(t.Context()) })
	url := "http://" + rc.Addr().String() + "/v1/webhook"

	runtime.GC()
	var base runtime.MemStats
	runtime.ReadMemStats(&base)
	var peak atomic.Uint64
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		var m runtime.MemStats
		for {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
			}
			runtime.ReadMemStats(&m)
			if m.HeapInuse > peak.Load() {
				peak.Store(m.HeapInuse)
			}
		}
	}()
	sig := "v1a," + base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	const clients = 16
	var wg sync.WaitGroup
	codes := make([]int, clients)
	for i := range clients {
		wg.Go(func() {
			req, err := http.NewRequest(http.MethodPost, url, &slowBody{left: MaxWebhookBytes, chunk: 1 << 20, pause: 20 * time.Millisecond})
			if err != nil {
				return
			}
			req.ContentLength = MaxWebhookBytes
			req.Header.Set(HeaderWebhookID, fmt.Sprintf("dlv_x_%d", i))
			req.Header.Set(HeaderWebhookTimestamp, strconv.FormatInt(time.Now().Unix(), 10))
			req.Header.Set(HeaderWebhookSignature, sig)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			codes[i] = resp.StatusCode
			_ = resp.Body.Close()
		})
	}
	wg.Wait()
	close(stop)
	<-sampled
	grew := int64(peak.Load()) - int64(base.HeapInuse)
	t.Logf("codes=%v heap grew %d MiB", codes, grew>>20)
	for _, c := range codes {
		assert.Contains(t, []int{0, http.StatusUnauthorized, http.StatusServiceUnavailable}, c)
	}
	assert.Less(t, grew, int64(DefaultBodyBudget+32<<20), "unsigned bodies held %d MiB", grew>>20)
}

// slowBody sends n bytes in chunks, pausing between them.
type slowBody struct {
	left  int
	chunk int
	pause time.Duration
}

func (b *slowBody) Read(p []byte) (int, error) {
	if b.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), b.chunk, b.left)
	for i := range n {
		p[i] = 'a'
	}
	b.left -= n
	time.Sleep(b.pause)
	return n, nil
}
