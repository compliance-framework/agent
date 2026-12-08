package cmd

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/compliance-framework/agent/internal/agentstate"
	effectorrt "github.com/compliance-framework/agent/internal/effector"
	"github.com/compliance-framework/api/pkg/agentconfig"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/hashicorp/go-hclog"
)

// buildFakeEffector builds the effector runtime's test plugin binary.
func buildFakeEffector(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a plugin binary")
	}
	bin := filepath.Join(t.TempDir(), "fakeplugin")
	if out, err := exec.Command("go", "build", "-o", bin, "../internal/effector/testdata/fakeplugin").CombinedOutput(); err != nil {
		t.Fatalf("build fakeplugin: %v\n%s", err, out)
	}
	return bin
}

// effectorAgentID is the agent effectorAPI's token is for, and the recipient its deliveries
// name.
const effectorAgentID = "5d0c3b8e-2f4a-4c1e-9a77-0b6f1d2e3c4a"

// effectorAgentToken is the agent JWT effectorAPI issues (unsigned: the agent reads its
// agent_id claim without checking the signature).
var effectorAgentToken = "eyJhbGciOiJSUzI1NiJ9." +
	base64.RawURLEncoding.EncodeToString([]byte(`{"token_kind":"agent","agent_id":"`+effectorAgentID+`"}`)) + ".c2ln"

// effectorAPI is the part of the API the effector runtime calls, in-process: the agent
// token, registration (answered with the delivery key it signs with), the effects list
// (effects), status reports and the heartbeat. Any other call fails the test.
type effectorAPI struct {
	*httptest.Server
	priv ed25519.PrivateKey

	mu         sync.Mutex
	effects    []map[string]any
	registered map[string]any
	heartbeat  map[string]any
	// registrations is every registration, in order: its path and body.
	registrations []effectorRegistration
	// emptyRegistration, when set (onEmptyRegistration), gets each registration without
	// actions (Deregister's) before it is accepted, outside mu: it may hold the request, or
	// answer it itself (true).
	emptyRegistration func(w http.ResponseWriter, r *http.Request) bool
}

func (f *effectorAPI) onEmptyRegistration(h func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.emptyRegistration = h
}

type effectorRegistration struct {
	path string
	body map[string]any
}

// Registrations returns every registration received so far.
func (f *effectorAPI) Registrations() []effectorRegistration {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.registrations)
}

func newEffectorAPI(t *testing.T, effects ...map[string]any) *effectorAPI {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &effectorAPI{priv: priv, effects: effects}
	key := fmt.Sprintf(`{"kid":"k1","alg":"Ed25519","public-key":%q,"status":"current"}`, base64.StdEncoding.EncodeToString(pub))
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		effectorRoute := strings.HasPrefix(r.URL.Path, "/api/agent/effects") || strings.HasSuffix(r.URL.Path, "/effector")
		if got := r.Header.Get(sdktypes.EffectorProtocolHeader); effectorRoute && got != sdktypes.EffectorProtocolVersion {
			t.Errorf("%s %s: protocol header %q", r.Method, r.URL.Path, got)
		}
		switch {
		case r.URL.Path == "/api/auth/agent/token":
			_, _ = w.Write([]byte(`{"access_token":"` + effectorAgentToken + `","token_type":"bearer","expires_in":3600}`))
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/effector"):
			// A map of its own: decoding into f.registered would reuse the last body's map, so
			// every recorded registration would be the latest one, with earlier ones' keys.
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			f.registered = body
			f.registrations = append(f.registrations, effectorRegistration{r.URL.Path, body})
			if actions, _ := body["actions"].([]any); len(actions) == 0 && f.emptyRegistration != nil {
				h := f.emptyRegistration
				f.mu.Unlock()
				answered := h(w, r)
				f.mu.Lock()
				if answered {
					return
				}
			}
			_, _ = w.Write([]byte(`{"data":{"revision":7,"delivery-keys":[` + key + `]}}`))
		case r.URL.Path == "/api/agent/effects":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": append([]map[string]any{}, f.effects...), "meta": map[string]any{}})
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/api/agent/effects/") && strings.HasSuffix(r.URL.Path, "/status"):
			w.WriteHeader(http.StatusNoContent)
		case r.URL.Path == "/api/agent/heartbeat":
			_ = json.NewDecoder(r.Body).Decode(&f.heartbeat)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"effector":{"delivery_keys":[]}}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(f.Close)
	return f
}

// deliver posts effect to the agent's listener at addr as an effect.apply delivery to
// effectorAgentID signed like the API signs it (Standard Webhooks v1a, Ed25519), and returns
// the status code and the error reason, if any.
func (f *effectorAPI) deliver(t *testing.T, addr string, effect map[string]any) (int, string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"type": "effect.apply", "agent-id": effectorAgentID, "effect": effect})
	if err != nil {
		t.Fatal(err)
	}
	id, ts := "msg_"+uuid.NewString(), strconv.FormatInt(time.Now().Unix(), 10)
	sig := ed25519.Sign(f.priv, []byte(id+"."+ts+"."+string(body)))
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+"/v1/webhook", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(effectorrt.HeaderWebhookID, id)
	req.Header.Set(effectorrt.HeaderWebhookTimestamp, ts)
	req.Header.Set(effectorrt.HeaderWebhookSignature, "v1a,"+base64.StdEncoding.EncodeToString(sig))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var answer struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&answer)
	return resp.StatusCode, answer.Error
}

// readyz returns the status code of the agent listener's /readyz.
func readyz(t *testing.T, addr string) int {
	t.Helper()
	resp, err := http.Get("http://" + addr + "/readyz")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// notifyEffect is an active effect of the notify-platform action, as the API sends it.
func notifyEffect(id string) map[string]any {
	return map[string]any{
		"id": id, "generation": 1, "transition": "activated", "state": "active",
		"rule":       map[string]any{"id": "r1", "name": "Rule", "kind": "state"},
		"action":     map[string]any{"rule-action-id": "ra1", "effector-action": "notify-platform", "effect": "notify"},
		"target":     map[string]any{"identity": "slack-channel:#platform-a", "scheme": "slack-channel", "value": "#platform-a"},
		"trigger":    map[string]any{"source": "evidence", "subjects": []any{}},
		"exceptions": []any{},
	}
}

// effectorAgentConfig loads a daemon configuration with one effector plugin, slack (the
// binary bin, with pluginConfig as its plugin config), that talks to api.
func effectorAgentConfig(t *testing.T, api *effectorAPI, bin string, pluginConfig map[string]string) *agentConfig {
	t.Helper()
	var config strings.Builder
	for _, k := range slices.Sorted(maps.Keys(pluginConfig)) {
		fmt.Fprintf(&config, "      %s: %q\n", k, pluginConfig[k])
	}
	if config.Len() == 0 {
		config.WriteString("      {}\n")
	}
	yaml := strings.NewReplacer("API_URL", api.URL, "PLUGIN", bin, "CONFIG\n", config.String()).Replace(`
daemon: true
api:
  url: API_URL
  auth:
    client_id: 123e4567-e89b-12d3-a456-426614174000
    client_secret: s
agent_evidence:
  enabled: false
effector:
  listen: 127.0.0.1:0
  public_url: https://agent.example.test
plugins:
  slack:
    type: effector
    source: PLUGIN
    config:
CONFIG
    actions:
      notify-platform:
        effect: notify
        targets:
          include: ["slack-channel:#platform-*"]
`)
	base := mustLoadBase(t, "yaml", yaml)
	rt, err := toRuntime(base.declared, base.skip)
	if err != nil {
		t.Fatal(err)
	}
	return rt
}

// startEffectorAgent starts the effector runtime for config, as Run does, and waits until
// it is ready. The runtime is shut down when the test ends.
func startEffectorAgent(t *testing.T, config *agentConfig) *AgentRunner {
	t.Helper()
	ar := NewAgentRunner(WithInstanceID(uuid.New()))
	ar.UpdateConfig(config)
	if err := ar.DownloadPlugins(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ar.applyEffectors(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ar.shutdownEffectors)
	waitEffectorsReady(t, ar)
	return ar
}

func waitEffectorsReady(t *testing.T, ar *AgentRunner) {
	t.Helper()
	waitFor(t, "the effector runtime to be ready", func() bool {
		effectors := ar.effectorRuntime()
		return effectors != nil && effectors.Ready()
	})
}

// waitFor polls cond for up to 10s.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestAgent_EffectorPluginEndToEnd runs a local-source effector plugin through the agent:
// config load, runtime start (registration, fetch, ready), the heartbeat effector block,
// and shutdown.
func TestAgent_EffectorPluginEndToEnd(t *testing.T) {
	bin := buildFakeEffector(t)
	api := newEffectorAPI(t)
	rt := effectorAgentConfig(t, api, bin, nil)
	ar := startEffectorAgent(t, rt)
	api.mu.Lock()
	reg, _ := json.Marshal(api.registered)
	api.mu.Unlock()
	if !strings.Contains(string(reg), `"plugins":[{"digest":"sha256:`) || !strings.Contains(string(reg), `"name":"slack","version":"0.0.1"`) {
		t.Fatalf("registration = %s", reg)
	}

	// Re-applying the same configuration (a reload that touched only collectors) is a no-op.
	if err := ar.applyEffectors(t.Context(), rt); err != nil {
		t.Fatalf("re-apply: %v", err)
	}

	if err := ar.SendHeartbeat(context.Background(), ar.instanceID); err != nil {
		t.Fatal(err)
	}
	api.mu.Lock()
	block, _ := api.heartbeat["effector"].(map[string]any)
	api.mu.Unlock()
	if block["registration_revision"] != float64(7) || len(block) != 1 {
		t.Fatalf("heartbeat effector block = %v, want the registration revision alone", block)
	}
}

// TestApplyEffectors_DrainOutlivesCancelledContext: the reconciler cancels Run's context
// when another configuration change is pending. A plugin restarting for a configuration
// change still waits for its in-flight call (up to the plugin's own timeout) instead of
// killing it when that context is cancelled.
func TestApplyEffectors_DrainOutlivesCancelledContext(t *testing.T) {
	bin := buildFakeEffector(t)
	api := newEffectorAPI(t)
	marker := filepath.Join(t.TempDir(), "applied")
	ar := startEffectorAgent(t, effectorAgentConfig(t, api, bin, map[string]string{"apply_delay": "2s", "apply_marker": marker}))
	addr := ar.effectorRuntime().ListenAddr()

	if code, reason := api.deliver(t, addr, notifyEffect("e1")); code != http.StatusAccepted {
		t.Fatalf("delivery = %d %s, want 202", code, reason)
	}
	waitFor(t, "the call to start", func() bool {
		_, err := os.Stat(marker + ".started")
		return err == nil
	})

	// The plugin config changes, so the plugin restarts once its call has finished; the
	// context is cancelled while that drain waits.
	changed := effectorAgentConfig(t, api, bin, map[string]string{"apply_delay": "2s", "apply_marker": marker, "revision": "2"})
	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(100*time.Millisecond, cancel)
	if err := ar.applyEffectors(ctx, changed); err != nil {
		t.Fatalf("apply the changed configuration: %v", err)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the plugin was restarted before its in-flight call finished")
	}
}

// TestApplyEffectors_CollectorOnlyStartsNothing: without an enabled effector plugin no
// effector runtime (listener, registration, heartbeat block) is created.
func TestApplyEffectors_CollectorOnlyStartsNothing(t *testing.T) {
	ar := NewAgentRunner()
	config := &agentConfig{Daemon: true, Plugins: map[string]*agentPlugin{"collector": {Source: "./c"}}}
	if err := ar.applyEffectors(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	if ar.effectorRuntime() != nil {
		t.Fatal("an effector runtime was created for a collector-only configuration")
	}
}

// TestApplyEffectors_RemovingTheLastPluginDeregisters: a configuration change that leaves no
// effector plugin registers the instance with no actions, at the same path and base URL,
// before the runtime shuts down (the runtime's registration worker sends it, and Shutdown
// stops the worker), so the API stops delivering to it. An agent stopping (SIGTERM) sends
// no registration: the API retries deliveries until it is back.
func TestApplyEffectors_RemovingTheLastPluginDeregisters(t *testing.T) {
	bin := buildFakeEffector(t)
	api := newEffectorAPI(t)
	ar := startEffectorAgent(t, effectorAgentConfig(t, api, bin, nil))
	regs := api.Registrations()
	last := regs[len(regs)-1]
	if actions, _ := last.body["actions"].([]any); len(actions) != 1 || last.body["base-url"] != "https://agent.example.test" {
		t.Fatalf("registration = %v, want the plugin's action and the public URL", last.body)
	}

	collectorOnly := &agentConfig{Daemon: true, Plugins: map[string]*agentPlugin{"collector": {Source: "./c"}}}
	if err := ar.applyEffectors(t.Context(), collectorOnly); err != nil {
		t.Fatal(err)
	}
	if ar.effectorRuntime().Running() {
		t.Fatal("the effector runtime is still running")
	}
	regs = api.Registrations()
	empty := regs[len(regs)-1]
	// The records are separate bodies, so comparing the two below compares two registrations.
	if actions, _ := last.body["actions"].([]any); len(actions) != 1 {
		t.Fatalf("the earlier registration now reads %v: the fake API recorded one body for both", last.body)
	}
	if actions, ok := empty.body["actions"].([]any); !ok || len(actions) != 0 {
		t.Fatalf("last registration = %v, want an empty action set", empty.body)
	}
	if plugins, ok := empty.body["plugins"].([]any); !ok || len(plugins) != 0 {
		t.Fatalf("last registration = %v, want no plugins", empty.body)
	}
	if empty.path != last.path || empty.body["base-url"] != last.body["base-url"] {
		t.Fatalf("registration without actions at %s %v, want %s %v", empty.path, empty.body["base-url"], last.path, last.body["base-url"])
	}

	// An agent that stops doesn't deregister.
	stopping := startEffectorAgent(t, effectorAgentConfig(t, api, bin, nil))
	n := len(api.Registrations())
	stopping.shutdownEffectors()
	if got := len(api.Registrations()); got != n {
		t.Fatalf("a stopping agent sent %d registrations", got-n)
	}
}

// TestApplyEffectors_DeregisterThatNeverReturnsIsBounded: an API that never answers the
// registration without actions holds Deregister only for effectorDeregisterTimeout; the
// runtime is shut down after it.
func TestApplyEffectors_DeregisterThatNeverReturnsIsBounded(t *testing.T) {
	ar, _ := removeEffectorPluginsAgainst(t, func(w http.ResponseWriter, r *http.Request, release <-chan struct{}) bool {
		select {
		case <-r.Context().Done():
		case <-release:
		}
		return false
	})
	if ar.effectorRuntime().Running() {
		t.Fatal("the effector runtime is still running after the registration without actions timed out")
	}
}

// TestApplyEffectors_DeregisterErrorStillShutsDown: when the API refuses the registration
// without actions, Deregister fails, a warning is logged, and the runtime is shut down.
func TestApplyEffectors_DeregisterErrorStillShutsDown(t *testing.T) {
	ar, logs := removeEffectorPluginsAgainst(t, func(w http.ResponseWriter, _ *http.Request, _ <-chan struct{}) bool {
		w.WriteHeader(http.StatusServiceUnavailable)
		return true
	})
	if ar.effectorRuntime().Running() {
		t.Fatal("the effector runtime is still running after Deregister failed")
	}
	if !strings.Contains(logs, "[WARN]") || !strings.Contains(logs, "Could not register the instance without actions") {
		t.Fatalf("logs = %q, want a warning that the registration without actions failed", logs)
	}
}

// removeEffectorPluginsAgainst starts an agent with one effector plugin against an API that
// passes each registration without actions to answer (effectorAPI.emptyRegistration) until
// release is closed, then applies a configuration without effector plugins, with
// effectorDeregisterTimeout at 200ms. It returns the agent and what it logged at warn and
// above. applyEffectors gets 5s: past that the test fails, after closing release so the
// API accepts the registration and applyEffectors can return.
func removeEffectorPluginsAgainst(t *testing.T, answer func(w http.ResponseWriter, r *http.Request, release <-chan struct{}) bool) (*AgentRunner, string) {
	t.Helper()
	old := effectorDeregisterTimeout
	effectorDeregisterTimeout = 200 * time.Millisecond
	t.Cleanup(func() { effectorDeregisterTimeout = old })
	api := newEffectorAPI(t)
	release := make(chan struct{})
	stop := sync.OnceFunc(func() { close(release) })
	t.Cleanup(stop) // runs before api.Close, which waits for a held request
	api.onEmptyRegistration(func(w http.ResponseWriter, r *http.Request) bool {
		select {
		case <-release:
			return false
		default:
			return answer(w, r, release)
		}
	})
	ar := startEffectorAgent(t, effectorAgentConfig(t, api, buildFakeEffector(t), nil))
	var logs bytes.Buffer
	ar.stateMu.Lock()
	ar.logger = hclog.New(&hclog.LoggerOptions{Output: &logs, Level: hclog.Warn})
	ar.stateMu.Unlock()

	collectorOnly := &agentConfig{Daemon: true, Plugins: map[string]*agentPlugin{"collector": {Source: "./c"}}}
	done := make(chan error, 1)
	go func() { done <- ar.applyEffectors(context.Background(), collectorOnly) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		stop()
		err := <-done
		t.Fatalf("applyEffectors still waited for the registration without actions after 5s (effectorDeregisterTimeout is %s); it returned %v once the API accepted it",
			effectorDeregisterTimeout, err)
	}
	return ar, logs.String()
}

// effectorDaemon is runDaemon with a ready effector runtime, a fake signal and a collector
// run that blocks until the test ends, so the cron wait at shutdown lasts
// daemonCronStopTimeout (2s here). The effector plugin's calls take 3s, longer than that
// wait, and write marker when they finish.
type effectorDaemon struct {
	ar     *AgentRunner
	api    *effectorAPI
	addr   string
	marker string
	sigs   chan<- os.Signal
	exited chan int
	done   chan error
	cancel context.CancelFunc
}

func startEffectorDaemon(t *testing.T) *effectorDaemon {
	t.Helper()
	oldStop := daemonCronStopTimeout
	daemonCronStopTimeout = 2 * time.Second
	t.Cleanup(func() { daemonCronStopTimeout = oldStop })

	api := newEffectorAPI(t)
	marker := filepath.Join(t.TempDir(), "applied")
	ar := startEffectorAgent(t, effectorAgentConfig(t, api, buildFakeEffector(t), map[string]string{"apply_delay": "3s", "apply_marker": marker}))
	schedule := "@every 1s"
	ar.getConfig().Plugins["slow"] = &agentPlugin{Source: "/tmp/slow", Schedule: &schedule}
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	ar.runPluginFunc = func(context.Context, string, *agentPlugin) error {
		select {
		case started <- struct{}{}:
		default:
		}
		<-release
		return nil
	}
	sigCh := make(chan chan<- os.Signal, 1)
	ar.notifySignals = func(c chan<- os.Signal) { sigCh <- c }
	d := &effectorDaemon{ar: ar, api: api, addr: ar.effectorRuntime().ListenAddr(), marker: marker, exited: make(chan int, 1), done: make(chan error, 1)}
	ar.exitFunc = func(code int) { d.exited <- code }
	ctx, cancel := context.WithCancel(context.Background())
	d.cancel = cancel
	t.Cleanup(cancel)
	go func() { d.done <- ar.runDaemon(ctx) }()
	d.sigs = <-sigCh
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the collector run never started")
	}
	if code := readyz(t, d.addr); code != http.StatusOK {
		t.Fatalf("/readyz = %d before the signal, want 200", code)
	}
	if code, reason := api.deliver(t, d.addr, notifyEffect("e1")); code != http.StatusAccepted {
		t.Fatalf("delivery = %d %s, want 202", code, reason)
	}
	waitFor(t, "the effector call to start", func() bool {
		_, err := os.Stat(marker + ".started")
		return err == nil
	})
	return d
}

// assertStopsAcceptingThenExits: right after the signal, while the crons are still stopping,
// /readyz fails and a delivery gets 503; the agent exits only once the effector runtime has
// stopped, after its in-flight call finished.
func (d *effectorDaemon) assertStopsAcceptingThenExits(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for readyz(t, d.addr) == http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("/readyz still answers 200 after the signal")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if code, reason := d.api.deliver(t, d.addr, notifyEffect("e2")); code != http.StatusServiceUnavailable || reason != "shutting-down" {
		t.Fatalf("delivery after the signal = %d %s, want 503 shutting-down", code, reason)
	}
	select {
	case <-d.exited:
		t.Fatal("exited before the checks: the cron wait didn't block")
	default:
	}
	select {
	case code := <-d.exited:
		if code != 0 {
			t.Fatalf("exit code %d, want 0", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent didn't exit")
	}
	if d.ar.effectorRuntime().Running() {
		t.Fatal("the agent exited before the effector runtime stopped")
	}
	if _, err := os.Stat(d.marker); err != nil {
		t.Fatal("the agent exited before the in-flight effector call finished")
	}
	if err := <-d.done; err != nil {
		t.Fatalf("runDaemon: %v", err)
	}
}

// TestRunDaemon_SignalStopsEffectorsBeforeCrons: on SIGTERM the effector runtime stops
// accepting at once and drains while the crons stop, rather than after them.
func TestRunDaemon_SignalStopsEffectorsBeforeCrons(t *testing.T) {
	d := startEffectorDaemon(t)
	d.sigs <- syscall.SIGTERM
	d.assertStopsAcceptingThenExits(t)
}

// TestRunDaemon_SignalDuringReloadDrainStopsEffectors: the same for a SIGTERM that arrives
// while a reload waits for in-flight collector runs.
func TestRunDaemon_SignalDuringReloadDrainStopsEffectors(t *testing.T) {
	d := startEffectorDaemon(t)
	d.cancel() // reload: the drain waits for the blocked collector run
	time.Sleep(50 * time.Millisecond)
	if code := readyz(t, d.addr); code != http.StatusOK {
		t.Fatalf("/readyz = %d during a reload, want 200: a reload keeps the effector runtime", code)
	}
	d.sigs <- syscall.SIGTERM
	d.assertStopsAcceptingThenExits(t)
}

// TestRun_StartsTheEffectorRuntime: Run starts the effector runtime of a daemon
// configuration with an effector plugin, and a reload (Run's context cancelled) leaves it
// running for the next configuration.
func TestRun_StartsTheEffectorRuntime(t *testing.T) {
	api := newEffectorAPI(t)
	config := effectorAgentConfig(t, api, buildFakeEffector(t), nil)
	ar := NewAgentRunner(WithInstanceID(uuid.New()))
	ar.UpdateConfig(config)
	t.Cleanup(ar.shutdownEffectors)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- ar.Run(ctx) }()
	waitEffectorsReady(t, ar)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Run didn't return after its context was cancelled")
	}
	if !ar.effectorRuntime().Ready() {
		t.Fatal("a reload stopped the effector runtime")
	}
}

// TestReconciler_PluginRefusedOverlayIsRejected: a safe overlay the effector plugin refuses
// (Configure answers InvalidArgument) fails to run and falls back. It is reported
// rejected/invalid-config with the plugin's error, and remembered: the poll after the
// failed backoff doesn't run it again (each run cancels the running configuration).
func TestReconciler_PluginRefusedOverlayIsRejected(t *testing.T) {
	bin := buildFakeEffector(t)
	api := newEffectorAPI(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	yaml := strings.NewReplacer("API_URL", api.URL, "PLUGIN", bin).Replace(`
daemon: true
api:
  url: API_URL
  auth:
    client_id: 123e4567-e89b-12d3-a456-426614174000
    client_secret: s
agent_evidence:
  enabled: false
remote_config:
  mode: apply_safe
  overridable_config_flags: ["slack:apply_delay"]
effector:
  listen: 127.0.0.1:0
  public_url: https://agent.example.test
plugins:
  slack:
    type: effector
    source: PLUGIN
    config:
      apply_delay: "0s"
    actions:
      notify-platform:
        effect: notify
        targets:
          include: ["slack-channel:#platform-*"]
`)
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	ar := NewAgentRunner(WithInstanceID(uuid.New()))
	ar.notifySignals = func(chan<- os.Signal) {}
	ar.exitFunc = func(int) {}
	remote := &fakeRemote{}
	clock := &fakeClock{now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	rc := newReconciler(AgentCmd(), path, agentstate.Open(filepath.Join(dir, "state"), nil), ar, hclog.NewNullLogger())
	rc.newRemote = func(agentconfig.Config) remoteAPI { return remote }
	rc.now = clock.Now
	remote.publish(0, `{}`)
	active, err := rc.startup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var bogusRuns atomic.Int32
	go func() {
		_ = rc.run(active, func(ctx context.Context, cfg *agentConfig) error {
			if cfg.Plugins["slack"].Config["apply_delay"] == "bogus" {
				bogusRuns.Add(1)
			}
			ar.UpdateConfig(cfg)
			return ar.Run(ctx)
		})
	}()
	t.Cleanup(ar.shutdownEffectors)
	waitEffectorsReady(t, ar)

	remote.publish(1, `{"plugins":{"slack":{"config":{"apply_delay":"bogus"}}}}`)
	rc.reconcile(t.Context(), triggerPoll)
	select {
	case c := <-rc.runFailed:
		rc.onRunFailed(t.Context(), c)
	case <-time.After(20 * time.Second):
		t.Fatal("the refused overlay didn't fail to run")
	}
	r := remote.lastReport(t)
	msg := ""
	if r.Error != nil {
		msg = *r.Error
	}
	if r.Status != agentconfig.StatusRejected || r.Reason != agentconfig.ReasonInvalidConfig || !strings.Contains(msg, "apply_delay: time: invalid duration") {
		t.Fatalf("report = %s/%s %q, want rejected/invalid-config with the plugin's error", r.Status, r.Reason, msg)
	}
	waitEffectorsReady(t, ar) // the fallback runs

	clock.Advance(11 * time.Minute) // past any failed backoff
	rc.reconcile(t.Context(), triggerPoll)
	select {
	case <-rc.runFailed:
		t.Fatal("the rejected overlay ran again")
	case <-time.After(time.Second):
	}
	if n := bogusRuns.Load(); n != 1 {
		t.Fatalf("the refused overlay ran %d times, want 1", n)
	}
	if r := remote.lastReport(t); r.Status != agentconfig.StatusRejected {
		t.Fatalf("after the next poll: report %s/%s, want the rejection kept", r.Status, r.Reason)
	}
}

// TestReconciler_FileOnlyPluginRefusalIsInvalidConfig: a file edit an effector plugin refuses
// (effectorrt.RefusedError) is reported failed/invalid-config with the plugin's cause and backed
// off; any other run failure stays failed/internal.
func TestReconciler_FileOnlyPluginRefusalIsInvalidConfig(t *testing.T) {
	cases := []struct {
		name       string
		runErr     error
		wantReason string
		wantMsg    string
	}{
		{
			name:       "plugin refused",
			runErr:     fmt.Errorf("plugin ssh: %w", &effectorrt.RefusedError{Err: errors.New("configure: token: required")}),
			wantReason: agentconfig.ReasonInvalidConfig,
			wantMsg:    "config file: plugin ssh: configure: token: required",
		},
		{
			name:       "plugin refused with a NUL and 5 MB of text",
			runErr:     fmt.Errorf("plugin ssh: %w", &effectorrt.RefusedError{Err: errors.New("configure: \"{{.x\x00}}\":\n" + strings.Repeat("provider said: ...", 300_000))}),
			wantReason: agentconfig.ReasonInvalidConfig,
			wantMsg:    "config file: plugin ssh: configure: \"{{.x}}\": provider said: ...",
		},
		{
			name:       "other failure",
			runErr:     errors.New("failed to start"),
			wantReason: agentconfig.ReasonInternal,
			wantMsg:    "the configuration failed to start",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newRemoteHarness(t, remoteConfig("apply_safe", ""))
			active, err := h.rc.startup(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			stop := make(chan struct{})
			done := make(chan error, 1)
			go func() {
				done <- h.rc.run(active, func(ctx context.Context, cfg *agentConfig) error {
					if cfg.Plugins["ssh"].Config["host"] == "refused" {
						return tc.runErr
					}
					select {
					case <-ctx.Done():
						return nil
					case <-stop:
						return errStopRun
					}
				})
			}()
			t.Cleanup(func() {
				close(stop)
				if err := <-done; err != nil && !errors.Is(err, errStopRun) {
					t.Errorf("run: %v", err)
				}
			})
			h.writeConfig(t, strings.Replace(remoteConfig("apply_safe", ""), "host: localhost", "host: refused", 1))
			h.rc.reconcile(t.Context(), triggerFile)
			select {
			case c := <-h.rc.runFailed:
				h.rc.onRunFailed(t.Context(), c)
			case <-time.After(5 * time.Second):
				t.Fatal("the run failure was never notified")
			}
			r := h.remote.lastReport(t)
			msg := ""
			if r.Error != nil {
				msg = *r.Error
			}
			if r.Status != agentconfig.StatusFailed || r.Reason != tc.wantReason || !strings.Contains(msg, tc.wantMsg) {
				t.Fatalf("report = %s/%s %.200q, want failed/%s containing %q", r.Status, r.Reason, msg, tc.wantReason, tc.wantMsg)
			}
			// What the API accepts (checkReportNUL, MaxReportBytes).
			if body, err := json.Marshal(r); err != nil || strings.ContainsRune(msg, 0) || len(body) > agentconfig.MaxReportBytes || len(msg) > 2*maxRefusedCause {
				t.Fatalf("report error has a NUL or is too long: %d bytes (body %d, %v)", len(msg), len(body), err)
			}
			calls := h.pf.callCount()
			h.rc.reconcile(t.Context(), triggerPoll)
			if h.pf.callCount() != calls {
				t.Fatal("the failed file edit must be backed off, not prepared again on the next poll")
			}
		})
	}
}
