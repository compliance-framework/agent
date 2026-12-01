package cmd

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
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

// TestAgent_EffectorPluginEndToEnd runs a local-source effector plugin through the agent:
// config load, runtime start (registration, fetch, ready), the heartbeat effector block,
// and shutdown.
func TestAgent_EffectorPluginEndToEnd(t *testing.T) {
	bin := buildFakeEffector(t)
	var mu sync.Mutex
	var registered, heartbeat map[string]any
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/auth/agent/token":
			_, _ = w.Write([]byte(`{"access_token":"t","token_type":"bearer","expires_in":3600}`))
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/effector"):
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&registered)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"data":{"revision":7,"delivery-keys":[]}}`))
		case r.URL.Path == "/api/agent/effects":
			_, _ = w.Write([]byte(`{"data":[],"meta":{}}`))
		case r.URL.Path == "/api/agent/heartbeat":
			mu.Lock()
			_ = json.NewDecoder(r.Body).Decode(&heartbeat)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"effector":{"resync":false,"delivery_keys":[]}}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer api.Close()

	yaml := strings.NewReplacer("API_URL", api.URL, "PLUGIN", bin).Replace(`
daemon: true
api:
  url: API_URL
  auth:
    client_id: 123e4567-e89b-12d3-a456-426614174000
    client_secret: s
effector:
  listen: 127.0.0.1:0
  public_url: https://agent.example.test
plugins:
  slack:
    type: effector
    source: PLUGIN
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
	ar := NewAgentRunner(WithInstanceID(uuid.New()))
	ar.UpdateConfig(rt)
	if err := ar.DownloadPlugins(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := ar.applyEffectors(t.Context(), rt); err != nil {
		t.Fatal(err)
	}
	defer ar.shutdownEffectors()
	effectors := ar.effectorRuntime()
	deadline := time.Now().Add(10 * time.Second)
	for !effectors.Ready() {
		if time.Now().After(deadline) {
			t.Fatal("effector runtime not ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	reg, _ := json.Marshal(registered)
	mu.Unlock()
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
	mu.Lock()
	block, _ := heartbeat["effector"].(map[string]any)
	mu.Unlock()
	if block["registration_revision"] != float64(7) || !strings.HasPrefix(block["held_digest"].(string), "sha256:") {
		t.Fatalf("heartbeat effector block = %v", block)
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
