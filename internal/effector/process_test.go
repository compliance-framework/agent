package effector

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/known/structpb"
)

// buildFakePlugin builds testdata/fakeplugin, a real go-plugin effector binary.
func buildFakePlugin(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds a plugin binary")
	}
	bin := filepath.Join(t.TempDir(), "fakeplugin")
	cmd := exec.Command("go", "build", "-o", bin, "./testdata/fakeplugin")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fakeplugin: %v\n%s", err, out)
	}
	return bin
}

// hungPlugin writes a plugin binary that never completes the go-plugin handshake.
func hungPlugin(t *testing.T) *PluginSpec {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "hung")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\nexec sleep 300\n"), 0o755))
	spec := testConfig(t).Plugins["slack"]
	spec.Path = bin
	return spec
}

// TestGoPluginLauncher_CancelEndsAHungStart: a plugin that never completes the handshake is
// killed when Launch's ctx is done, instead of after go-plugin's one-minute StartTimeout.
func TestGoPluginLauncher_CancelEndsAHungStart(t *testing.T) {
	spec := hungPlugin(t)
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, _, err := GoPluginLauncher{}.Launch(ctx, spec, hclog.NewNullLogger())
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(start), 5*time.Second)
}

// TestSupervisor_StopEndsAHungRestart: stopping a plugin whose restart is stuck before the
// handshake returns at once (Runtime.Shutdown and configuration changes call Stop while
// holding the runtime's lock).
func TestSupervisor_StopEndsAHungRestart(t *testing.T) {
	s := &Supervisor{
		Launcher:      GoPluginLauncher{},
		Helper:        func(string) ef.HelperServer { return nopHelper{} },
		RestartBase:   10 * time.Millisecond,
		CheckInterval: 10 * time.Millisecond,
	}
	s.Supervise(hungPlugin(t)) // the watcher launches it; the handshake never comes
	time.Sleep(300 * time.Millisecond)
	start := time.Now()
	s.Stop("slack")
	assert.Less(t, time.Since(start), 5*time.Second)
}

// TestGoPluginLauncher_ProcessOutlivesItsStartContext: ctx bounds the start only; a started
// plugin keeps running after it is done, until Kill.
func TestGoPluginLauncher_ProcessOutlivesItsStartContext(t *testing.T) {
	spec := testConfig(t).Plugins["slack"]
	spec.Path = buildFakePlugin(t)
	ctx, cancel := context.WithCancel(t.Context())
	_, proc, err := GoPluginLauncher{}.Launch(ctx, spec, hclog.NewNullLogger())
	require.NoError(t, err)
	cancel()
	time.Sleep(200 * time.Millisecond)
	require.False(t, proc.Exited())
	require.NoError(t, proc.Ping())
	proc.Kill()
	waitUntil(t, "the process to exit", proc.Exited)
}

// reportingHelper is an EffectorHelper that forwards ReportStatus calls to a channel.
type reportingHelper struct {
	nopHelper
	reports chan *proto.ReportStatusRequest
}

func (h *reportingHelper) ReportStatus(_ context.Context, req *proto.ReportStatusRequest) (*proto.ReportStatusResponse, error) {
	h.reports <- req
	return &proto.ReportStatusResponse{}, nil
}

// TestSupervisor_RealPluginCrashAndRestart runs a real plugin process over go-plugin: the
// first Apply crashes it, the supervisor restarts and configures it again (with a new
// helper connection), and the restarted plugin's ReportStatus reaches the helper.
func TestSupervisor_RealPluginCrashAndRestart(t *testing.T) {
	bin := buildFakePlugin(t)
	spec := testConfig(t).Plugins["slack"]
	spec.Path = bin
	spec.Config = map[string]string{"crash_marker": filepath.Join(t.TempDir(), "crashed")}
	helper := &reportingHelper{reports: make(chan *proto.ReportStatusRequest, 4)}
	restarted := make(chan string, 1)
	s := &Supervisor{
		Launcher:      GoPluginLauncher{},
		Helper:        func(string) ef.HelperServer { return helper },
		OnRestart:     func(name string) { restarted <- name },
		RestartBase:   50 * time.Millisecond,
		CheckInterval: 50 * time.Millisecond,
	}
	require.NoError(t, s.Start(t.Context(), spec))
	defer s.Stop("slack")
	assert.Equal(t, "fakeplugin", s.Manifest("slack").GetName())

	doc, err := json.Marshal(map[string]any{"id": "e1", "generation": 3})
	require.NoError(t, err)
	req := &proto.EffectRequest{Action: "notify-platform", EffectDocument: doc}
	client, err := s.Client("slack")
	require.NoError(t, err)
	_, err = client.Apply(t.Context(), req)
	require.Error(t, err, "the first Apply crashes the plugin")

	select {
	case name := <-restarted:
		assert.Equal(t, "slack", name)
	case <-time.After(10 * time.Second):
		t.Fatal("the plugin was not restarted")
	}
	client, err = s.Client("slack")
	require.NoError(t, err)
	res, err := client.Apply(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, ef.StatusInProgress, res.GetStatus())
	select {
	case rep := <-helper.reports:
		assert.Equal(t, "e1", rep.GetEffectId())
		assert.Equal(t, uint64(3), rep.GetGeneration())
		assert.Equal(t, ef.StatusApplied, rep.GetResult().GetStatus())
	case <-time.After(10 * time.Second):
		t.Fatal("no ReportStatus from the restarted plugin")
	}
}

// TestRuntime_RealPluginCrashRestartReplay: through the runtime, a real plugin process
// crashes on its first Apply. The failed call wakes the watcher (its interval is an hour
// here) and is not reported; the supervisor restarts the plugin, the effect is replayed, and
// the plugin's asynchronous ReportStatus reaches the reporter through the helper.
func TestRuntime_RealPluginCrashRestartReplay(t *testing.T) {
	bin := buildFakePlugin(t)
	block, plugins := testPluginConfig()
	plugins["slack"].Source = bin
	plugins["slack"].Config = map[string]string{"crash_marker": filepath.Join(t.TempDir(), "crashed")}
	cfg, err := BuildConfig(block, plugins, "test", func(_, source string) (string, string, error) { return source, "", nil })
	require.NoError(t, err)
	rep := &recordingReporter{}
	r := New(Options{
		Reporter:               rep,
		RestartBase:            50 * time.Millisecond,
		CheckInterval:          time.Hour,
		DisableReconcileTimers: true,
		SkipListenerForTests:   true,
	})
	require.NoError(t, r.Apply(t.Context(), cfg))
	defer r.Shutdown(context.Background())
	waitUntil(t, "ready", r.Ready)

	require.Equal(t, 202, r.Accept(effectDoc("e1", 3, "activated", "active", "slack-channel:#platform-a")).Status)
	deadline := time.Now().Add(20 * time.Second)
	for countPrefix(rep.Reports(), "e1:3:applied:posted") == 0 {
		require.True(t, time.Now().Before(deadline), "reports = %v", rep.Reports())
		time.Sleep(20 * time.Millisecond)
	}
	assert.Zero(t, countPrefix(rep.Reports(), "e1:3:failed"), "the crash is not the effect's failure: %v", rep.Reports())
}

// secretHelper is a helper whose ListEffects returns action config with a secret in it, as
// the runtime's does once ${env:} references are resolved.
type secretHelper struct{ nopHelper }

func (secretHelper) ListEffects(context.Context, *proto.ListEffectsRequest) (*proto.ListEffectsResponse, error) {
	cfg, _ := structpb.NewStruct(map[string]any{"webhook_secret": "s3cr3t"})
	return &proto.ListEffectsResponse{Effects: []*proto.EffectRequest{{Action: "notify-platform", ActionConfig: cfg}}}, nil
}

// TestGoPluginLauncher_OtherProcessesCantCallThePluginOrTheHelper: the plugin's socket and
// the helper's are files any process running as the agent's user can open, so a client
// other than the agent connecting to either is refused (go-plugin's AutoMTLS): it can't
// call the plugin's Apply on a target the agent refuses, nor read the action config from
// the helper's ListEffects. The agent's own client works.
func TestGoPluginLauncher_OtherProcessesCantCallThePluginOrTheHelper(t *testing.T) {
	sockets, err := os.MkdirTemp("", "x4") // short: a Unix socket path is limited to ~100 bytes
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(sockets) })
	t.Setenv("TMPDIR", sockets) // where the agent's side creates the helper's socket
	spec := testConfig(t).Plugins["slack"]
	spec.Path = buildFakePlugin(t)
	plug, proc, err := GoPluginLauncher{}.Launch(t.Context(), spec, hclog.NewNullLogger())
	require.NoError(t, err)
	t.Cleanup(proc.Kill)
	marker := filepath.Join(t.TempDir(), "applied")
	cfg, err := structpb.NewStruct(map[string]any{"apply_marker": marker})
	require.NoError(t, err)
	_, err = plug.Configure(t.Context(), &proto.ConfigureRequest{Config: cfg}, secretHelper{})
	require.NoError(t, err)
	doc := []byte(`{"id":"e1","generation":1,"action":{"effector-action":"notify-platform","effect":"notify"},` +
		`"target":{"identity":"slack-channel:#platform-exec","scheme":"slack-channel","value":"#platform-exec"}}`)
	_, err = plug.Apply(t.Context(), &proto.EffectRequest{Action: "notify-platform", EffectDocument: doc})
	require.NoError(t, err, "the agent's own client")
	require.FileExists(t, marker)
	require.NoError(t, os.Remove(marker))

	dial := func(addr string) *grpc.ClientConn {
		conn, err := grpc.NewClient("unix://"+addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		require.NoError(t, err)
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	addr := proc.(goPluginProcess).client.ReattachConfig().Addr.String()
	_, err = proto.NewEffectorClient(dial(addr)).Apply(ctx, &proto.EffectRequest{Action: "notify-platform", EffectDocument: doc})
	assert.Error(t, err, "another client calls the plugin's Apply")
	assert.NoFileExists(t, marker)

	entries, err := os.ReadDir(sockets)
	require.NoError(t, err)
	helpers := 0
	for _, e := range entries {
		if e.Type()&os.ModeSocket == 0 {
			continue
		}
		helpers++
		list, err := proto.NewEffectorHelperClient(dial(filepath.Join(sockets, e.Name()))).ListEffects(ctx, &proto.ListEffectsRequest{})
		assert.Error(t, err, "another client calls the helper's ListEffects: %v", list.GetEffects())
	}
	require.NotZero(t, helpers, "the helper's socket wasn't found in %s", sockets)
}
