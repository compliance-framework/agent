package effector

import (
	"context"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
