//go:build unix

package effector

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// cmdCapture records the plugin commands a GoPluginLauncher starts, so a test can signal
// the processes.
type cmdCapture struct {
	mu   sync.Mutex
	cmds []*exec.Cmd
}

func (c *cmdCapture) command(ctx context.Context, path string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path)
	c.mu.Lock()
	c.cmds = append(c.cmds, cmd)
	c.mu.Unlock()
	return cmd
}

func (c *cmdCapture) last() *os.Process {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cmds[len(c.cmds)-1].Process
}

// freeze stops p (SIGSTOP): it stays alive but answers nothing, pings included. It is
// killed at the end of the test.
func freeze(t *testing.T, p *os.Process) {
	t.Helper()
	require.NoError(t, p.Signal(syscall.SIGSTOP))
	t.Cleanup(func() { _ = p.Signal(syscall.SIGKILL) })
}

// returnsWithin runs f and fails the test if it hasn't returned within d. On a timeout it
// kills stuck (a frozen process f waits on) so f can return.
func returnsWithin(t *testing.T, what string, d time.Duration, stuck *os.Process, f func()) {
	t.Helper()
	done := make(chan struct{})
	start := time.Now()
	go func() { f(); close(done) }()
	select {
	case <-done:
		t.Logf("%s returned after %v", what, time.Since(start))
	case <-time.After(d):
		t.Errorf("%s has not returned after %v with a frozen plugin", what, d)
		_ = stuck.Signal(syscall.SIGKILL)
		<-done
	}
}

// TestSupervisor_FrozenPluginIsKilledAndRestarted: a plugin frozen with SIGSTOP stops
// answering pings. go-plugin's graceful Kill sends it a Shutdown RPC with no deadline, which
// it never answers: the process is killed after the launcher's KillTimeout, the plugin is
// restarted, and Ready doesn't wait for the kill. Stop on a frozen plugin returns within
// the kill timeout too.
func TestSupervisor_FrozenPluginIsKilledAndRestarted(t *testing.T) {
	spec := testConfig(t).Plugins["slack"]
	spec.Path = buildFakePlugin(t)
	cc := &cmdCapture{}
	restarted := make(chan struct{}, 4)
	const killTimeout = 1500 * time.Millisecond
	s := &Supervisor{
		Launcher:      GoPluginLauncher{Command: cc.command, KillTimeout: killTimeout},
		Helper:        func(string) ef.HelperServer { return nopHelper{} },
		OnRestart:     func(string) { restarted <- struct{}{} },
		RestartBase:   50 * time.Millisecond,
		CheckInterval: 50 * time.Millisecond,
		PingTimeout:   200 * time.Millisecond,
	}
	require.NoError(t, s.Start(t.Context(), spec))
	t.Cleanup(func() { s.Stop("slack") })

	first := cc.last()
	freeze(t, first)
	frozenAt := time.Now()
	waitUntil(t, "not ready", func() bool { return !s.Ready("slack") })
	assert.Less(t, time.Since(frozenAt), killTimeout-300*time.Millisecond,
		"Ready answers while the watcher kills the frozen process")
	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		_ = first.Signal(syscall.SIGKILL)
		t.Fatal("the frozen plugin was not restarted")
	}
	require.True(t, s.Ready("slack"))
	require.NotEqual(t, first.Pid, cc.last().Pid)

	second := cc.last()
	freeze(t, second)
	returnsWithin(t, "Stop", killTimeout+3*time.Second, second, func() { s.Stop("slack") })
}

// TestRuntime_ShutdownKillsAFrozenPlugin: Shutdown returns within its context plus the
// launcher's kill timeout when a plugin process is frozen (SIGSTOP), as on the agent's
// SIGTERM path.
func TestRuntime_ShutdownKillsAFrozenPlugin(t *testing.T) {
	block, plugins := testPluginConfig()
	plugins["slack"].Source = buildFakePlugin(t)
	cfg, err := BuildConfig(block, plugins, "test", func(_, source string) (string, string, error) { return source, "", nil })
	require.NoError(t, err)
	cc := &cmdCapture{}
	const killTimeout = time.Second
	r := New(Options{
		Launcher:               GoPluginLauncher{Command: cc.command, KillTimeout: killTimeout},
		Reporter:               &recordingReporter{},
		SkipListenerForTests:   true,
		DisableReconcileTimers: true,
	})
	require.NoError(t, r.Apply(t.Context(), cfg))
	waitUntil(t, "ready", r.Ready)
	proc := cc.last()
	freeze(t, proc)

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	returnsWithin(t, "Shutdown", time.Second+killTimeout+3*time.Second, proc, func() { r.Shutdown(ctx) })
}

// TestSupervisor_CallOnAReplacedRealClientIsGone: a call made on the client of a process the
// watcher has since killed and replaced fails with gRPC's Canceled ("the client connection
// is closing"), not Unavailable. It is a gone process (not reported as the effect's failure).
func TestSupervisor_CallOnAReplacedRealClientIsGone(t *testing.T) {
	spec := testConfig(t).Plugins["slack"]
	spec.Path = buildFakePlugin(t)
	cc := &cmdCapture{}
	restarted := make(chan struct{}, 1)
	s := &Supervisor{
		Launcher:      GoPluginLauncher{Command: cc.command},
		Helper:        func(string) ef.HelperServer { return nopHelper{} },
		OnRestart:     func(string) { restarted <- struct{}{} },
		RestartBase:   20 * time.Millisecond,
		CheckInterval: time.Hour,
	}
	require.NoError(t, s.Start(t.Context(), spec))
	t.Cleanup(func() { s.Stop("slack") })
	old, err := s.Client("slack") // as execFor gets it before calling
	require.NoError(t, err)

	require.NoError(t, cc.last().Signal(syscall.SIGKILL))
	waitUntil(t, "exited", func() bool { _, err := s.Client("slack"); return err != nil }) // wakes the watcher
	select {
	case <-restarted:
	case <-time.After(10 * time.Second):
		t.Fatal("the plugin was not restarted")
	}
	doc, err := json.Marshal(map[string]any{"id": "e1", "generation": 1})
	require.NoError(t, err)
	_, err = old.Apply(t.Context(), &proto.EffectRequest{Action: "notify-platform", EffectDocument: doc})
	require.Error(t, err)
	t.Logf("call on the replaced client: %v", err)
	assert.True(t, s.Gone("slack", old, err))
}
