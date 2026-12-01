package effector

import (
	"errors"
	"testing"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newTestSupervisor returns a supervisor over a fakeLauncher.
func newTestSupervisor(t *testing.T, p *fakePlugin) (*Supervisor, *fakeLauncher) {
	t.Helper()
	l := &fakeLauncher{plugin: p}
	s := &Supervisor{Launcher: l, Helper: func(string) ef.HelperServer { return nopHelper{} }}
	t.Cleanup(func() {
		for _, name := range s.Names() {
			s.Stop(name)
		}
	})
	return s, l
}

func TestSupervisor_StartInitializesAndStop(t *testing.T) {
	p := &fakePlugin{}
	s, l := newTestSupervisor(t, p)
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))

	assert.Equal(t, []string{"Describe", "Configure", "ValidateAction:notify-platform"}, p.Calls())
	assert.True(t, s.Ready("slack"))
	assert.Equal(t, "fake", s.Manifest("slack").GetName())
	assert.Equal(t, []string{"slack"}, s.Names())
	p.mu.Lock()
	assert.NotNil(t, p.helper, "Configure got the helper")
	p.mu.Unlock()
	_, err := s.Client("other")
	assert.ErrorIs(t, err, ErrPluginUnavailable)

	assert.ErrorContains(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]), "already running")
	assert.Equal(t, 1, l.Launches())

	s.Stop("slack")
	assert.False(t, s.Ready("slack"))
	assert.True(t, l.lastProc().Exited(), "Stop kills the process")
	assert.Empty(t, s.Names())
}

// TestSupervisor_StartChecksActions: an action the plugin can't serve fails the start and
// leaves nothing running.
func TestSupervisor_StartChecksActions(t *testing.T) {
	cases := []struct {
		name   string
		plugin *fakePlugin
		change func(a *ActionSpec)
		want   string
	}{
		{"plugin rejects the action config", &fakePlugin{validate: []string{"template is required"}}, nil, "action notify-platform: template is required"},
		{"effect not declared", &fakePlugin{}, func(a *ActionSpec) { a.Effect = "block" }, `does not declare effect "block"`},
		{"scheme not declared", &fakePlugin{}, func(a *ActionSpec) { a.Include = []string{"github-repo:acme/*"} }, `uses scheme "github-repo"`},
		{"rule kind not supported", &fakePlugin{}, func(a *ActionSpec) { a.RuleKinds = []string{"schedule"} }, `rule kind "schedule"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, l := newTestSupervisor(t, tc.plugin)
			spec := testConfig(t).Plugins["slack"]
			if tc.change != nil {
				tc.change(spec.Actions["notify-platform"])
			}
			err := s.Start(t.Context(), spec)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.False(t, s.Ready("slack"))
			assert.Empty(t, s.Names())
			assert.True(t, l.lastProc().Exited(), "the process is killed")
		})
	}

	t.Run("launch failure", func(t *testing.T) {
		s, l := newTestSupervisor(t, &fakePlugin{})
		l.FailNext(1)
		assert.ErrorContains(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]), "launch failed")
		assert.Empty(t, s.Names())
	})
}

func TestSupervisor_UpdateActions(t *testing.T) {
	p := &fakePlugin{}
	s, l := newTestSupervisor(t, p)
	require.NoError(t, s.Start(t.Context(), testConfig(t).Plugins["slack"]))

	next := testConfig(t).Plugins["slack"]
	next.Actions["notify-platform"].Effect = "block"
	assert.ErrorContains(t, s.UpdateActions(t.Context(), next), `does not declare effect "block"`)

	next = testConfig(t).Plugins["slack"]
	require.NoError(t, s.UpdateActions(t.Context(), next))
	assert.Equal(t, 2, countCalls(p.Calls(), "ValidateAction:notify-platform"))
	assert.Equal(t, 1, l.Launches(), "no restart")

	missing := testConfig(t).Plugins["slack"]
	missing.Name = "other"
	assert.True(t, errors.Is(s.UpdateActions(t.Context(), missing), ErrPluginUnavailable))
}

func countCalls(calls []string, want string) int {
	n := 0
	for _, c := range calls {
		if c == want {
			n++
		}
	}
	return n
}
