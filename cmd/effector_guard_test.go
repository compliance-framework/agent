package cmd

import (
	"testing"

	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Until the effector runtime is wired in, an enabled effector plugin is refused rather than
// run as a collector; a disabled one is ignored.
func TestToRuntime_RejectsEffectorPlugins(t *testing.T) {
	enabled, disabled := true, false
	c := agentconfig.Config{Plugins: map[string]*agentconfig.Plugin{
		"slack": {Type: agentconfig.PluginTypeEffector, Source: "./slack", Enabled: &enabled},
	}}
	_, err := toRuntime(c, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "effector plugins are not supported")

	c.Plugins["slack"].Enabled = &disabled
	_, err = toRuntime(c, nil)
	require.NoError(t, err)
}
