package effector

import (
	"testing"
	"time"

	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildConfig_DefaultsAndOverrides(t *testing.T) {
	block, plugins := testPluginConfig()
	block.StaleAfter = "5m"
	block.Defaults.OnStale = agentconfig.OnStaleKeep
	block.Defaults.ReconcileInterval = "2m"
	plugins["slack"].ApplyTimeout = "7s"
	plugins["disabled"] = &agentconfig.Plugin{Type: agentconfig.PluginTypeEffector, Source: "./x", Enabled: new(bool)}
	plugins["collector"] = &agentconfig.Plugin{Source: "./c"}
	cfg, err := BuildConfig(block, plugins, "v", func(name, source string) (string, string, error) {
		return "/bin/" + name, "sha256:x", nil
	})
	require.NoError(t, err)
	require.Len(t, cfg.Plugins, 1, "only enabled effector plugins")
	assert.Equal(t, 5*time.Minute, cfg.StaleAfter)
	p := cfg.Plugins["slack"]
	assert.Equal(t, 7*time.Second, p.ApplyTimeout)
	assert.Equal(t, agentconfig.DefaultReconcileTimeout, p.ReconcileTimeout)
	assert.Equal(t, 2*time.Minute, p.ReconcileInterval)
	assert.Equal(t, agentconfig.DefaultMaxConcurrency, p.MaxConcurrency)
	assert.Equal(t, "/bin/slack", p.Path)
	assert.Equal(t, "sha256:x", p.Digest)
	a := p.Actions["notify-platform"]
	assert.Equal(t, agentconfig.OnStaleKeep, a.OnStale)
	assert.True(t, a.Allows("slack-channel:#platform-alerts"))
	assert.False(t, a.Allows("slack-channel:#platform-exec"), "excluded")
	assert.False(t, a.Allows("slack-channel:#other"), "not included")
	assert.False(t, a.Allows("garbage"), "not an identity")

	t.Run("bad duration", func(t *testing.T) {
		block, plugins := testPluginConfig()
		plugins["slack"].ApplyTimeout = "-1s"
		_, err := BuildConfig(block, plugins, "v", nil)
		assert.ErrorContains(t, err, "plugins.slack.apply_timeout")
	})
	t.Run("reconcile_interval under the minimum", func(t *testing.T) {
		block, plugins := testPluginConfig()
		plugins["slack"].ReconcileInterval = "59s"
		_, err := BuildConfig(block, plugins, "v", nil)
		assert.ErrorContains(t, err, "plugins.slack.reconcile_interval: 59s is under the minimum of 1m0s")
		block, plugins = testPluginConfig()
		block.Defaults.ReconcileInterval = "1ns"
		_, err = BuildConfig(block, plugins, "v", nil)
		assert.ErrorContains(t, err, "effector.defaults.reconcile_interval: 1ns is under the minimum")
		block, plugins = testPluginConfig()
		plugins["slack"].ReconcileInterval = "1m"
		cfg, err := BuildConfig(block, plugins, "v", nil)
		require.NoError(t, err)
		assert.Equal(t, MinReconcileInterval, cfg.Plugins["slack"].ReconcileInterval)
	})
	t.Run("no effector block", func(t *testing.T) {
		_, plugins := testPluginConfig()
		_, err := BuildConfig(nil, plugins, "v", nil)
		assert.Error(t, err)
	})
}
