package cmd

import (
	"encoding/json"
	"testing"

	effectorrt "github.com/compliance-framework/agent/internal/effector"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const effectorParamsConfig = effectorConfig + `        params:
          defaults:
            layout: short
            on:
              repeated:
                text: Still failing
          locked: [layout, on.repeated.text]
`

// TestLoadBase_ActionParams: plugins.<p>.actions.<a>.params is read into the action's Params
// (agentconfig.ActionParams), not into its config, and reaches the runtime config.
func TestLoadBase_ActionParams(t *testing.T) {
	t.Setenv("CCF_TEST_SLACK_TOKEN", "xoxb-1")
	base := mustLoadBase(t, "yaml", effectorParamsConfig)
	declaredAction := base.declared.Plugins["slack"].Actions["notify-platform"]
	require.NotNil(t, declaredAction.Params)
	assert.NotContains(t, declaredAction.Config, "params")
	assert.NotContains(t, declaredAction.Config, "_params")

	resolved, _, err := resolveEnv(base.declared, base.declared, func(string) (string, bool) { return "xoxb-1", true })
	require.NoError(t, err)
	rt, err := toRuntime(resolved, base.skip)
	require.NoError(t, err)
	cfg, err := effectorrt.BuildConfig(rt.Effector, map[string]*agentconfig.Plugin{"slack": rt.Plugins["slack"].effector}, "test", nil)
	require.NoError(t, err)
	a := cfg.Plugins["slack"].Actions["notify-platform"]
	require.NotNil(t, a.Params)
	assert.Equal(t, map[string]any{"layout": "short", "on": map[string]any{"repeated": map[string]any{"text": "Still failing"}}}, a.Params.Defaults)
	assert.Equal(t, []string{"layout", "on.repeated.text"}, a.Params.Locked)
	assert.Equal(t, "short", a.Config["template"])
}

func TestLoadBase_ActionParamsNotAnObject(t *testing.T) {
	t.Setenv("CCF_TEST_SLACK_TOKEN", "xoxb-1")
	_, err := loadBase(AgentCmd(), writeConfigFile(t, "yaml", effectorConfig+"        params: [layout]\n"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "params")
}

// TestOverlay_ActionParams: an overlay changes params at plugins.<p>.actions.<a>.params.
// Changing a default needs apply_all (unsafe); adding a lock reduces scope (safe).
func TestOverlay_ActionParams(t *testing.T) {
	t.Setenv("CCF_TEST_SLACK_TOKEN", "xoxb-1")
	base := mustLoadBase(t, "yaml", effectorParamsConfig)

	overlay := json.RawMessage(`{"plugins":{"slack":{"actions":{"notify-platform":{"params":{"defaults":{"layout":"long"}}}}}}}`)
	require.NoError(t, agentconfig.ValidateOverlay(overlay))
	changes, err := agentconfig.Classify(base.declared, overlay, base.declared.EffectiveRemoteConfig())
	require.NoError(t, err)
	require.Len(t, changes, 1)
	assert.Equal(t, "/plugins/slack/actions/notify-platform/params/defaults/layout", changes[0].Path)
	assert.Equal(t, agentconfig.Unsafe, changes[0].Safety)

	merged, err := agentconfig.Merge(base.declared, overlay)
	require.NoError(t, err)
	cfg, err := effectorrt.BuildConfig(merged.Effector, merged.Plugins, "test", nil)
	require.NoError(t, err)
	a := cfg.Plugins["slack"].Actions["notify-platform"]
	require.NotNil(t, a.Params)
	// A merge patch replaces objects key by key: on.repeated.text is kept from the file.
	assert.Equal(t, "long", a.Params.Defaults["layout"])
	assert.Equal(t, map[string]any{"repeated": map[string]any{"text": "Still failing"}}, a.Params.Defaults["on"])
	assert.Equal(t, []string{"layout", "on.repeated.text"}, a.Params.Locked)

	lock := json.RawMessage(`{"plugins":{"slack":{"actions":{"notify-platform":{"params":{"locked":["layout","on.repeated.text","mention"]}}}}}}`)
	changes, err = agentconfig.Classify(base.declared, lock, base.declared.EffectiveRemoteConfig())
	require.NoError(t, err)
	require.Len(t, changes, 1)
	assert.Equal(t, agentconfig.Safe, changes[0].Safety)
}
