package effector

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidate(t *testing.T) {
	l := &fakeLauncher{plugin: &fakePlugin{}}
	reports, err := Validate(t.Context(), testConfig(t), l, nil)
	require.NoError(t, err)
	require.Len(t, reports, 1)
	assert.Equal(t, PluginReport{Name: "slack", Version: "1.0.0", Actions: []string{"notify-platform"}}, reports[0])
	assert.True(t, l.lastProc().Exited(), "the plugin is stopped after validation")

	_, err = Validate(t.Context(), testConfig(t), &fakeLauncher{plugin: &fakePlugin{validate: []string{"nope"}}}, nil)
	assert.ErrorContains(t, err, "action notify-platform: nope")
	failing := &fakeLauncher{plugin: &fakePlugin{}}
	failing.FailNext(1)
	_, err = Validate(t.Context(), testConfig(t), failing, nil)
	assert.ErrorContains(t, err, "launch failed")
}
