package effector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/compliance-framework/api/pkg/effector/params"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testParamsSchema is a parameter schema in the supported subset, with per-transition
// template fields.
const testParamsSchema = `{
  "type": "object",
  "properties": {
    "layout": {"type": "string", "enum": ["short", "long"], "default": "long"},
    "mention": {"type": "boolean", "default": false},
    "limit": {"type": "integer", "minimum": 1, "maximum": 10},
    "on": {"type": "object", "properties": {
      "activated": {"type": "object", "properties": {"text": {"type": "string", "format": "template", "default": "Failing"}}},
      "repeated": {"type": "object", "properties": {"text": {"type": "string", "format": "template", "default": "Still failing"}}}
    }}
  }
}`

// paramsConfig is testConfig with the operator's params (plugins.<p>.actions.<a>.params, as
// JSON-like values) set on notify-platform.
func paramsConfig(t *testing.T, opParams map[string]any) *Config {
	t.Helper()
	block, plugins := testPluginConfig()
	if opParams != nil {
		raw, err := json.Marshal(opParams)
		require.NoError(t, err)
		var ap agentconfig.ActionParams
		require.NoError(t, json.Unmarshal(raw, &ap))
		a := plugins["slack"].Actions["notify-platform"]
		a.Params = &ap
		plugins["slack"].Actions["notify-platform"] = a
	}
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	return cfg
}

func withRuleParams(e *Entry, rule map[string]any) *Entry {
	var doc map[string]any
	if err := json.Unmarshal(e.Doc, &doc); err != nil {
		panic(err)
	}
	doc["action"].(map[string]any)["params"] = rule
	raw, _ := json.Marshal(doc)
	out, err := ParseEntry(raw)
	if err != nil {
		panic(err)
	}
	return out
}

func TestBuildConfig_ActionParams(t *testing.T) {
	cfg := paramsConfig(t, map[string]any{
		"defaults": map[string]any{"layout": "short", "limit": 3},
		"locked":   []any{"layout"},
	})
	a := cfg.Plugins["slack"].Actions["notify-platform"]
	require.NotNil(t, a.Params)
	assert.Equal(t, map[string]any{"layout": "short", "limit": float64(3)}, a.Params.Defaults)
	assert.Equal(t, []string{"layout"}, a.Params.Locked)
	assert.Equal(t, map[string]any{"template": "short", "n": 3}, a.Config)

	t.Run("no params", func(t *testing.T) {
		a := paramsConfig(t, nil).Plugins["slack"].Actions["notify-platform"]
		assert.Nil(t, a.Params)
	})
	t.Run("empty params are none", func(t *testing.T) {
		a := paramsConfig(t, map[string]any{}).Plugins["slack"].Actions["notify-platform"]
		assert.Nil(t, a.Params)
	})
	t.Run("copied, not shared", func(t *testing.T) {
		block, plugins := testPluginConfig()
		declared := &agentconfig.ActionParams{Locked: []string{"layout"}}
		a := plugins["slack"].Actions["notify-platform"]
		a.Params = declared
		plugins["slack"].Actions["notify-platform"] = a
		cfg, err := BuildConfig(block, plugins, "test", nil)
		require.NoError(t, err)
		declared.Locked[0] = "mention"
		assert.Equal(t, []string{"layout"}, cfg.Plugins["slack"].Actions["notify-platform"].Params.Locked)
	})
}

// TestInitPlugin_RefusesNUL: a NUL character where the API would answer the registration
// 400 is refused when the plugin starts (startup, validate, a configuration change), with
// the field's path in the registration body: in the plugin's params schema (a property
// description), target schemes (an identifier, a value pattern, an example) and
// observations, and in the operator's params defaults. Descriptions are exempt: the API
// drops NULs from them. (A NUL in the action's own name, effect or target patterns is
// refused by the configuration's validation.)
func TestInitPlugin_RefusesNUL(t *testing.T) {
	const schema = `{"type":"object","properties":{"layout":{"type":"string","description":"%s"}}}`
	cases := []struct {
		name     string
		schema   string
		manifest func(m *proto.Manifest)
		params   map[string]any
		action   func(a *ActionSpec)
		wantErr  string // the path in the error; "": valid
	}{
		{name: "schema property description", schema: fmt.Sprintf(schema, `a\u0000b`),
			wantErr: "action notify-platform: params.schema.properties.layout.description: must not contain a NUL character"},
		{name: "operator default", schema: fmt.Sprintf(schema, "Layout"), params: map[string]any{"defaults": map[string]any{"layout": "a\x00b"}},
			wantErr: "action notify-platform: params.defaults.layout: must not contain a NUL character"},
		{name: "value pattern", manifest: func(m *proto.Manifest) { m.Capabilities[0].TargetSchemes[0].ValuePattern = "^#[a-z\x00-]+$" },
			wantErr: "action notify-platform: target-schemes[0].value-pattern: must not contain a NUL character"},
		{name: "scheme name", manifest: func(m *proto.Manifest) {
			m.Capabilities[0].TargetSchemes = append(m.Capabilities[0].TargetSchemes, &proto.TargetScheme{Name: "slack\x00user"})
		}, wantErr: "action notify-platform: target-schemes[1].name: must not contain a NUL character"},
		{name: "example", manifest: func(m *proto.Manifest) { m.Capabilities[0].TargetSchemes[0].Example = "#a\x00" },
			wantErr: "action notify-platform: target-schemes[0].example: must not contain a NUL character"},
		{name: "observation type", manifest: func(m *proto.Manifest) {
			m.Capabilities[0].Observations = []*proto.ObservationType{{Type: "ack\x00", Kind: "notice"}}
		}, wantErr: "action notify-platform: observations[0].type: must not contain a NUL character"},
		{name: "descriptions are exempt", manifest: func(m *proto.Manifest) { m.Capabilities[0].TargetSchemes[0].Description = "a\x00b" },
			action: func(a *ActionSpec) { a.Description = "a\x00b" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePlugin{paramsSchema: []byte(tc.schema), manifest: tc.manifest}
			cfg := paramsConfig(t, tc.params)
			if tc.action != nil {
				tc.action(cfg.Plugins["slack"].Actions["notify-platform"])
			}
			_, err := initPlugin(context.Background(), p, cfg.Plugins["slack"], nil)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)

			_, err = Validate(t.Context(), cfg, &fakeLauncher{plugin: p}, nil)
			assert.ErrorContains(t, err, tc.wantErr, "validate refuses it")
			r := New(Options{Launcher: &fakeLauncher{plugin: p}, SkipListenerForTests: true, DisableReconcileTimers: true})
			assert.ErrorContains(t, r.Apply(t.Context(), cfg), tc.wantErr, "startup refuses it")
		})
	}
}

// TestInitPlugin_RefusesWhatRegistrationRefuses: a manifest the API's registration validation
// answers 422 for is refused when the plugin starts (startup, validate), instead of the
// registration being retried forever: no rule kinds, an unknown rule kind, a default
// on-clear outside revert/resolve/none, an invalid scheme name and a value_pattern that
// doesn't compile. An action narrowing to known rule kinds registers only those.
func TestInitPlugin_RefusesWhatRegistrationRefuses(t *testing.T) {
	cases := []struct {
		name     string
		manifest func(c *proto.Capability)
		action   func(a *ActionSpec)
		wantErr  string // "": valid
	}{
		{name: "no rule kinds", manifest: func(c *proto.Capability) { c.RuleKinds = nil },
			wantErr: `action notify-platform: effect "notify" declares no rule kinds`},
		{name: "unknown rule kind", manifest: func(c *proto.Capability) { c.RuleKinds = []string{"state", "sometimes"} },
			wantErr: `action notify-platform: unknown rule kind "sometimes"`},
		{name: "narrowed to known rule kinds", manifest: func(c *proto.Capability) { c.RuleKinds = []string{"state", "sometimes"} },
			action: func(a *ActionSpec) { a.RuleKinds = []string{"state"} }},
		{name: "default on-clear", manifest: func(c *proto.Capability) { c.DefaultOnClear = "archive" },
			wantErr: `action notify-platform: on-clear "archive" must be one of revert, resolve, none`},
		{name: "scheme name", manifest: func(c *proto.Capability) {
			c.TargetSchemes = append(c.TargetSchemes, &proto.TargetScheme{Name: "Slack User"})
		}, wantErr: `action notify-platform: target-schemes[1].name: invalid scheme "Slack User"`},
		{name: "value pattern", manifest: func(c *proto.Capability) { c.TargetSchemes[0].ValuePattern = "^#[a-z" },
			wantErr: "action notify-platform: target-schemes[0].value-pattern: "},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePlugin{manifest: func(m *proto.Manifest) { tc.manifest(m.Capabilities[0]) }}
			cfg := testConfig(t)
			if tc.action != nil {
				tc.action(cfg.Plugins["slack"].Actions["notify-platform"])
			}
			_, err := initPlugin(context.Background(), p, cfg.Plugins["slack"], nil)
			if tc.wantErr == "" {
				require.NoError(t, err)
				return
			}
			assert.ErrorContains(t, err, tc.wantErr)
			_, err = Validate(t.Context(), cfg, &fakeLauncher{plugin: p}, nil)
			assert.ErrorContains(t, err, tc.wantErr, "validate refuses it")
			r := New(Options{Launcher: &fakeLauncher{plugin: p}, SkipListenerForTests: true, DisableReconcileTimers: true})
			assert.ErrorContains(t, r.Apply(t.Context(), cfg), tc.wantErr, "startup refuses it")
		})
	}
}

// TestRuntime_ConfigChangeWithNULIsRefused: a configuration change (a reload) whose params
// defaults hold a NUL is refused, and the plugin keeps its previous actions.
func TestRuntime_ConfigChangeWithNULIsRefused(t *testing.T) {
	p := &fakePlugin{paramsSchema: []byte(testParamsSchema)}
	r, _ := newTestRuntimeWith(t, p, nil, paramsConfig(t, nil))
	err := r.Apply(t.Context(), paramsConfig(t, map[string]any{"defaults": map[string]any{"layout": "short", "on": map[string]any{"repeated": map[string]any{"text": "again\x00"}}}}))
	assert.ErrorContains(t, err, "action notify-platform: params.defaults.on.repeated.text: must not contain a NUL character")
	a, ok := r.registry.Load().Action("notify-platform")
	require.True(t, ok)
	assert.Nil(t, a.Params, "the previous actions are kept")
}

// TestInitPlugin_ParamsChecks covers the startup (and overlay) checks: the schema must be in
// the subset, the operator's defaults must match it, locked paths must exist, and without a
// schema only locked: ["*"] is allowed. Each refuses the plugin.
func TestInitPlugin_ParamsChecks(t *testing.T) {
	cases := []struct {
		name    string
		schema  string
		params  map[string]any
		wantErr []string // substrings; none: valid
	}{
		{name: "valid", schema: testParamsSchema, params: map[string]any{
			"defaults": map[string]any{"layout": "short", "limit": 3, "on": map[string]any{"repeated": map[string]any{"text": "again"}}},
			"locked":   []any{"layout", "on.repeated.text"},
		}},
		{name: "schema without operator params", schema: testParamsSchema},
		{name: "lock all", schema: testParamsSchema, params: map[string]any{"locked": []any{"*"}}},
		{name: "lock all without a schema", params: map[string]any{"locked": []any{"*"}}},
		{name: "schema outside the subset", schema: `{"type":"object","properties":{"text":{"type":"string","pattern":"^a"}}}`,
			wantErr: []string{"params_schema", "text", `"pattern"`}},
		{name: "schema with $ref", schema: `{"type":"object","properties":{"x":{"$ref":"#/defs/x"}}}`,
			wantErr: []string{"params_schema"}},
		{name: "bad default value", schema: testParamsSchema, params: map[string]any{"defaults": map[string]any{"layout": "huge"}},
			wantErr: []string{"params.defaults: layout", "not one of short, long"}},
		{name: "default out of range", schema: testParamsSchema, params: map[string]any{"defaults": map[string]any{"limit": 11}},
			wantErr: []string{"params.defaults: limit: must be at most 10"}},
		{name: "unknown default", schema: testParamsSchema, params: map[string]any{"defaults": map[string]any{"colour": "red"}},
			wantErr: []string{"params.defaults: colour: unknown parameter"}},
		{name: "unknown locked path", schema: testParamsSchema, params: map[string]any{"locked": []any{"on.cleared.text"}},
			wantErr: []string{`params.locked: "on.cleared.text": no such parameter`}},
		{name: "defaults without a schema", params: map[string]any{"defaults": map[string]any{"layout": "short"}},
			wantErr: []string{"params.defaults is set but effect \"notify\" declares no parameters"}},
		{name: "locked path without a schema", params: map[string]any{"locked": []any{"layout"}},
			wantErr: []string{`params.locked: "layout"`}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &fakePlugin{paramsSchema: []byte(tc.schema)}
			spec := paramsConfig(t, tc.params).Plugins["slack"]
			_, err := initPlugin(context.Background(), p, spec, nil)
			if len(tc.wantErr) == 0 {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, want := range tc.wantErr {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

func TestEffectRequest_MergeAndLock(t *testing.T) {
	a := paramsConfig(t, map[string]any{
		"defaults": map[string]any{"layout": "short", "on": map[string]any{"repeated": map[string]any{"text": "op repeated"}}},
		"locked":   []any{"layout", "on.repeated.text", "mention"},
	}).Plugins["slack"].Actions["notify-platform"]
	e := withRuleParams(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{
		"layout":  "long", // locked: the operator's default wins
		"mention": true,   // locked, no operator default: the schema's
		"limit":   4,      // open: the rule's
		"on": map[string]any{
			"activated": map[string]any{"text": "rule activated"}, // open: the rule's
			"repeated":  map[string]any{"text": "rule repeated"},  // locked: the operator's
		},
	})
	req, err := effectRequest(a, e, "resolve", []byte(testParamsSchema))
	require.NoError(t, err)
	assert.Equal(t, map[string]any{
		"layout":  "short",
		"mention": false,
		"limit":   float64(4),
		"on": map[string]any{
			"activated": map[string]any{"text": "rule activated"},
			"repeated":  map[string]any{"text": "op repeated"},
		},
	}, req.GetParams().AsMap())
	assert.Equal(t, "short", req.GetActionConfig().AsMap()["template"])

	t.Run("rule params empty: schema then operator defaults", func(t *testing.T) {
		req, err := effectRequest(a, effectDoc("e2", 1, "activated", "active", "slack-channel:#platform-a"), "resolve", []byte(testParamsSchema))
		require.NoError(t, err)
		assert.Equal(t, map[string]any{
			"layout":  "short",
			"mention": false,
			"on": map[string]any{
				"activated": map[string]any{"text": "Failing"},
				"repeated":  map[string]any{"text": "op repeated"},
			},
		}, req.GetParams().AsMap())
	})

	t.Run("lock all discards the rule's params", func(t *testing.T) {
		a := paramsConfig(t, map[string]any{"locked": []any{"*"}}).Plugins["slack"].Actions["notify-platform"]
		e := withRuleParams(effectDoc("e3", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{"layout": "nope", "x": 1})
		req, err := effectRequest(a, e, "resolve", []byte(testParamsSchema))
		require.NoError(t, err)
		assert.Equal(t, "long", req.GetParams().AsMap()["layout"])
		assert.NotContains(t, req.GetParams().AsMap(), "x")
	})

	t.Run("no schema and no params: params unset", func(t *testing.T) {
		a := paramsConfig(t, nil).Plugins["slack"].Actions["notify-platform"]
		req, err := effectRequest(a, effectDoc("e4", 1, "activated", "active", "slack-channel:#platform-a"), "resolve", nil)
		require.NoError(t, err)
		assert.Nil(t, req.GetParams())
	})

	t.Run("invalid rule params", func(t *testing.T) {
		e := withRuleParams(effectDoc("e5", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{
			"limit": 0, "colour": "red", "layout": "huge",
		})
		_, err := effectRequest(a, e, "resolve", []byte(testParamsSchema))
		var ipe *InvalidParamsError
		require.True(t, errors.As(err, &ipe), "err = %v", err)
		var paths []string
		for _, fe := range ipe.Errors {
			paths = append(paths, fe.Path)
		}
		assert.ElementsMatch(t, []string{"colour", "layout", "limit"}, paths)
	})

	t.Run("rule params for an action without a schema", func(t *testing.T) {
		a := paramsConfig(t, nil).Plugins["slack"].Actions["notify-platform"]
		e := withRuleParams(effectDoc("e6", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{"layout": "short"})
		_, err := effectRequest(a, e, "resolve", nil)
		var ipe *InvalidParamsError
		require.True(t, errors.As(err, &ipe), "err = %v", err)
	})
}

// TestRuntime_InvalidRuleParamsFailWithoutCall: a delivery whose rule params don't match the
// schema is accepted (202), reported failed with the field errors, and never reaches the
// plugin (Apply, Reconcile or ListEffects); a valid one gets the merged params.
func TestRuntime_InvalidRuleParamsFailWithoutCall(t *testing.T) {
	p := &fakePlugin{paramsSchema: []byte(testParamsSchema)}
	rep := &recordingReporter{}
	cfg := paramsConfig(t, map[string]any{"defaults": map[string]any{"layout": "short"}, "locked": []any{"layout"}})
	r, _ := newTestRuntimeWith(t, p, rep, cfg)

	bad := withRuleParams(effectDoc("bad", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{"layout": "long", "limit": 99})
	require.Equal(t, 202, r.Accept(bad).Status)
	good := withRuleParams(effectDoc("good", 1, "activated", "active", "slack-channel:#platform-a"), map[string]any{"layout": "long", "limit": 2})
	require.Equal(t, 202, r.Accept(good).Status)

	waitUntil(t, "two reports", func() bool { return len(rep.Reports()) == 2 })
	var badReport string
	for _, rp := range rep.Reports() {
		if strings.HasPrefix(rp, "bad:") {
			badReport = rp
		}
	}
	assert.True(t, strings.HasPrefix(badReport, "bad:1:failed:"), "report = %q", badReport)
	assert.Contains(t, badReport, "limit: must be at most 10")
	assert.NotContains(t, badReport, "layout", "a locked field set by the rule is overridden, not an error")
	assert.Contains(t, rep.Reports(), "good:1:applied:")

	calls := p.Calls()
	assert.Equal(t, 0, countPrefix(calls, "Apply:bad"), "calls = %v", calls)
	assert.Equal(t, 1, countPrefix(calls, "Apply:good"), "calls = %v", calls)
	require.Len(t, p.Params(), 1)
	assert.Equal(t, map[string]any{
		"layout": "short", "mention": false, "limit": float64(2),
		"on": map[string]any{"activated": map[string]any{"text": "Failing"}, "repeated": map[string]any{"text": "Still failing"}},
	}, p.Params()[0])

	// The held but invalid effect isn't handed to the plugin by ListEffects.
	list, err := r.helperFor("slack").ListEffects(context.Background(), &proto.ListEffectsRequest{})
	require.NoError(t, err)
	require.Len(t, list.GetEffects(), 1)
	assert.Equal(t, "short", list.GetEffects()[0].GetParams().AsMap()["layout"])
}

func TestRegistration_Params(t *testing.T) {
	t.Run("schema, defaults and locks", func(t *testing.T) {
		p := &fakePlugin{paramsSchema: []byte(testParamsSchema)}
		cfg := paramsConfig(t, map[string]any{"defaults": map[string]any{"layout": "short", "limit": 3}, "locked": []any{"layout"}})
		r, _ := newTestRuntimeWith(t, p, nil, cfg)
		reg := r.Registration()
		require.Len(t, reg.Actions, 1)
		got := reg.Actions[0].Params
		require.NotNil(t, got)
		assert.JSONEq(t, testParamsSchema, string(got.Schema))
		assert.Equal(t, map[string]any{"layout": "short", "limit": float64(3)}, got.Defaults)
		assert.Equal(t, []string{"layout"}, got.Locked)
		// The schema the API stores must pass its own check.
		require.NoError(t, params.ValidateSchema(got.Schema))

		body, err := json.Marshal(reg)
		require.NoError(t, err)
		assert.Contains(t, string(body), `"params":{"schema":{`)
		assert.Contains(t, string(body), `"defaults":{"layout":"short","limit":3}`)
		assert.Contains(t, string(body), `"locked":["layout"]`)
	})
	t.Run("schema only", func(t *testing.T) {
		p := &fakePlugin{paramsSchema: []byte(testParamsSchema)}
		r, _ := newTestRuntimeWith(t, p, nil, paramsConfig(t, nil))
		got := r.Registration().Actions[0].Params
		require.NotNil(t, got)
		assert.NotEmpty(t, got.Schema)
		assert.Nil(t, got.Defaults)
		assert.Nil(t, got.Locked)
	})
	t.Run("neither: omitted", func(t *testing.T) {
		r, _ := newTestRuntime(t, &fakePlugin{}, nil)
		reg := r.Registration()
		assert.Nil(t, reg.Actions[0].Params)
		body, err := json.Marshal(reg)
		require.NoError(t, err)
		assert.NotContains(t, string(body), `"params"`)
	})
}

// listingPlugin lists its effects through the helper in Configure, as a plugin rebuilding
// its state after a restart would.
type listingPlugin struct {
	*fakePlugin
	listMu sync.Mutex
	listed [][]*proto.EffectRequest // ListEffects' answer in each Configure
}

func (p *listingPlugin) Configure(ctx context.Context, req *proto.ConfigureRequest, helper ef.HelperServer) (*proto.ConfigureResponse, error) {
	resp, err := helper.ListEffects(ctx, &proto.ListEffectsRequest{})
	if err != nil {
		return nil, err
	}
	p.listMu.Lock()
	p.listed = append(p.listed, resp.GetEffects())
	p.listMu.Unlock()
	return p.fakePlugin.Configure(ctx, req, helper)
}

func (p *listingPlugin) Listed() [][]*proto.EffectRequest {
	p.listMu.Lock()
	defer p.listMu.Unlock()
	return slices.Clone(p.listed)
}

type listingLauncher struct{ p *listingPlugin }

func (l listingLauncher) Launch(context.Context, *PluginSpec, hclog.Logger) (Plugin, Process, error) {
	return l.p, &fakeProc{}, nil
}

// TestRuntime_ListEffectsDuringARestartKeepsLocksAndDefaults: ListEffects from the new
// process's Configure in a configuration-change restart, before its manifest is known,
// gives the effect the operator's locked params and the plugin's default on_clear, from the
// manifest the plugin had before. With no manifest at all an effect has no request (Y10).
func TestRuntime_ListEffectsDuringARestartKeepsLocksAndDefaults(t *testing.T) {
	schema := []byte(`{"type":"object","properties":{"mode":{"type":"string","enum":["dry-run","apply"],"default":"apply"}}}`)
	p := &listingPlugin{fakePlugin: &fakePlugin{paramsSchema: schema}}
	block, plugins := testPluginConfig()
	act := plugins["slack"].Actions["notify-platform"]
	act.Params = &agentconfig.ActionParams{Defaults: map[string]any{"mode": "dry-run"}, Locked: []string{"mode"}}
	plugins["slack"].Actions["notify-platform"] = act
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	r := New(Options{Launcher: listingLauncher{p}, Reporter: &recordingReporter{}, SkipListenerForTests: true, DisableReconcileTimers: true})
	a, _ := NewRegistry(cfg).Action("notify-platform")
	_, err = r.effectRequest(a, effectDoc("e0", 1, "activated", "active", "slack-channel:#platform-a"))
	require.ErrorIs(t, err, errNoManifest, "no manifest at all: no request")

	require.NoError(t, r.Apply(t.Context(), cfg))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	waitUntil(t, "ready", r.Ready)
	require.Equal(t, http.StatusAccepted, r.Accept(effectDoc("e1", 1, "activated", "active", "slack-channel:#platform-a")).Status)
	waitUntil(t, "applied", func() bool { return len(p.Params()) == 1 })
	assert.Equal(t, map[string]any{"mode": "dry-run"}, p.Params()[0])

	plugins["slack"].Config = map[string]string{"token": "rotated"} // restarts the plugin
	cfg2, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	require.NoError(t, r.Apply(t.Context(), cfg2))
	listed := p.Listed()
	require.Len(t, listed, 2)
	require.Len(t, listed[1], 1, "the restart's Configure lists e1")
	assert.Equal(t, map[string]any{"mode": "dry-run"}, listed[1][0].GetParams().AsMap(), "the operator's lock")
	assert.Equal(t, "resolve", listed[1][0].GetOnClear(), "the plugin's default on_clear")
}
