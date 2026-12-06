package cmd

import (
	"errors"
	"strings"
	"testing"

	"github.com/compliance-framework/api/pkg/agentconfig"
)

const effectorConfig = `
daemon: true
api:
  url: http://localhost:8080
  auth:
    client_id: 123e4567-e89b-12d3-a456-426614174000
    client_secret: s
effector:
  listen: 127.0.0.1:0
  public_url: https://agent.example.test
plugins:
  collector:
    source: ./plugin-collector
    schedule: "0 * * * *"
  slack:
    type: effector
    source: ./effector-slack
    apply_timeout: 20s
    config:
      bot_token: ${env:CCF_TEST_SLACK_TOKEN}
    actions:
      notify-platform:
        description: Alerts
        effect: notify
        targets:
          include: ["slack-channel:#platform-*"]
          exclude: ["slack-channel:#platform-exec"]
        config:
          template: short
          channel_token: ${env:CCF_TEST_SLACK_TOKEN}
`

func TestLoadBase_EffectorPlugin(t *testing.T) {
	t.Setenv("CCF_TEST_SLACK_TOKEN", "xoxb-1")
	base := mustLoadBase(t, "yaml", effectorConfig)
	resolved, _, err := resolveEnv(base.declared, base.declared, func(n string) (string, bool) {
		if n == "CCF_TEST_SLACK_TOKEN" {
			return "xoxb-1", true
		}
		return "", false
	})
	if err != nil {
		t.Fatalf("resolveEnv: %v", err)
	}
	rt, err := toRuntime(resolved, base.skip)
	if err != nil {
		t.Fatal(err)
	}
	if rt.Effector == nil || rt.Effector.PublicURL != "https://agent.example.test" {
		t.Fatalf("effector block not carried to runtime: %+v", rt.Effector)
	}
	slack := rt.Plugins["slack"]
	if !slack.isEffector() || slack.effector == nil {
		t.Fatalf("slack is not an effector plugin: %+v", slack)
	}
	if rt.Plugins["collector"].isEffector() {
		t.Fatal("collector classified as effector")
	}
	a := slack.effector.Actions["notify-platform"]
	if a.Effect != "notify" || a.Config["channel_token"] != "xoxb-1" || slack.Config["bot_token"] != "xoxb-1" {
		t.Fatalf("action or plugin config not resolved: %+v %+v", a, slack.Config)
	}
	if got := rt.effectorPlugins(); len(got) != 1 || got["slack"] == nil {
		t.Fatalf("effectorPlugins = %v", got)
	}
}

// TestResolveEnv_EffectorPluginConfigHasNoLeniency: an unset variable that an effector
// plugin's config file references fails with env-missing, as in action config, instead of
// reaching the plugin as a literal credential. A collector plugin with the same keeps the
// R60 warning, and its value reaches it unchanged.
func TestResolveEnv_EffectorPluginConfigHasNoLeniency(t *testing.T) {
	unset := func(string) (string, bool) { return "", false }
	withEffector := strings.NewReplacer(
		"    schedule: \"0 * * * *\"\n", "    schedule: \"0 * * * *\"\n    config:\n      token: ${env:CCF_TEST_UNSET}\n",
		"      bot_token: ${env:CCF_TEST_SLACK_TOKEN}", "      bot_token: ${env:CCF_TEST_UNSET}",
		"          channel_token: ${env:CCF_TEST_SLACK_TOKEN}\n", "",
	).Replace(effectorConfig)
	base := mustLoadBase(t, "yaml", withEffector)
	_, _, err := resolveEnv(base.declared, base.declared, unset)
	if !errors.Is(err, agentconfig.ErrEnvMissing) || !strings.Contains(err.Error(), "/plugins/slack/config/bot_token") {
		t.Fatalf("effector plugin config: err = %v, want env-missing at /plugins/slack/config/bot_token", err)
	}

	// Without the effector plugin's reference, the collector's unset variable is a warning.
	collectorOnly := strings.Replace(withEffector, "      bot_token: ${env:CCF_TEST_UNSET}", "      bot_token: xoxb-1", 1)
	base = mustLoadBase(t, "yaml", collectorOnly)
	resolved, warnings, err := resolveEnv(base.declared, base.declared, unset)
	if err != nil {
		t.Fatalf("collector plugin config: %v", err)
	}
	if len(warnings) != 1 || warnings[0].Path != "/plugins/collector/config/token" || warnings[0].Code != agentconfig.FieldCodeEnvMissing {
		t.Fatalf("warnings = %+v, want one env-missing warning for the collector", warnings)
	}
	if got := resolved.Plugins["collector"].Config["token"]; got != "${env:CCF_TEST_UNSET}" {
		t.Fatalf("collector token = %q, want the literal unchanged", got)
	}
}

// TestResolveEnv_DisabledEffectorPluginKeepsLeniency: a disabled effector plugin never runs,
// so an unset variable its config file references is the R60 warning, as for a collector, and
// the value is passed unchanged. One an overlay introduced still fails with env-missing, and a
// change that enables the plugin brings back the effector plugin's env-missing error.
func TestResolveEnv_DisabledEffectorPluginKeepsLeniency(t *testing.T) {
	unset := func(string) (string, bool) { return "", false }
	disabled := strings.NewReplacer(
		"    type: effector\n", "    type: effector\n    enabled: false\n",
		"      bot_token: ${env:CCF_TEST_SLACK_TOKEN}", "      bot_token: ${env:CCF_TEST_UNSET}",
		"          channel_token: ${env:CCF_TEST_SLACK_TOKEN}\n", "",
	).Replace(effectorConfig)
	base := mustLoadBase(t, "yaml", disabled)
	resolved, warnings, err := resolveEnv(base.declared, base.declared, unset)
	if err != nil {
		t.Fatalf("disabled effector plugin config: %v", err)
	}
	if len(warnings) != 1 || warnings[0].Path != "/plugins/slack/config/bot_token" || warnings[0].Code != agentconfig.FieldCodeEnvMissing {
		t.Fatalf("warnings = %+v, want one env-missing warning for the disabled effector plugin", warnings)
	}
	if got := resolved.Plugins["slack"].Config["bot_token"]; got != "${env:CCF_TEST_UNSET}" {
		t.Fatalf("slack bot_token = %q, want the literal unchanged", got)
	}

	// An overlay that introduces the unset variable still fails, as for a collector.
	file := mustLoadBase(t, "yaml", strings.Replace(disabled, "${env:CCF_TEST_UNSET}", "xoxb-1", 1))
	if _, _, err := resolveEnv(base.declared, file.declared, unset); !errors.Is(err, agentconfig.ErrEnvMissing) {
		t.Fatalf("overlay-introduced: err = %v, want env-missing", err)
	}

	// An overlay that enables the plugin gets the enabled effector plugin's error.
	enabled := mustLoadBase(t, "yaml", strings.Replace(disabled, "    enabled: false\n", "    enabled: true\n", 1))
	if _, _, err := resolveEnv(enabled.declared, base.declared, unset); !errors.Is(err, agentconfig.ErrEnvMissing) || !strings.Contains(err.Error(), "/plugins/slack/config/bot_token") {
		t.Fatalf("enabled: err = %v, want env-missing at /plugins/slack/config/bot_token", err)
	}
}

func TestLoadBase_EffectorValidation(t *testing.T) {
	cases := []struct {
		name, yaml, want string
	}{
		{
			name: "daemon required",
			yaml: strings.Replace(effectorConfig, "daemon: true", "daemon: false", 1),
			want: "/daemon",
		},
		{
			name: "effector block required",
			yaml: strings.Replace(effectorConfig, "effector:\n  listen: 127.0.0.1:0\n  public_url: https://agent.example.test\n", "", 1),
			want: "/effector",
		},
		{
			name: "api auth required",
			yaml: strings.Replace(effectorConfig, "  auth:\n    client_id: 123e4567-e89b-12d3-a456-426614174000\n    client_secret: s\n", "", 1),
			want: "/api/auth: an enabled effector plugin needs api auth (client_id and client_secret)",
		},
		{
			name: "no schedule on effectors",
			yaml: strings.Replace(effectorConfig, "    apply_timeout: 20s\n", "    apply_timeout: 20s\n    schedule: \"* * * * *\"\n", 1),
			want: "/plugins/slack/schedule",
		},
		{
			name: "actions only on effectors",
			yaml: strings.Replace(effectorConfig, "    schedule: \"0 * * * *\"\n", "    schedule: \"0 * * * *\"\n    actions:\n      x:\n        effect: notify\n        targets:\n          include: [\"a:b\"]\n", 1),
			want: "/plugins/collector/actions",
		},
		{
			name: "reconcile_interval under the minimum",
			yaml: strings.Replace(effectorConfig, "    apply_timeout: 20s\n", "    apply_timeout: 20s\n    reconcile_interval: 30s\n", 1),
			want: "/plugins/slack/reconcile_interval: 30s is under the minimum of 1m0s",
		},
		{
			name: "default reconcile_interval under the minimum",
			yaml: strings.Replace(effectorConfig, "  public_url: https://agent.example.test\n", "  public_url: https://agent.example.test\n  defaults:\n    reconcile_interval: 1ns\n", 1),
			want: "/effector/defaults/reconcile_interval: 1ns is under the minimum",
		},
		{
			name: "bad target pattern",
			yaml: strings.Replace(effectorConfig, `"slack-channel:#platform-*"`, `"Slack:#x"`, 1),
			want: "/plugins/slack/actions/notify-platform/targets/include/0",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadBase(AgentCmd(), writeConfigFile(t, "yaml", tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("loadBase error = %v, want one mentioning %s", err, tc.want)
			}
		})
	}
}

// TestLoadBase_DisabledEffectorNeedsNoBlock: a disabled effector plugin needs neither the
// effector block nor api auth.
func TestLoadBase_DisabledEffectorNeedsNoBlock(t *testing.T) {
	yaml := strings.Replace(effectorConfig, "effector:\n  listen: 127.0.0.1:0\n  public_url: https://agent.example.test\n", "", 1)
	yaml = strings.Replace(yaml, "  auth:\n    client_id: 123e4567-e89b-12d3-a456-426614174000\n    client_secret: s\n", "", 1) // nor api auth
	yaml = strings.Replace(yaml, "    type: effector\n", "    type: effector\n    enabled: false\n", 1)
	base := mustLoadBase(t, "yaml", strings.Replace(yaml, "daemon: true", "daemon: false", 1))
	rt, err := toRuntime(base.declared, base.skip)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := rt.Plugins["slack"]; ok || rt.Effector != nil {
		t.Fatal("disabled effector plugin reached the runtime")
	}
}

func TestSetupCron_SkipsEffectorPlugins(t *testing.T) {
	schedule := "* * * * *"
	ar := NewAgentRunner()
	ar.UpdateConfig(&agentConfig{Plugins: map[string]*agentPlugin{
		"collector": {Source: "/tmp/c", Schedule: &schedule},
		"slack":     {Source: "/tmp/s", Type: agentconfig.PluginTypeEffector},
	}})
	c, err := ar.setupCron(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n := len(c.Entries()); n != 1 {
		t.Fatalf("cron entries = %d, want 1 (effector plugins are not scheduled)", n)
	}
	if _, ok := ar.pluginRunSnapshot().Errors["slack"]; ok {
		t.Fatal("effector plugin in run state")
	}
	snap := ar.pluginRunSnapshot()
	for _, name := range snap.Pending {
		if name == "slack" {
			t.Fatal("effector plugin pending in agent evidence run state")
		}
	}
}

// TestOverlay_ReconcileIntervalUnderTheMinimumIsRefused: agentconfig classifies
// reconcile_interval as data-only, so apply_safe would apply an API overlay setting it: one
// under the agent's minimum is rejected (invalid-config), and the file keeps running. One at
// the minimum is applied.
func TestOverlay_ReconcileIntervalUnderTheMinimumIsRefused(t *testing.T) {
	yaml := strings.NewReplacer("daemon: true\n", "daemon: true\nremote_config:\n  mode: apply_safe\n",
		"${env:CCF_TEST_SLACK_TOKEN}", "t").Replace(effectorConfig)
	h := newRemoteHarness(t, yaml)
	h.remote.publish(1, `{"plugins":{"slack":{"reconcile_interval":"1s"}}}`)
	active := mustStartup(t, h.rc)
	r := h.remote.lastReport(t)
	if r.Status != agentconfig.StatusRejected || r.Reason != agentconfig.ReasonInvalidConfig ||
		r.Error == nil || !strings.Contains(*r.Error, "/plugins/slack/reconcile_interval: 1s is under the minimum") {
		t.Fatalf("report = %s/%s %v, want rejected/invalid-config for reconcile_interval", r.Status, r.Reason, derefString(r.Error))
	}
	if got := active.declared.Plugins["slack"].ReconcileInterval; got != "" {
		t.Fatalf("running reconcile_interval = %q, want the file's (unset)", got)
	}

	h.remote.publish(2, `{"plugins":{"slack":{"reconcile_interval":"1m"}}}`)
	if got := h.poll(t).declared.Plugins["slack"].ReconcileInterval; got != "1m" {
		t.Fatalf("running reconcile_interval = %q, want the overlay's 1m (report %+v)", got, h.remote.lastReport(t))
	}
}
