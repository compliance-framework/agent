package cmd

import (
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
