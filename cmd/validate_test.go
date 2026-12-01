package cmd

import (
	"bytes"
	"strings"
	"testing"
)

func runValidateCmd(t *testing.T, yaml string, args ...string) (string, error) {
	t.Helper()
	c := ValidateCmd()
	var out bytes.Buffer
	c.SetOut(&out)
	c.SetErr(&out)
	c.SetArgs(append([]string{"--config", writeConfigFile(t, "yaml", yaml)}, args...))
	err := c.Execute()
	return out.String(), err
}

func TestValidateCmd(t *testing.T) {
	bin := buildFakeEffector(t)
	yaml := strings.NewReplacer("PLUGIN", bin).Replace(`
daemon: true
api:
  url: http://localhost:8080
effector:
  listen: 127.0.0.1:0
  public_url: https://agent.example.test
plugins:
  slack:
    type: effector
    source: PLUGIN
    actions:
      notify-platform:
        effect: notify
        targets:
          include: ["slack-channel:#platform-*"]
`)
	out, err := runValidateCmd(t, yaml)
	if err != nil || !strings.Contains(out, "effector plugin slack ok (version 0.0.1): actions notify-platform") {
		t.Fatalf("valid config: %v\n%s", err, out)
	}

	// The plugin doesn't declare the effect or the scheme.
	bad := strings.Replace(strings.Replace(yaml, "effect: notify", "effect: block", 1), "slack-channel:", "github-repo:", 1)
	out, err = runValidateCmd(t, bad)
	if err == nil || !strings.Contains(err.Error(), `does not declare effect "block"`) {
		t.Fatalf("invalid action passed: %v\n%s", err, out)
	}
	if _, err := runValidateCmd(t, bad, "--skip-plugins"); err != nil {
		t.Fatalf("--skip-plugins checks only the file: %v", err)
	}

	// File errors fail without starting anything.
	if _, err := runValidateCmd(t, strings.Replace(yaml, "daemon: true", "daemon: false", 1)); err == nil || !strings.Contains(err.Error(), "/daemon") {
		t.Fatalf("daemon rule: %v", err)
	}
}
