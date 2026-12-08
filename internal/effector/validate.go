package effector

import (
	"context"
	"errors"
	"fmt"

	"github.com/hashicorp/go-hclog"
)

// PluginReport is what Validate learned about one effector plugin.
type PluginReport struct {
	Name    string
	Version string
	Actions []string
}

// Validate starts every plugin in cfg, runs Describe, Configure (with a helper that holds
// no effects) and the action checks (effect and target schemes declared by the plugin,
// rule kinds, ValidateAction), then stops it. It is the validate subcommand's plugin step.
func Validate(ctx context.Context, cfg *Config, launcher Launcher, logger hclog.Logger) ([]PluginReport, error) {
	if launcher == nil {
		launcher = GoPluginLauncher{}
	}
	if logger == nil {
		logger = hclog.NewNullLogger()
	}
	var reports []PluginReport
	var errs []error
	for _, name := range sortedKeys(cfg.Plugins) {
		spec := cfg.Plugins[name]
		client, proc, err := launcher.Launch(ctx, spec, logger.Named(name))
		if err != nil {
			errs = append(errs, fmt.Errorf("effector plugin %s: %w", name, err))
			continue
		}
		manifest, err := initPlugin(ctx, client, spec, nil)
		proc.Kill()
		if err != nil {
			errs = append(errs, fmt.Errorf("effector plugin %s: %w", name, err))
			continue
		}
		rep := PluginReport{Name: name, Version: manifest.GetVersion()}
		for _, a := range sortedActions(spec.Actions) {
			rep.Actions = append(rep.Actions, a.Name)
		}
		reports = append(reports, rep)
	}
	return reports, errors.Join(errs...)
}
