package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	effectorrt "github.com/compliance-framework/agent/internal/effector"
	"github.com/hashicorp/go-hclog"
	"github.com/spf13/cobra"
)

// ValidateCmd is `validate --config agent.yaml`: load and validate the configuration as
// the agent does at startup and, unless --skip-plugins, start each effector plugin to run
// Describe, Configure and the action checks (ValidateAction), then stop it. It exits
// non-zero on any error, for CI.
func ValidateCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Validate an agent configuration, including effector plugins and their actions",
		Long: `Validate loads the configuration file as the agent does at startup (schema, plugin types,
effector actions, target patterns, the effector block, ${env:NAME} placeholders) and, unless
--skip-plugins is set, fetches every effector plugin, starts it, and runs Describe, Configure
and ValidateAction for each of its actions before stopping it. Nothing is sent to the API.`,
		RunE: runValidate,
	}
	cmd.Flags().StringP("config", "c", "", "Location of config file")
	_ = cmd.MarkFlagRequired("config")
	cmd.Flags().Bool("skip-plugins", false, "Only check the file: don't fetch or start effector plugins")
	cmd.Flags().BoolP("daemon", "d", false, "Validate as if run with --daemon")
	return cmd
}

func runValidate(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	configPath, err := filepath.Abs(cmd.Flag("config").Value.String())
	if err != nil {
		return err
	}
	base, err := loadBase(cmd, configPath)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	for _, w := range base.warnings {
		_, _ = fmt.Fprintf(out, "warning: %s: %s\n", w.Path, w.Message)
	}
	resolved, envWarnings, err := resolveEnv(base.declared, base.declared, os.LookupEnv)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	for _, w := range envWarnings {
		_, _ = fmt.Fprintf(out, "warning: %s: %s\n", w.Path, w.Message)
	}
	runtime, err := toRuntime(resolved, base.skip)
	if err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}
	effectors := runtime.effectorPlugins()
	_, _ = fmt.Fprintf(out, "configuration ok: %d plugins (%d effector)\n", len(runtime.Plugins), len(effectors))
	if len(effectors) == 0 {
		return nil
	}
	skip, _ := cmd.Flags().GetBool("skip-plugins")
	if skip {
		return nil
	}

	logger := hclog.New(&hclog.LoggerOptions{Name: "validate", Output: cmd.ErrOrStderr(), Level: hclog.Warn})
	ar := NewAgentRunner()
	ar.config, ar.logger = runtime, logger
	cfg, err := ar.effectorConfig(cmd.Context(), runtime)
	if err != nil {
		return err
	}
	reports, err := effectorrt.Validate(cmd.Context(), cfg, effectorrt.GoPluginLauncher{Command: effectorCommand}, logger)
	for _, r := range reports {
		_, _ = fmt.Fprintf(out, "effector plugin %s ok (version %s): actions %s\n", r.Name, r.Version, strings.Join(r.Actions, ", "))
	}
	if err != nil {
		return fmt.Errorf("effector plugin validation failed:\n%w", err)
	}
	return nil
}
