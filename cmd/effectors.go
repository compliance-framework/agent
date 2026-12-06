package cmd

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/compliance-framework/agent/internal"
	effectorrt "github.com/compliance-framework/agent/internal/effector"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/hashicorp/go-hclog"
)

// effectorShutdownTimeout bounds the effector shutdown on SIGINT/SIGTERM.
var effectorShutdownTimeout = daemonCronStopTimeout

// effectorDeregisterTimeout bounds the registration without actions sent when a
// configuration change removes the last effector plugin.
var effectorDeregisterTimeout = 10 * time.Second

// effectorRuntime returns the effector runtime, or nil before the first configuration with
// an effector plugin.
func (ar *AgentRunner) effectorRuntime() *effectorrt.Runtime {
	ar.effectorsMu.Lock()
	defer ar.effectorsMu.Unlock()
	return ar.effectors
}

// applyEffectors starts the effector runtime for config's effector plugins, or applies the
// configuration to the running one. A configuration without effector plugins stops it,
// after registering the instance with no actions (Runtime.Deregister, bounded by
// effectorDeregisterTimeout; a failure is logged and the runtime stops anyway), so the API
// stops delivering to it.
//
// ctx bounds resolving the plugin sources only. The reconciler cancels Run's context when
// another configuration change is pending; starting, changing or stopping the runtime gets
// a context without that cancellation, so a plugin restart still lets in-flight calls
// finish (Apply and Shutdown bound their waits with the plugins' own timeouts).
func (ar *AgentRunner) applyEffectors(ctx context.Context, config *agentConfig) error {
	plugins := config.effectorPlugins()
	ar.effectorsMu.Lock()
	defer ar.effectorsMu.Unlock()
	runtimeCtx := context.WithoutCancel(ctx)
	if len(plugins) == 0 {
		if ar.effectors != nil && ar.effectors.Running() {
			logger := ar.getLogger()
			logger.Info("No effector plugins enabled; deregistering the effector actions and stopping the effector runtime")
			dctx, cancel := context.WithTimeout(runtimeCtx, effectorDeregisterTimeout)
			if err := ar.effectors.Deregister(dctx); err != nil {
				logger.Warn("Could not register the instance without actions; the API keeps delivering to it until each delivery gives up",
					"error", err)
			}
			cancel()
			ar.effectors.Shutdown(runtimeCtx)
		}
		return nil
	}
	cfg, err := ar.effectorConfig(ctx, config)
	if err != nil {
		return err
	}
	if ar.effectors == nil {
		ar.effectors = effectorrt.New(effectorrt.Options{
			Logger:     effectorLogger(config),
			Launcher:   effectorrt.GoPluginLauncher{Command: effectorCommand},
			API:        ar.effectorAPI,
			InstanceID: ar.instanceID,
		})
	}
	return ar.effectors.Apply(runtimeCtx, cfg)
}

// effectorConfig builds the runtime config, resolving each plugin source to its binary
// (OCI downloads are cached; a local path is used as it is) and digest.
func (ar *AgentRunner) effectorConfig(ctx context.Context, config *agentConfig) (*effectorrt.Config, error) {
	declared := map[string]*agentconfig.Plugin{}
	for name, p := range config.effectorPlugins() {
		if p.effector == nil {
			return nil, fmt.Errorf("plugin %s: missing effector configuration", name)
		}
		declared[name] = p.effector
	}
	logger := ar.getLogger()
	return effectorrt.BuildConfig(config.Effector, declared, agentVersion, func(_, source string) (string, string, error) {
		path, err := ar.downloadPlugin(ctx, source, logger)
		if err != nil {
			return "", "", err
		}
		return path, internal.SourceDigest(source, path), nil
	})
}

// effectorAPI is the runtime's API client: the agent's shared SDK client, rebuilt when the
// api block changes.
func (ar *AgentRunner) effectorAPI() effectorrt.API {
	client := ar.getAPIClient()
	if client == nil || client.Effector == nil {
		return nil
	}
	// The raw effects list keeps fetched effect documents as the API sent them.
	return effectorrt.NewSDKAPI(client.Effector, client.NewRequest)
}

// shutdownEffectors stops the effector runtime and waits for it (beginShutdownEffectors).
func (ar *AgentRunner) shutdownEffectors() {
	ar.beginShutdownEffectors()()
}

// beginShutdownEffectors starts stopping the effector runtime on SIGINT/SIGTERM, and returns
// a func that waits until it has stopped. Deliveries get 503 and /readyz fails before it
// returns; the drain (in-flight calls finish up to their timeout, then the plugins and the
// listener stop, all within effectorShutdownTimeout) runs in the background, so it overlaps
// the crons stopping instead of waiting for them.
func (ar *AgentRunner) beginShutdownEffectors() (wait func()) {
	effectors := ar.effectorRuntime()
	if effectors == nil {
		return func() {}
	}
	effectors.StopAccepting()
	done := make(chan struct{})
	go func() {
		defer close(done)
		ctx, cancel := context.WithTimeout(context.Background(), effectorShutdownTimeout)
		defer cancel()
		effectors.Shutdown(ctx)
	}()
	return func() { <-done }
}

// effectorCommand is pluginCommand for effector plugins: cancelling ctx kills the process,
// which is how the launcher ends a start that hangs.
func effectorCommand(ctx context.Context, path string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path)
	cmd.Env = pluginEnviron(os.Environ())
	return cmd
}

func effectorLogger(config *agentConfig) hclog.Logger {
	return hclog.New(&hclog.LoggerOptions{
		Name:   "effector",
		Output: os.Stdout,
		Level:  hclog.Level(config.logVerbosity()),
	})
}
