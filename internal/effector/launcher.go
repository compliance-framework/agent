package effector

import (
	"context"
	"fmt"
	"os/exec"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-plugin"
)

// Plugin is the agent's handle on an effector plugin process. *effector.GRPCClient
// implements it.
type Plugin interface {
	Describe(ctx context.Context) (*proto.Manifest, error)
	Configure(ctx context.Context, req *proto.ConfigureRequest, helper ef.HelperServer) (*proto.ConfigureResponse, error)
	ValidateAction(ctx context.Context, req *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error)
	Apply(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error)
	Clear(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error)
	Reconcile(ctx context.Context, req *proto.ReconcileRequest) (*proto.ReconcileResponse, error)
}

// Process is a running plugin process.
type Process interface {
	// Exited reports whether the process has exited.
	Exited() bool
	// Ping checks the plugin answers.
	Ping() error
	// Kill stops the process.
	Kill()
}

// Launcher starts plugin processes.
type Launcher interface {
	Launch(ctx context.Context, spec *PluginSpec, logger hclog.Logger) (Plugin, Process, error)
}

// GoPluginLauncher starts effector plugins with hashicorp/go-plugin over gRPC, dispensed as
// effector.PluginName.
type GoPluginLauncher struct {
	// Command builds the plugin command for a binary path (nil: exec.CommandContext(ctx,
	// path)). It must build it with exec.CommandContext and ctx, which Launch cancels to end
	// a start that hangs. The agent passes one that strips its own API credentials from the
	// environment.
	Command func(ctx context.Context, path string) *exec.Cmd
	// KillTimeout bounds Kill (0: DefaultKillTimeout): the process is killed when go-plugin's
	// graceful shutdown hasn't ended by then.
	KillTimeout time.Duration
}

// DefaultKillTimeout is how long Kill lets go-plugin shut a plugin down gracefully (it
// waits up to 2s for the process to exit) before killing the process.
const DefaultKillTimeout = 3 * time.Second

// Launch starts spec's binary and dispenses the effector service. ctx bounds the start
// only: when it is done before the handshake, the process is killed and Launch returns at
// once instead of waiting for go-plugin's StartTimeout (a minute). A started process lives
// on after ctx until Kill.
func (l GoPluginLauncher) Launch(ctx context.Context, spec *PluginSpec, logger hclog.Logger) (Plugin, Process, error) {
	if spec.Path == "" {
		return nil, nil, fmt.Errorf("plugin %s has no binary", spec.Name)
	}
	procCtx, kill := context.WithCancel(context.Background())
	var cmd *exec.Cmd
	if l.Command != nil {
		cmd = l.Command(procCtx, spec.Path)
	} else {
		cmd = exec.CommandContext(procCtx, spec.Path)
	}
	client := plugin.NewClient(&plugin.ClientConfig{
		HandshakeConfig:  ef.HandshakeConfig,
		Plugins:          ef.PluginMap,
		Cmd:              cmd,
		SkipHostEnv:      true,
		Logger:           logger,
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
		GRPCDialOptions:  ef.DialOptions(),
		// The plugin's socket and the helper's (go-plugin's broker) are files any process
		// running as the agent's user can connect to: mutual TLS with one-time certificates
		// keeps every other process from calling the plugin (Apply on a target the agent
		// refuses, with the plugin's credentials) or the helper (ListEffects returns the
		// action config, ${env:} secrets resolved). effector.Serve supports it.
		AutoMTLS: true,
	})
	fail := func(err error) (Plugin, Process, error) {
		client.Kill()
		kill()
		return nil, nil, err
	}
	stopWatch := context.AfterFunc(ctx, kill)
	rpc, err := client.Client()
	if !stopWatch() {
		// ctx was done during the start: the process has been killed.
		return fail(fmt.Errorf("start plugin %s: %w", spec.Name, context.Cause(ctx)))
	}
	if err != nil {
		return fail(err)
	}
	raw, err := rpc.Dispense(ef.PluginName)
	if err != nil {
		return fail(fmt.Errorf("dispense %s: %w (is it an effector plugin?)", ef.PluginName, err))
	}
	p, ok := raw.(*ef.GRPCClient)
	if !ok {
		return fail(fmt.Errorf("dispensed %T, not an effector plugin", raw))
	}
	killTimeout := l.KillTimeout
	if killTimeout <= 0 {
		killTimeout = DefaultKillTimeout
	}
	return p, goPluginProcess{client: client, rpc: rpc, kill: kill, killTimeout: killTimeout}, nil
}

type goPluginProcess struct {
	client      *plugin.Client
	rpc         plugin.ClientProtocol
	kill        context.CancelFunc // cancels the command's context
	killTimeout time.Duration
}

func (p goPluginProcess) Exited() bool { return p.client.Exited() }
func (p goPluginProcess) Ping() error  { return p.rpc.Ping() }

// Kill stops the process: gracefully through go-plugin, killed after killTimeout. go-plugin
// first sends the plugin a Shutdown RPC with no deadline, which a frozen process never
// answers; killing the process ends it.
func (p goPluginProcess) Kill() {
	t := time.AfterFunc(p.killTimeout, p.kill)
	defer t.Stop()
	p.client.Kill()
	p.kill()
}
