package effector

import (
	"context"
	"fmt"
	"os/exec"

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
	// Command builds the plugin command for a binary path (nil: exec.Command(path)). The
	// agent passes one that strips its own API credentials from the environment.
	Command func(path string) *exec.Cmd
}

// Launch starts spec's binary and dispenses the effector service.
func (l GoPluginLauncher) Launch(_ context.Context, spec *PluginSpec, logger hclog.Logger) (Plugin, Process, error) {
	if spec.Path == "" {
		return nil, nil, fmt.Errorf("plugin %s has no binary", spec.Name)
	}
	cmd := exec.Command(spec.Path)
	if l.Command != nil {
		cmd = l.Command(spec.Path)
	}
	client := plugin.NewClient(&plugin.ClientConfig{
		HandshakeConfig:  ef.HandshakeConfig,
		Plugins:          ef.PluginMap,
		Cmd:              cmd,
		SkipHostEnv:      true,
		Logger:           logger,
		AllowedProtocols: []plugin.Protocol{plugin.ProtocolGRPC},
		GRPCDialOptions:  ef.DialOptions(),
	})
	rpc, err := client.Client()
	if err != nil {
		client.Kill()
		return nil, nil, err
	}
	raw, err := rpc.Dispense(ef.PluginName)
	if err != nil {
		client.Kill()
		return nil, nil, fmt.Errorf("dispense %s: %w (is it an effector plugin?)", ef.PluginName, err)
	}
	p, ok := raw.(*ef.GRPCClient)
	if !ok {
		client.Kill()
		return nil, nil, fmt.Errorf("dispensed %T, not an effector plugin", raw)
	}
	return p, goPluginProcess{client: client, rpc: rpc}, nil
}

type goPluginProcess struct {
	client *plugin.Client
	rpc    plugin.ClientProtocol
}

func (p goPluginProcess) Exited() bool { return p.client.Exited() }
func (p goPluginProcess) Ping() error  { return p.rpc.Ping() }
func (p goPluginProcess) Kill()        { p.client.Kill() }
