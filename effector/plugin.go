// Package effector is the contract between the agent and effector plugins: the Go interface
// a plugin implements, the go-plugin glue the agent and plugins share, and the EffectorHelper
// the agent serves to plugins.
//
// A plugin's main.go is:
//
//	func main() { effector.Serve(&Plugin{}) }
//
// See the API's docs/effectors/plugin-runtime.md for the runtime contract (timeouts,
// ordering, retries, how results flow back).
//
// Effect documents: EffectRequest.effect_document is always the effect object itself,
// never a delivery body wrapping it. Read the target from it as given (target.identity,
// target.scheme, target.value): don't unwrap an "effect" member. The agent checks that
// target against the operator's config before calling the plugin, and refuses a document
// with a top-level "effect" member whose value is an object, in any letter case ("Effect"
// too: encoding/json matches field names case-insensitively), with two keys equal under
// case folding in the effect object or its rule, action, target, trigger or applied block
// ("target" and "Target"), or with an exact duplicate key in any object, since parsers
// disagree on which one wins. Keys of maps (evidence labels, params, refs) are data: case
// variants there are passed on as they are.
//
// Refs and links: the applied block of an effect document carries the refs (merged key by
// key, a null value removing the key) and the links the plugin returned for the effect from
// Apply, Clear, Reconcile or ReportStatus, for any generation. The agent merges them into the
// effect it holds as soon as the plugin returns them, and keeps them until a document from
// the API has them (one the API built after accepting a report that carried them):
// meanwhile it merges them into every document of the effect the API sends, one it built
// before accepting them included, and sends them with each of the effect's reports. That
// holds for a call that runs a generation again, too (a retry, a replay after a crash). So,
// within one agent process, every later call for the effect (a newer generation, a replay
// after a plugin restart, Reconcile) gets them. They are lost only when the agent restarts
// before the API accepted them (the next agent replays the API's document), or when the API
// refuses the report carrying them for good. A link needs a rel and an https href with a
// host: the API drops any other (it notes "dropped N invalid links" in the stored message),
// and so does the agent, so the effect never gets it back. A result whose links are all
// dropped leaves the effect without links.
//
// Refs and links are untrusted: they are data round-tripped through the API, which the
// agent can't verify, and the agent checks only the effect's target, never them. A plugin
// must never let refs or links choose or widen the target. A plugin keeping a target-like
// value in refs (a channel, a repository, a message's conversation) must check that it
// matches the effect's target before acting on it, and act on the target, or start
// afresh, when it doesn't.
//
// Parameter names: a capability's params_schema (Capability.params_schema) must name its
// properties, at every depth, in lowercase snake_case (layout, on.repeated.text,
// max_lines). Operators set defaults for them in the agent's config file, whose keys viper
// lowercases, and the agent passes parameter names on as it reads them: a camelCase
// property could never get an operator default or be locked.
package effector

import (
	"context"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/agent/runner"
	"github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
)

// PluginName is the go-plugin dispense name of effector plugins.
const PluginName = "effector"

// Result statuses a plugin reports from Apply, Clear, Reconcile and ReportStatus.
const (
	StatusInProgress = "in-progress"
	StatusWaiting    = "waiting"
	StatusApplied    = "applied"
	StatusFailed     = "failed"
	StatusDismissed  = "dismissed"
)

// MaxMessageBytes bounds one gRPC message between the agent and an effector plugin, in
// both directions. Reconcile and ListEffects carry every effect a plugin holds, each with
// its subject documents, so gRPC's 4 MiB default is too small. Over it the agent doesn't
// send a Reconcile (it logs an error and counts it), and ListEffects answers
// ResourceExhausted.
const MaxMessageBytes = 256 << 20

// Effector is what an effector plugin implements. Every call carries the agent's deadline
// in ctx. Apply, Clear and Reconcile must be idempotent: the agent may repeat them for the
// same generation after a restart or a retry.
//
// HandleExternal and ListTargets are optional: implement ExternalHandler or TargetLister
// to support them.
type Effector interface {
	// Describe returns what the plugin can do. Called once at startup.
	Describe(ctx context.Context) (*proto.Manifest, error)
	// Configure validates the plugin config and connects to the provider. helper stays
	// usable for the life of the plugin process, so a plugin may keep it and call
	// ReportStatus after Apply has returned. Return an InvalidArgument gRPC status for
	// bad config.
	Configure(ctx context.Context, req *proto.ConfigureRequest, helper Helper) (*proto.ConfigureResponse, error)
	// ValidateAction validates one action's config. Errors in the response, not err,
	// mean the config is invalid.
	ValidateAction(ctx context.Context, req *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error)
	// Apply makes the provider reflect an active (or occurred) effect.
	Apply(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error)
	// Clear reverts or resolves an inactive effect, following the action's on_clear.
	Clear(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error)
	// Reconcile converges on all of the plugin's effects and returns outcomes only for
	// effects whose state it changed.
	Reconcile(ctx context.Context, req *proto.ReconcileRequest) (*proto.ReconcileResponse, error)
}

// ExternalHandler is implemented by plugins that declare Manifest.external_routes.
type ExternalHandler interface {
	HandleExternal(ctx context.Context, req *proto.ExternalRequest) (*proto.ExternalResponse, error)
}

// TargetLister is implemented by plugins whose target schemes support listing. send is
// called once per target.
type TargetLister interface {
	ListTargets(ctx context.Context, req *proto.ListTargetsRequest, send func(*proto.ListedTarget) error) error
}

// EffectorGRPCPlugin is the go-plugin plugin for effectors. Plugins set Impl (Serve does
// this); the agent leaves it nil and dispenses a *GRPCClient.
type EffectorGRPCPlugin struct {
	plugin.NetRPCUnsupportedPlugin

	Impl Effector
}

// GRPCServer runs in the plugin process.
func (p *EffectorGRPCPlugin) GRPCServer(broker *plugin.GRPCBroker, s *grpc.Server) error {
	proto.RegisterEffectorServer(s, &GRPCServer{Impl: p.Impl, broker: broker})
	return nil
}

// GRPCClient runs in the agent.
func (p *EffectorGRPCPlugin) GRPCClient(_ context.Context, broker *plugin.GRPCBroker, c *grpc.ClientConn) (interface{}, error) {
	return &GRPCClient{client: proto.NewEffectorClient(c), broker: broker}, nil
}

// HandshakeConfig is runner.HandshakeConfig: effector plugins are agent plugins and are
// told apart from collectors by their dispense name (PluginName) and Describe, not by the
// handshake. A collector binary dispensed as an effector fails with "unknown plugin type".
var HandshakeConfig = runner.HandshakeConfig

// PluginMap is the go-plugin plugin set for effectors.
var PluginMap = map[string]plugin.Plugin{
	PluginName: &EffectorGRPCPlugin{},
}

// Serve runs impl as an effector plugin. Call it from the plugin's main; it returns when
// the agent stops the plugin. The agent starts plugins with go-plugin's AutoMTLS, which
// Serve supports: only the agent can call the plugin, and only the plugin its helper.
func Serve(impl Effector) {
	plugin.Serve(&plugin.ServeConfig{
		HandshakeConfig: HandshakeConfig,
		Plugins: map[string]plugin.Plugin{
			PluginName: &EffectorGRPCPlugin{Impl: impl},
		},
		GRPCServer: NewGRPCServer,
	})
}

// NewGRPCServer is the gRPC server for the plugin side, raising the message limits to
// MaxMessageBytes. The agent passes the matching dial options from DialOptions.
func NewGRPCServer(opts []grpc.ServerOption) *grpc.Server {
	return plugin.DefaultGRPCServer(append(opts,
		grpc.MaxRecvMsgSize(MaxMessageBytes),
		grpc.MaxSendMsgSize(MaxMessageBytes),
	))
}

// DialOptions are the gRPC dial options the agent sets in plugin.ClientConfig.GRPCDialOptions
// for effector plugins, matching NewGRPCServer's limits.
func DialOptions() []grpc.DialOption {
	return []grpc.DialOption{grpc.WithDefaultCallOptions(
		grpc.MaxCallRecvMsgSize(MaxMessageBytes),
		grpc.MaxCallSendMsgSize(MaxMessageBytes),
	)}
}
