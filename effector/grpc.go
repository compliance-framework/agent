package effector

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/hashicorp/go-plugin"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// GRPCClient is the agent's handle on an effector plugin, dispensed from PluginMap as
// PluginName.
type GRPCClient struct {
	client proto.EffectorClient
	broker *plugin.GRPCBroker
}

// Describe returns the plugin's manifest.
func (c *GRPCClient) Describe(ctx context.Context) (*proto.Manifest, error) {
	return c.client.Describe(ctx, &proto.DescribeRequest{})
}

// Configure serves helper to the plugin through the go-plugin broker, sets
// req.HelperBrokerId, and configures the plugin. The helper is served until the plugin
// process exits, so call Configure once per process.
func (c *GRPCClient) Configure(ctx context.Context, req *proto.ConfigureRequest, helper HelperServer) (*proto.ConfigureResponse, error) {
	if helper == nil {
		return nil, errors.New("effector: Configure needs a helper")
	}
	id := c.broker.NextId()
	go c.broker.AcceptAndServe(id, func(opts []grpc.ServerOption) *grpc.Server {
		s := NewGRPCServer(opts)
		proto.RegisterEffectorHelperServer(s, &GRPCHelperServer{Impl: helper})
		return s
	})
	req.HelperBrokerId = id
	return c.client.Configure(ctx, req)
}

// ValidateAction validates one action's config.
func (c *GRPCClient) ValidateAction(ctx context.Context, req *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error) {
	return c.client.ValidateAction(ctx, req)
}

// Apply applies an active effect.
func (c *GRPCClient) Apply(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	return c.client.Apply(ctx, req)
}

// Clear clears an inactive effect.
func (c *GRPCClient) Clear(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	return c.client.Clear(ctx, req)
}

// Reconcile converges the plugin on every effect it holds.
func (c *GRPCClient) Reconcile(ctx context.Context, req *proto.ReconcileRequest) (*proto.ReconcileResponse, error) {
	return c.client.Reconcile(ctx, req)
}

// HandleExternal routes a provider webhook. A plugin without it returns Unimplemented.
func (c *GRPCClient) HandleExternal(ctx context.Context, req *proto.ExternalRequest) (*proto.ExternalResponse, error) {
	return c.client.HandleExternal(ctx, req)
}

// ListTargets lists a scheme's identities. A plugin without it returns Unimplemented.
func (c *GRPCClient) ListTargets(ctx context.Context, req *proto.ListTargetsRequest) ([]*proto.ListedTarget, error) {
	stream, err := c.client.ListTargets(ctx, req)
	if err != nil {
		return nil, err
	}
	var targets []*proto.ListedTarget
	for {
		t, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return targets, nil
		}
		if err != nil {
			return nil, err
		}
		targets = append(targets, t)
	}
}

// GRPCServer serves an Effector implementation in the plugin process.
type GRPCServer struct {
	Impl   Effector
	broker *plugin.GRPCBroker

	mu         sync.Mutex
	helperConn *grpc.ClientConn
}

func (s *GRPCServer) Describe(ctx context.Context, _ *proto.DescribeRequest) (*proto.Manifest, error) {
	return s.Impl.Describe(ctx)
}

// Configure dials the agent's EffectorHelper and keeps the connection for the life of the
// process (or until the next Configure), so the plugin can report status after a call
// has returned.
func (s *GRPCServer) Configure(ctx context.Context, req *proto.ConfigureRequest) (*proto.ConfigureResponse, error) {
	conn, err := s.broker.DialWithOptions(req.GetHelperBrokerId(), DialOptions()...)
	if err != nil {
		return nil, status.Errorf(codes.FailedPrecondition, "dial effector helper: %v", err)
	}
	s.mu.Lock()
	old := s.helperConn
	s.helperConn = conn
	s.mu.Unlock()
	if old != nil {
		_ = old.Close()
	}
	return s.Impl.Configure(ctx, req, &GRPCHelperClient{client: proto.NewEffectorHelperClient(conn)})
}

func (s *GRPCServer) ValidateAction(ctx context.Context, req *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error) {
	return s.Impl.ValidateAction(ctx, req)
}

func (s *GRPCServer) Apply(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	return s.Impl.Apply(ctx, req)
}

func (s *GRPCServer) Clear(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	return s.Impl.Clear(ctx, req)
}

func (s *GRPCServer) Reconcile(ctx context.Context, req *proto.ReconcileRequest) (*proto.ReconcileResponse, error) {
	return s.Impl.Reconcile(ctx, req)
}

func (s *GRPCServer) HandleExternal(ctx context.Context, req *proto.ExternalRequest) (*proto.ExternalResponse, error) {
	h, ok := s.Impl.(ExternalHandler)
	if !ok {
		return nil, status.Error(codes.Unimplemented, "plugin does not handle external requests")
	}
	return h.HandleExternal(ctx, req)
}

func (s *GRPCServer) ListTargets(req *proto.ListTargetsRequest, stream proto.Effector_ListTargetsServer) error {
	l, ok := s.Impl.(TargetLister)
	if !ok {
		return status.Error(codes.Unimplemented, "plugin does not list targets")
	}
	return l.ListTargets(stream.Context(), req, stream.Send)
}

var (
	_ proto.EffectorServer       = (*GRPCServer)(nil)
	_ proto.EffectorHelperServer = (*GRPCHelperServer)(nil)
)
