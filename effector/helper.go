package effector

import (
	"context"

	"github.com/compliance-framework/agent/effector/proto"
)

// Helper is what a plugin uses to call back into the agent. It is handed to the plugin in
// Configure and stays usable for the life of the plugin process.
type Helper interface {
	// ListEffects returns the effects the agent holds for this plugin's actions,
	// optionally filtered by action and target identity (empty means any). Called from a
	// plugin's first Configure, before the agent knows its manifest, it returns none: each
	// effect's on_clear and params need it.
	ListEffects(ctx context.Context, action, target string) ([]*proto.EffectRequest, error)
	// ReportStatus reports a result for one generation of an effect, for work that
	// outlives the Apply or Clear call that started it. Reports for a generation older
	// than the one the agent holds are dropped.
	ReportStatus(ctx context.Context, effectID string, generation uint64, result *proto.Result) error
	// Observe reports an observation for one generation of an effect.
	Observe(ctx context.Context, req *proto.ObserveRequest) error
	// GetContext returns one page of the API's context for an effect, as JSON, and the
	// token of the next page ("" on the last one).
	GetContext(ctx context.Context, effectID, pageToken string) (context []byte, nextPageToken string, err error)
}

// HelperServer is what the agent implements to serve EffectorHelper to a plugin. It has
// the proto service's shape, so an implementation can return gRPC statuses (for example
// Unimplemented for Observe in phase 1) that reach the plugin unchanged.
type HelperServer interface {
	ListEffects(context.Context, *proto.ListEffectsRequest) (*proto.ListEffectsResponse, error)
	ReportStatus(context.Context, *proto.ReportStatusRequest) (*proto.ReportStatusResponse, error)
	Observe(context.Context, *proto.ObserveRequest) (*proto.ObserveResponse, error)
	GetContext(context.Context, *proto.GetContextRequest) (*proto.GetContextResponse, error)
}

// GRPCHelperClient is the plugin side of EffectorHelper.
type GRPCHelperClient struct {
	client proto.EffectorHelperClient
}

var _ Helper = (*GRPCHelperClient)(nil)

func (c *GRPCHelperClient) ListEffects(ctx context.Context, action, target string) ([]*proto.EffectRequest, error) {
	resp, err := c.client.ListEffects(ctx, &proto.ListEffectsRequest{Action: action, Target: target})
	if err != nil {
		return nil, err
	}
	return resp.GetEffects(), nil
}

func (c *GRPCHelperClient) ReportStatus(ctx context.Context, effectID string, generation uint64, result *proto.Result) error {
	_, err := c.client.ReportStatus(ctx, &proto.ReportStatusRequest{
		EffectId:   effectID,
		Generation: generation,
		Result:     result,
	})
	return err
}

func (c *GRPCHelperClient) Observe(ctx context.Context, req *proto.ObserveRequest) error {
	_, err := c.client.Observe(ctx, req)
	return err
}

func (c *GRPCHelperClient) GetContext(ctx context.Context, effectID, pageToken string) ([]byte, string, error) {
	resp, err := c.client.GetContext(ctx, &proto.GetContextRequest{EffectId: effectID, PageToken: pageToken})
	if err != nil {
		return nil, "", err
	}
	return resp.GetContext(), resp.GetNextPageToken(), nil
}

// GRPCHelperServer serves a HelperServer over gRPC in the agent.
type GRPCHelperServer struct {
	Impl HelperServer
}

func (s *GRPCHelperServer) ListEffects(ctx context.Context, req *proto.ListEffectsRequest) (*proto.ListEffectsResponse, error) {
	return s.Impl.ListEffects(ctx, req)
}

func (s *GRPCHelperServer) ReportStatus(ctx context.Context, req *proto.ReportStatusRequest) (*proto.ReportStatusResponse, error) {
	return s.Impl.ReportStatus(ctx, req)
}

func (s *GRPCHelperServer) Observe(ctx context.Context, req *proto.ObserveRequest) (*proto.ObserveResponse, error) {
	return s.Impl.Observe(ctx, req)
}

func (s *GRPCHelperServer) GetContext(ctx context.Context, req *proto.GetContextRequest) (*proto.GetContextResponse, error) {
	return s.Impl.GetContext(ctx, req)
}
