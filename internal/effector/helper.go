package effector

import (
	"context"
	"slices"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// helperFor is the EffectorHelper served to a plugin.
func (r *Runtime) helperFor(plugin string) ef.HelperServer {
	return &helper{r: r, plugin: plugin}
}

// helper serves EffectorHelper to one plugin: ListEffects from memory and ReportStatus
// forwarded to the API. Observe and GetContext are not in phase 1.
type helper struct {
	nopHelper
	r      *Runtime
	plugin string
}

func (h *helper) ListEffects(_ context.Context, req *proto.ListEffectsRequest) (_ *proto.ListEffectsResponse, err error) {
	defer recoverPanic(h.r.logger, "EffectorHelper.ListEffects", &err)
	reg := h.r.registry.Load()
	out := &proto.ListEffectsResponse{}
	for _, e := range h.r.entriesFor(reg, h.plugin) {
		if req.GetAction() != "" && e.Action() != req.GetAction() {
			continue
		}
		if req.GetTarget() != "" && e.Effect.Target.Identity != req.GetTarget() {
			continue
		}
		a, _ := reg.Action(e.Action())
		er, err := h.r.effectRequest(a, e)
		if err != nil {
			// Invalid rule params: the effect is reported failed, and the plugin never
			// gets it. No manifest yet (the plugin's first Configure): the action's
			// on_clear and params' locks are unknown, so it isn't listed.
			continue
		}
		out.Effects = append(out.Effects, er)
	}
	if h.r.tooLarge(h.plugin, MethodListEffects, out, len(out.Effects)) {
		return nil, status.Errorf(codes.ResourceExhausted, "the %d effects held for this plugin are over the %d-byte message cap", len(out.Effects), h.r.maxMessageBytes())
	}
	return out, nil
}

func (h *helper) ReportStatus(_ context.Context, req *proto.ReportStatusRequest) (_ *proto.ReportStatusResponse, err error) {
	defer recoverPanic(h.r.logger, "EffectorHelper.ReportStatus", &err)
	e, ok := h.r.store.Get(req.GetEffectId())
	if !ok {
		return nil, status.Errorf(codes.NotFound, "effect %s is not held", req.GetEffectId())
	}
	a, ok := h.r.registry.Load().Action(e.Action())
	if !ok || a.Plugin != h.plugin {
		return nil, status.Errorf(codes.NotFound, "effect %s is not held for this plugin", req.GetEffectId())
	}
	if req.GetResult() == nil {
		return nil, status.Error(codes.InvalidArgument, "result is required")
	}
	if !slices.Contains(validStatuses, req.GetResult().GetStatus()) {
		return nil, status.Errorf(codes.InvalidArgument, "unknown status %q", req.GetResult().GetStatus())
	}
	gen := int64(req.GetGeneration())
	if gen > e.Generation() {
		return nil, status.Errorf(codes.InvalidArgument, "generation %d is newer than the held %d", gen, e.Generation())
	}
	if err := h.r.store.MergeProduced(e.ID(), gen, req.GetResult()); err != nil {
		h.r.logger.Warn("Could not keep the plugin's refs on the held effect", "effect", e.ID(), "error", err)
	}
	if gen < e.Generation() {
		// An older generation: not reported, its refs and links go with the next report.
		return &proto.ReportStatusResponse{}, nil
	}
	h.r.report(e, req.GetResult())
	return &proto.ReportStatusResponse{}, nil
}
