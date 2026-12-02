package effector

import (
	"context"
	"encoding/json"
	"maps"
	"slices"

	"github.com/compliance-framework/agent/effector/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// toStruct converts a JSON-like map to a protobuf Struct, through JSON so values viper
// decoded (ints, nested maps and lists) convert cleanly. nil stays nil.
func toStruct(m map[string]any) (*structpb.Struct, error) {
	if m == nil {
		return nil, nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	var clean map[string]any
	if err := json.Unmarshal(raw, &clean); err != nil {
		return nil, err
	}
	return structpb.NewStruct(clean)
}

func stringMapToAny(m map[string]string) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func sortedActions(actions map[string]*ActionSpec) []*ActionSpec {
	out := make([]*ActionSpec, 0, len(actions))
	for _, name := range slices.Sorted(maps.Keys(actions)) {
		out = append(out, actions[name])
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

// nopHelper is the EffectorHelper for a plugin configured without a runtime behind it: it
// holds no effects and drops reports. Observe and GetContext are not in phase 1.
type nopHelper struct{}

func (nopHelper) ListEffects(context.Context, *proto.ListEffectsRequest) (*proto.ListEffectsResponse, error) {
	return &proto.ListEffectsResponse{}, nil
}

func (nopHelper) ReportStatus(context.Context, *proto.ReportStatusRequest) (*proto.ReportStatusResponse, error) {
	return &proto.ReportStatusResponse{}, nil
}

func (nopHelper) Observe(context.Context, *proto.ObserveRequest) (*proto.ObserveResponse, error) {
	return nil, status.Error(codes.Unimplemented, "observations are not supported in phase 1")
}

func (nopHelper) GetContext(context.Context, *proto.GetContextRequest) (*proto.GetContextResponse, error) {
	return nil, status.Error(codes.Unimplemented, "context is not supported in phase 1")
}
