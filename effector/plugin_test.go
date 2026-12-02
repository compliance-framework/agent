package effector

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/hashicorp/go-plugin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// fakeEffector reports "in-progress" from Apply and then, after the call returns,
// "applied" through the helper, like a plugin waiting on a provider.
type fakeEffector struct {
	mu     sync.Mutex
	helper Helper
	config map[string]any
}

// effectDoc is the part of the effect object (EffectRequest.effect_document) the fake reads.
type effectDoc struct {
	ID         string `json:"id"`
	Generation uint64 `json:"generation"`
}

func (f *fakeEffector) state() (Helper, map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.helper, f.config
}

func (f *fakeEffector) Describe(context.Context) (*proto.Manifest, error) {
	return &proto.Manifest{
		Name:    "fake",
		Version: "0.0.1",
		Capabilities: []*proto.Capability{{
			Effect:        "notify",
			RuleKinds:     []string{"state", "event"},
			TargetSchemes: []*proto.TargetScheme{{Name: "slack-channel", ValuePattern: `^#[a-z0-9._-]{1,80}$`}},
		}},
	}, nil
}

func (f *fakeEffector) Configure(_ context.Context, req *proto.ConfigureRequest, helper Helper) (*proto.ConfigureResponse, error) {
	cfg := req.GetConfig().AsMap()
	if cfg["token"] == nil {
		return nil, status.Error(codes.InvalidArgument, "token is required")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.helper = helper
	f.config = cfg
	return &proto.ConfigureResponse{}, nil
}

func (f *fakeEffector) ValidateAction(_ context.Context, req *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error) {
	if req.GetConfig().AsMap()["template"] == "bogus" {
		return &proto.ValidateActionResponse{Errors: []string{"template: unknown value bogus"}}, nil
	}
	return &proto.ValidateActionResponse{}, nil
}

func (f *fakeEffector) Apply(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	var doc effectDoc
	if err := json.Unmarshal(req.GetEffectDocument(), &doc); err != nil {
		return &proto.Result{Status: StatusFailed, Message: err.Error()}, nil
	}
	helper, _ := f.state()
	go func() {
		refs, _ := structpb.NewStruct(map[string]any{"ts": "1764500000.000100"})
		_ = helper.ReportStatus(context.Background(), doc.ID, doc.Generation, &proto.Result{
			Status: StatusApplied,
			Links:  []*proto.Link{{Rel: "message", Href: "https://slack.example/m/1"}},
			Refs:   refs,
		})
	}()
	return &proto.Result{Status: StatusInProgress, Message: "posting to " + req.GetAction()}, nil
}

func (f *fakeEffector) Clear(context.Context, *proto.EffectRequest) (*proto.Result, error) {
	return &proto.Result{Status: StatusApplied, Message: "resolved"}, nil
}

func (f *fakeEffector) Reconcile(ctx context.Context, req *proto.ReconcileRequest) (*proto.ReconcileResponse, error) {
	helper, _ := f.state()
	held, err := helper.ListEffects(ctx, "", "")
	if err != nil {
		return nil, err
	}
	resp := &proto.ReconcileResponse{}
	for range append(req.GetEffects(), held...) {
		resp.Outcomes = append(resp.Outcomes, &proto.ReconcileOutcome{
			EffectId: "eff_1",
			Result:   &proto.Result{Status: StatusApplied},
		})
	}
	return resp, nil
}

// listingEffector also implements the optional interfaces.
type listingEffector struct{ fakeEffector }

func (l *listingEffector) HandleExternal(_ context.Context, req *proto.ExternalRequest) (*proto.ExternalResponse, error) {
	return &proto.ExternalResponse{HttpStatus: 204, Body: []byte(req.GetRoute())}, nil
}

func (l *listingEffector) ListTargets(_ context.Context, req *proto.ListTargetsRequest, send func(*proto.ListedTarget) error) error {
	for _, v := range []string{"#ops", "#sec"} {
		if err := send(&proto.ListedTarget{Value: v, Label: req.GetScheme()}); err != nil {
			return err
		}
	}
	return nil
}

// fakeHelper is the agent side of EffectorHelper.
type fakeHelper struct {
	reports chan *proto.ReportStatusRequest
	effects []*proto.EffectRequest
}

func (h *fakeHelper) ListEffects(context.Context, *proto.ListEffectsRequest) (*proto.ListEffectsResponse, error) {
	return &proto.ListEffectsResponse{Effects: h.effects}, nil
}

func (h *fakeHelper) ReportStatus(_ context.Context, req *proto.ReportStatusRequest) (*proto.ReportStatusResponse, error) {
	h.reports <- req
	return &proto.ReportStatusResponse{}, nil
}

func (h *fakeHelper) Observe(context.Context, *proto.ObserveRequest) (*proto.ObserveResponse, error) {
	return nil, status.Error(codes.Unimplemented, "observations are not supported")
}

func (h *fakeHelper) GetContext(context.Context, *proto.GetContextRequest) (*proto.GetContextResponse, error) {
	return nil, status.Error(codes.Unimplemented, "context is not supported")
}

// startPair starts impl as an in-process plugin and returns the agent's client.
func startPair(t *testing.T, impl Effector) *GRPCClient {
	t.Helper()
	client, _ := plugin.TestPluginGRPCConn(t, false, map[string]plugin.Plugin{
		PluginName: &EffectorGRPCPlugin{Impl: impl},
	})
	// Close asks the server to shut down through go-plugin's controller; stopping the
	// server here as well races inside go-plugin.
	t.Cleanup(func() { _ = client.Close() })
	raw, err := client.Dispense(PluginName)
	require.NoError(t, err)
	c, ok := raw.(*GRPCClient)
	require.True(t, ok, "dispensed %T", raw)
	return c
}

func mustStruct(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	require.NoError(t, err)
	return s
}

func TestEffectorPluginRoundTrip(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	impl := &fakeEffector{}
	c := startPair(t, impl)
	helper := &fakeHelper{
		reports: make(chan *proto.ReportStatusRequest, 1),
		effects: []*proto.EffectRequest{{Action: "notify-ops"}},
	}

	manifest, err := c.Describe(ctx)
	require.NoError(t, err)
	require.Len(t, manifest.GetCapabilities(), 1)
	assert.Equal(t, "slack-channel", manifest.GetCapabilities()[0].GetTargetSchemes()[0].GetName())

	_, err = c.Configure(ctx, &proto.ConfigureRequest{}, nil)
	assert.Error(t, err, "Configure needs a helper")
	_, err = c.Configure(ctx, &proto.ConfigureRequest{Config: mustStruct(t, map[string]any{})}, helper)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))

	_, err = c.Configure(ctx, &proto.ConfigureRequest{Config: mustStruct(t, map[string]any{"token": "xoxb-test"})}, helper)
	require.NoError(t, err)
	_, cfg := impl.state()
	assert.Equal(t, "xoxb-test", cfg["token"])

	v, err := c.ValidateAction(ctx, &proto.ValidateActionRequest{
		Action: "notify-ops", Effect: "notify", Config: mustStruct(t, map[string]any{"template": "bogus"}),
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"template: unknown value bogus"}, v.GetErrors())

	result, err := c.Apply(ctx, &proto.EffectRequest{
		Action:         "notify-ops",
		ActionConfig:   mustStruct(t, map[string]any{"template": "short"}),
		EffectDocument: []byte(`{"id":"eff_1","generation":42,"action":{"effector-action":"notify-ops"}}`),
	})
	require.NoError(t, err)
	assert.Equal(t, StatusInProgress, result.GetStatus())
	assert.Equal(t, "posting to notify-ops", result.GetMessage())

	// The plugin reports the final status after Apply has returned.
	select {
	case report := <-helper.reports:
		assert.Equal(t, "eff_1", report.GetEffectId())
		assert.Equal(t, uint64(42), report.GetGeneration())
		assert.Equal(t, StatusApplied, report.GetResult().GetStatus())
		assert.Equal(t, "https://slack.example/m/1", report.GetResult().GetLinks()[0].GetHref())
		assert.Equal(t, "1764500000.000100", report.GetResult().GetRefs().AsMap()["ts"])
	case <-ctx.Done():
		t.Fatal("no ReportStatus from the plugin")
	}

	cleared, err := c.Clear(ctx, &proto.EffectRequest{Action: "notify-ops"})
	require.NoError(t, err)
	assert.Equal(t, StatusApplied, cleared.GetStatus())

	// Reconcile calls ListEffects on the helper: one effect passed, one held.
	rec, err := c.Reconcile(ctx, &proto.ReconcileRequest{Effects: []*proto.EffectRequest{{Action: "notify-ops"}}})
	require.NoError(t, err)
	assert.Len(t, rec.GetOutcomes(), 2)

	// Observe and GetContext statuses from the agent reach the plugin unchanged.
	pluginHelper, _ := impl.state()
	err = pluginHelper.Observe(ctx, &proto.ObserveRequest{EffectId: "eff_1", Type: "dismissed"})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	_, _, err = pluginHelper.GetContext(ctx, "eff_1", "")
	assert.Equal(t, codes.Unimplemented, status.Code(err))

	// Optional RPCs the plugin doesn't implement.
	_, err = c.HandleExternal(ctx, &proto.ExternalRequest{Route: "github"})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
	_, err = c.ListTargets(ctx, &proto.ListTargetsRequest{Scheme: "slack-channel"})
	assert.Equal(t, codes.Unimplemented, status.Code(err))
}

func TestOptionalRPCs(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	c := startPair(t, &listingEffector{})

	resp, err := c.HandleExternal(ctx, &proto.ExternalRequest{Route: "github"})
	require.NoError(t, err)
	assert.Equal(t, int32(204), resp.GetHttpStatus())
	assert.Equal(t, "github", string(resp.GetBody()))

	targets, err := c.ListTargets(ctx, &proto.ListTargetsRequest{Scheme: "slack-channel"})
	require.NoError(t, err)
	require.Len(t, targets, 2)
	assert.Equal(t, "#ops", targets[0].GetValue())
	assert.Equal(t, "#sec", targets[1].GetValue())
}
