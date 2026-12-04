// Command fakeplugin is an effector plugin for the runtime's tests. Plugin config:
//   - crash_marker: a file path. The first Apply exits the process unless the file exists
//     (it creates it first), so the agent has to restart and replay.
//   - apply_delay: a Go duration. Apply waits this long before it answers. One that doesn't
//     parse is refused (Configure answers InvalidArgument, as the contract asks).
//   - apply_marker: a file path. Apply creates <apply_marker>.started when it begins and
//     <apply_marker> right before it answers, so a test can see a call in flight and done.
//
// Apply answers in-progress and reports applied through the helper right after, to
// exercise EffectorHelper.ReportStatus. Clear answers applied.
package main

import (
	"context"
	"encoding/json"
	"os"
	"time"

	"github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type plugin struct {
	helper      effector.Helper
	marker      string
	applyDelay  time.Duration
	applyMarker string
}

func (p *plugin) Describe(context.Context) (*proto.Manifest, error) {
	return &proto.Manifest{Name: "fakeplugin", Version: "0.0.1", Capabilities: []*proto.Capability{{
		Effect:         "notify",
		DefaultOnClear: "resolve",
		RuleKinds:      []string{"state", "event"},
		TargetSchemes:  []*proto.TargetScheme{{Name: "slack-channel", ValuePattern: "^#[a-z0-9_-]+$"}},
	}}}, nil
}

func (p *plugin) Configure(_ context.Context, req *proto.ConfigureRequest, helper effector.Helper) (*proto.ConfigureResponse, error) {
	p.helper = helper
	fields := req.GetConfig().GetFields()
	p.marker = fields["crash_marker"].GetStringValue()
	p.applyMarker = fields["apply_marker"].GetStringValue()
	if d := fields["apply_delay"].GetStringValue(); d != "" {
		delay, err := time.ParseDuration(d)
		if err != nil {
			return nil, status.Errorf(codes.InvalidArgument, "apply_delay: %v", err)
		}
		p.applyDelay = delay
	}
	return &proto.ConfigureResponse{}, nil
}

func (p *plugin) ValidateAction(context.Context, *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error) {
	return &proto.ValidateActionResponse{}, nil
}

func (p *plugin) Apply(_ context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	if p.marker != "" {
		if _, err := os.Stat(p.marker); os.IsNotExist(err) {
			_ = os.WriteFile(p.marker, []byte("crashed"), 0o600)
			os.Exit(1)
		}
	}
	if p.applyMarker != "" {
		_ = os.WriteFile(p.applyMarker+".started", nil, 0o600)
	}
	time.Sleep(p.applyDelay)
	if p.applyMarker != "" {
		_ = os.WriteFile(p.applyMarker, nil, 0o600)
	}
	var doc struct {
		ID         string `json:"id"`
		Generation uint64 `json:"generation"`
	}
	_ = json.Unmarshal(req.GetEffectDocument(), &doc)
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = p.helper.ReportStatus(context.Background(), doc.ID, doc.Generation, &proto.Result{Status: effector.StatusApplied, Message: "posted"})
	}()
	return &proto.Result{Status: effector.StatusInProgress}, nil
}

func (p *plugin) Clear(context.Context, *proto.EffectRequest) (*proto.Result, error) {
	return &proto.Result{Status: effector.StatusApplied}, nil
}

func (p *plugin) Reconcile(context.Context, *proto.ReconcileRequest) (*proto.ReconcileResponse, error) {
	return &proto.ReconcileResponse{}, nil
}

func main() { effector.Serve(&plugin{}) }
