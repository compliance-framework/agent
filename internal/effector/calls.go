package effector

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// validStatuses are the statuses a plugin may return.
var validStatuses = []string{ef.StatusInProgress, ef.StatusWaiting, ef.StatusApplied, ef.StatusFailed, ef.StatusDismissed}

// failedResult is a failed Result with message.
func failedResult(message string) *proto.Result {
	return &proto.Result{Status: ef.StatusFailed, Message: message}
}

// callEffect calls Apply or Clear for e with req and the plugin's apply timeout. Errors
// and timeouts become failed results ("timeout" for a timeout); the call's error is
// returned too, so the caller can tell a plugin process that is gone (Supervisor.Gone).
func callEffect(ctx context.Context, client Plugin, spec *PluginSpec, e *Entry, req *proto.EffectRequest, m *Metrics) (*proto.Result, error) {
	method := e.Method()
	cctx, cancel := context.WithTimeout(ctx, spec.ApplyTimeout)
	defer cancel()
	start := time.Now()
	var res *proto.Result
	var err error
	if method == MethodClear {
		res, err = client.Clear(cctx, req)
	} else {
		res, err = client.Apply(cctx, req)
	}
	res = normalizeResult(cctx, res, err)
	m.call(spec.Name, method, res.GetStatus(), time.Since(start))
	return res, err
}

// normalizeResult turns a call's outcome into a Result a report can carry. An Unavailable
// error's text is not passed on: it is gRPC's transport error, with the plugin's local socket
// path, when the connection failed.
func normalizeResult(ctx context.Context, res *proto.Result, err error) *proto.Result {
	switch {
	case err != nil && (errors.Is(ctx.Err(), context.DeadlineExceeded) || status.Code(err) == codes.DeadlineExceeded):
		return failedResult("timeout")
	case status.Code(err) == codes.Unavailable:
		return failedResult("the plugin is unavailable")
	case err != nil:
		return failedResult(status.Convert(err).Message())
	case res == nil:
		return failedResult("the plugin returned no result")
	case !slices.Contains(validStatuses, res.GetStatus()):
		return failedResult(fmt.Sprintf("the plugin returned an unknown status %q", res.GetStatus()))
	}
	return res
}

// effectRequest builds the request for an effect: the action, its config, the effect
// document (the effect object's JSON), the action's resolved on_clear and the effective
// params for the plugin's parameter schema (schema). Rule params that don't match the schema
// are an *InvalidParamsError.
func effectRequest(a *ActionSpec, e *Entry, onClear string, schema []byte) (*proto.EffectRequest, error) {
	cfg, err := toStruct(a.Config)
	if err != nil {
		return nil, fmt.Errorf("action %s config: %w", a.Name, err)
	}
	eff, err := effectiveParams(a, schema, ruleParams(e))
	if err != nil {
		return nil, err
	}
	ps, err := toParamsStruct(eff)
	if err != nil {
		return nil, fmt.Errorf("action %s params: %w", a.Name, err)
	}
	return &proto.EffectRequest{Action: a.Name, ActionConfig: cfg, EffectDocument: e.Doc, OnClear: onClear, Params: ps}, nil
}
