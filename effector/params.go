package effector

import (
	"encoding/json"

	"github.com/compliance-framework/agent/effector/proto"
)

// Params returns the effective action parameters of an effect request
// (EffectRequest.params) as a JSON-like map: the schema's defaults, the operator's
// params.defaults, the rule's params, then the operator's locked fields, already merged and
// validated by the agent. Numbers are float64, as with encoding/json. It never returns nil:
// an action without parameters (or an agent that predates them) gives an empty map.
func Params(req *proto.EffectRequest) map[string]any {
	if req.GetParams() == nil {
		return map[string]any{}
	}
	return req.GetParams().AsMap()
}

// DecodeParams decodes the effective action parameters of an effect request into v (a
// pointer to a struct with json tags, typically), through encoding/json. Fields the request
// doesn't set keep their value in v.
func DecodeParams(req *proto.EffectRequest, v any) error {
	raw, err := json.Marshal(Params(req))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}
