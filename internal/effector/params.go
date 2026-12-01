package effector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/compliance-framework/api/pkg/effector/params"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"google.golang.org/protobuf/types/known/structpb"
)

// actionParams returns the operator's params of an action (plugins.<p>.actions.<a>.params),
// copied, or nil when unset or empty. Parameter names are kept as read: viper lowercases keys
// read from the config file, which is why plugins name parameters in lowercase snake_case.
func actionParams(p *agentconfig.ActionParams) *agentconfig.ActionParams {
	if p == nil || (len(p.Defaults) == 0 && len(p.Locked) == 0) {
		return nil
	}
	return &agentconfig.ActionParams{Defaults: jsonValues(p.Defaults), Locked: slices.Clone(p.Locked)}
}

// paramsSchema is the parameter schema the plugin declares for the action's effect (nil:
// none, or the plugin isn't described yet).
func paramsSchema(m *proto.Manifest, effect string) []byte {
	return CapabilityFor(m, effect).GetParamsSchema()
}

// checkManifestSchemas checks every capability's params_schema is inside the subset the API
// and UI support: a plugin that declares anything else is refused.
func checkManifestSchemas(m *proto.Manifest) error {
	for _, c := range m.GetCapabilities() {
		if err := params.ValidateSchema(c.GetParamsSchema()); err != nil {
			return fmt.Errorf("effect %q: params_schema: %w", c.GetEffect(), err)
		}
	}
	return nil
}

// checkActionParams checks the operator's params against the schema: defaults must validate,
// locked paths must exist, and without a schema only `locked: ["*"]` is allowed.
func checkActionParams(a *ActionSpec, schema []byte) []error {
	if a.Params == nil {
		return nil
	}
	s, err := params.Parse(schema)
	if err != nil {
		return []error{fmt.Errorf("action %s: params: %w", a.Name, err)}
	}
	var errs []error
	if s == nil {
		if len(a.Params.Defaults) > 0 {
			errs = append(errs, fmt.Errorf("action %s: params.defaults is set but effect %q declares no parameters", a.Name, a.Effect))
		}
		for _, l := range a.Params.Locked {
			if l != params.LockAll {
				errs = append(errs, fmt.Errorf("action %s: params.locked: %q: effect %q declares no parameters", a.Name, l, a.Effect))
			}
		}
		return errs
	}
	for _, fe := range s.Validate(jsonValues(a.Params.Defaults)) {
		errs = append(errs, fmt.Errorf("action %s: params.defaults: %s", a.Name, fe.Error()))
	}
	for _, fe := range s.CheckLockedPaths(a.Params.Locked) {
		errs = append(errs, fmt.Errorf("action %s: params.locked: %q: %s", a.Name, fe.Path, fe.Message))
	}
	return errs
}

// InvalidParamsError is a rule action's params that don't match the action's schema at
// delivery. The effect is reported failed with it, without calling the plugin.
type InvalidParamsError struct {
	Action string
	Errors []params.FieldError
}

func (e *InvalidParamsError) Error() string {
	msgs := make([]string, 0, len(e.Errors))
	for _, fe := range e.Errors {
		msgs = append(msgs, fe.Error())
	}
	return fmt.Sprintf("the rule action's params don't match the parameter schema of action %s: %s", e.Action, strings.Join(msgs, "; "))
}

// effectiveParams is what the plugin gets in EffectRequest.params: the schema's defaults, the
// operator's defaults, the rule's params (validated against the schema), then the locked
// fields reset to the operator's value (params.Merge). A rule setting a locked field isn't an
// error: the operator wins. It returns nil when the action has no schema and nothing is set.
func effectiveParams(a *ActionSpec, schema []byte, rule map[string]any) (map[string]any, error) {
	s, err := params.Parse(schema)
	if err != nil {
		return nil, err // the plugin is refused at startup with an invalid schema
	}
	rule = jsonValues(rule)
	var opDefaults map[string]any
	var locked []string
	if a.Params != nil {
		opDefaults, locked = jsonValues(a.Params.Defaults), a.Params.Locked
	}
	// "*" discards the rule's params, so there is nothing to validate.
	if !slices.Contains(locked, params.LockAll) {
		if errs := s.Validate(rule); len(errs) > 0 {
			return nil, &InvalidParamsError{Action: a.Name, Errors: errs}
		}
	}
	if s == nil {
		return nil, nil
	}
	return params.Merge(s.Defaults(), opDefaults, rule, locked), nil
}

// ruleParams are the effect document's action.params.
func ruleParams(e *Entry) map[string]any {
	return e.Effect.Action.Params
}

// jsonValues returns m as encoding/json decodes it (float64 numbers, []any lists, nested
// map[string]any), so values decoded by viper (ints, []string, map[any]any) validate and
// convert the same way as values from JSON. nil stays nil.
func jsonValues(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return m
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return m
	}
	return out
}

// registrationParams is what registration sends for an action's params: the schema, the
// operator's defaults and locks. nil when the capability has no schema and the operator set
// nothing.
func registrationParams(a *ActionSpec, schema []byte) *sdktypes.EffectorActionParams {
	empty := params.IsEmpty(schema)
	if empty && a.Params == nil {
		return nil
	}
	out := &sdktypes.EffectorActionParams{}
	if !empty {
		out.Schema = json.RawMessage(slices.Clone(schema))
	}
	if a.Params != nil {
		out.Defaults = jsonValues(a.Params.Defaults)
		out.Locked = slices.Clone(a.Params.Locked)
	}
	return out
}

// toParamsStruct converts effective params for EffectRequest.params (nil stays nil).
func toParamsStruct(m map[string]any) (*structpb.Struct, error) {
	if m == nil {
		return nil, nil
	}
	return structpb.NewStruct(jsonValues(m))
}
