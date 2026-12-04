package effector

import (
	"encoding/json"
	"fmt"
	"strings"

	sdktypes "github.com/compliance-framework/api/sdk/types"
)

// Plugin call methods.
const (
	MethodApply     = "Apply"
	MethodClear     = "Clear"
	MethodReconcile = "Reconcile"
)

// Entry is one effect the agent holds: the latest generation it received, as the effect
// document (the JSON of the effect object) and parsed.
type Entry struct {
	Effect sdktypes.Effect
	// Doc is the effect object as JSON, passed to plugins as EffectRequest.effect_document.
	Doc json.RawMessage

	seq uint64 // store sequence when stored, to keep deliveries that race a full fetch
	// mergeSeq is the store sequence when a report the API accepted was last merged into it
	// (Store.MergeApplied), to keep it over a full fetch that read the effect before.
	mergeSeq uint64
	// wrapped is set when Doc has a top-level "effect" member, in any letter case. Plugins
	// written to unwrap a whole delivery body would read the target from it, not the one the
	// agent checked, so checkTarget refuses such a document.
	wrapped bool
}

// ID is the effect ID.
func (e *Entry) ID() string { return e.Effect.ID }

// Generation is the effect generation.
func (e *Entry) Generation() int64 { return e.Effect.Generation }

// Action is the effector action the effect is for.
func (e *Entry) Action() string { return e.Effect.Action.EffectorAction }

// AppliedGeneration is the generation the API last saw a status for (0 if none).
func (e *Entry) AppliedGeneration() int64 {
	if e.Effect.Applied == nil {
		return 0
	}
	return e.Effect.Applied.Generation
}

// Behind reports whether the API has no status for the current generation yet, so the
// effect must be applied or cleared (startup step 4).
func (e *Entry) Behind() bool {
	return e.Effect.Applied == nil || e.AppliedGeneration() < e.Generation()
}

// IsEvent reports whether the effect comes from an event rule (one occurrence, not retried
// once it has a final status).
func (e *Entry) IsEvent() bool {
	return e.Effect.State == sdktypes.EffectStateOccurred || e.Effect.Rule.Kind == "event"
}

// Method is the plugin call the effect needs: Clear for transitions cleared, disabled and
// removed (and any inactive effect), Apply otherwise (activated, updated, repeated,
// finished, redelivered, occurred).
func (e *Entry) Method() string {
	switch e.Effect.Transition {
	case sdktypes.EffectTransitionCleared, sdktypes.EffectTransitionDisabled, sdktypes.EffectTransitionRemoved:
		return MethodClear
	}
	if e.Effect.State == sdktypes.EffectStateInactive {
		return MethodClear
	}
	return MethodApply
}

// ParseEntry parses an effect object (the value of "effect" in a delivery). The document
// is kept byte for byte: plugins get what the API sent, including fields this agent's SDK
// doesn't know.
func ParseEntry(doc json.RawMessage) (*Entry, error) {
	var e sdktypes.Effect
	if err := json.Unmarshal(doc, &e); err != nil {
		return nil, fmt.Errorf("decode effect: %w", err)
	}
	if e.ID == "" {
		return nil, fmt.Errorf("effect has no id")
	}
	if e.Action.EffectorAction == "" {
		return nil, fmt.Errorf("effect %s has no action.effector-action", e.ID)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(doc, &top); err != nil {
		return nil, fmt.Errorf("decode effect: %w", err)
	}
	wrapped := false
	for k := range top {
		// encoding/json, which plugins unwrap with, matches a field name to a key under
		// Unicode case folding ("Effect" fills an `json:"effect"` field): so does this.
		if strings.EqualFold(k, "effect") {
			wrapped = true
			break
		}
	}
	return &Entry{Effect: e, Doc: append(json.RawMessage(nil), doc...), wrapped: wrapped}, nil
}

// EntryFromEffect builds an entry from a parsed effect, for API clients that can't return
// the raw document (the raw document is preferred: see ParseEntry).
func EntryFromEffect(e sdktypes.Effect) (*Entry, error) {
	doc, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	return &Entry{Effect: e, Doc: doc}, nil
}
