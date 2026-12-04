package effector

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"

	ef "github.com/compliance-framework/agent/effector"
	sdktypes "github.com/compliance-framework/api/sdk/types"
)

// Plugin call methods.
const (
	MethodApply     = "Apply"
	MethodClear     = "Clear"
	MethodReconcile = "Reconcile"
	// MethodListEffects is EffectorHelper.ListEffects, the plugin's call into the agent.
	MethodListEffects = "ListEffects"
)

// Entry is one effect the agent holds: the latest generation it received, as the effect
// document (the JSON of the effect object) and parsed.
type Entry struct {
	// Effect is the parsed effect: only the fields the agent reads (effectFields). The rest,
	// the trigger's subjects and their documents included, is only in Doc.
	Effect sdktypes.Effect
	// Doc is the effect object as JSON, passed to plugins as EffectRequest.effect_document.
	Doc json.RawMessage

	seq uint64 // store sequence when stored, to keep deliveries that race a full fetch
	// mergeSeq is the store sequence when a report the API accepted was last merged into it
	// (Store.MergeApplied), to keep it over a full fetch that read the effect before.
	mergeSeq uint64
	// produced is the generation of this effect the plugin last returned a result for, in
	// this process (Store.MergeProduced), whether or not the API has accepted the report
	// yet: what the plugin has acted on, as AppliedGeneration is what the API accepted.
	produced int64
	// wrapped is set when Doc has a top-level "effect" member whose value is an object, in
	// any letter case. Plugins written to unwrap a whole delivery body would read the target
	// from it, not the one the agent checked, so checkTarget refuses such a document. Any
	// other value (a string, a number, null) can't be unwrapped into an effect, so it isn't.
	wrapped bool
	// ambiguous is set when an object anywhere in Doc has two keys equal under Unicode case
	// folding (an exact duplicate, or "target" and "Target"). The agent reads such a
	// document as encoding/json does (case-insensitive, last key wins); a plugin with a map,
	// Python's json or a first-wins parser can read another target, so checkTarget refuses
	// it.
	ambiguous bool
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

// owed reports whether the plugin still owes the effect a call for its current generation:
// it hasn't returned a result for it in this process (produced), and the API has no status
// for it (Behind) or only a failed one, such as the agent's own refusal of a target the
// configuration allows by now.
func (e *Entry) owed() bool {
	if e.produced >= e.Generation() {
		return false
	}
	return e.Behind() || e.Effect.Applied.Status == ef.StatusFailed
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

// effectFields is what the agent reads of an effect document. ParseEntry decodes only
// these, so the trigger's subjects and event (with their documents), the exceptions and the
// links stay in Doc alone instead of in a second, parsed copy of every held effect.
type effectFields struct {
	ID         string                `json:"id"`
	Generation int64                 `json:"generation"`
	Transition string                `json:"transition"`
	State      string                `json:"state"`
	Rule       sdktypes.EffectRule   `json:"rule"`
	Action     sdktypes.EffectAction `json:"action"`
	Target     sdktypes.EffectTarget `json:"target"`
	Trigger    struct {
		Source string `json:"source"`
	} `json:"trigger"`
	Applied *sdktypes.EffectApplied `json:"applied"`
	// Wrapper is a top-level "effect" member, matched as encoding/json, which plugins
	// unwrap with, matches it: under Unicode case folding ("Effect" too). Two such keys make
	// the document ambiguous (hasAmbiguousKeys) whatever their values.
	Wrapper json.RawMessage `json:"effect"`
}

// ParseEntry parses an effect object (the value of "effect" in a delivery). The document
// is kept byte for byte: plugins get what the API sent, including fields this agent's SDK
// doesn't know.
func ParseEntry(doc json.RawMessage) (*Entry, error) {
	var f effectFields
	if err := json.Unmarshal(doc, &f); err != nil {
		return nil, fmt.Errorf("decode effect: %w", err)
	}
	if f.ID == "" {
		return nil, fmt.Errorf("effect has no id")
	}
	if f.Action.EffectorAction == "" {
		return nil, fmt.Errorf("effect %s has no action.effector-action", f.ID)
	}
	ambiguous, err := hasAmbiguousKeys(doc)
	if err != nil {
		return nil, fmt.Errorf("decode effect: %w", err)
	}
	e := sdktypes.Effect{
		ID: f.ID, Generation: f.Generation, Transition: f.Transition, State: f.State,
		Rule: f.Rule, Action: f.Action, Target: f.Target,
		Trigger: sdktypes.EffectTrigger{Source: f.Trigger.Source}, Applied: f.Applied,
	}
	return &Entry{Effect: e, Doc: append(json.RawMessage(nil), doc...),
		wrapped: bytes.HasPrefix(f.Wrapper, []byte("{")), ambiguous: ambiguous}, nil
}

// hasAmbiguousKeys walks doc's tokens once and reports whether any object has two keys
// equal under the case folding encoding/json matches field names with (foldKey). doc has
// already been decoded, so it is valid JSON within encoding/json's nesting limit.
func hasAmbiguousKeys(doc []byte) (bool, error) {
	dec := json.NewDecoder(bytes.NewReader(doc))
	type frame struct {
		object bool
		key    bool // the next token in this object is a key
		keys   map[string]struct{}
	}
	var stack []*frame
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if k, isKey := tok.(string); isKey && top != nil && top.object && top.key {
			fk := foldKey(k)
			if _, ok := top.keys[fk]; ok {
				return true, nil
			}
			top.keys[fk] = struct{}{}
			top.key = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			stack = append(stack, &frame{object: true, key: true, keys: map[string]struct{}{}})
			continue
		case json.Delim('['):
			stack = append(stack, &frame{})
			continue
		case json.Delim('}'), json.Delim(']'):
			stack = stack[:len(stack)-1]
		}
		// A value (or a closed object or array) ends a member of the enclosing object.
		if len(stack) > 0 && stack[len(stack)-1].object {
			stack[len(stack)-1].key = true
		}
	}
}

// foldKey is k folded as encoding/json folds field names (its foldName): ASCII letters
// upper-cased, any other rune mapped through ToUpper(ToLower(r)). Two keys fold the same
// exactly when strings.EqualFold says they are equal.
func foldKey(k string) string {
	var b strings.Builder
	b.Grow(len(k))
	for _, r := range k {
		if r < utf8.RuneSelf {
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
			b.WriteRune(r)
			continue
		}
		b.WriteRune(unicode.ToUpper(unicode.ToLower(r)))
	}
	return b.String()
}

// EntryFromEffect builds an entry from a parsed effect, for API clients that can't return
// the raw document (the raw document is preferred: see ParseEntry).
func EntryFromEffect(e sdktypes.Effect) (*Entry, error) {
	doc, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	// Only what ParseEntry keeps: the rest is in doc.
	e.Trigger = sdktypes.EffectTrigger{Source: e.Trigger.Source}
	e.Exceptions, e.Links, e.ActiveSince, e.RepeatCount = nil, nil, nil, 0
	return &Entry{Effect: e, Doc: doc}, nil
}
