package effector

import (
	"maps"
	"slices"
)

// Registry is the agent's actions: name to action (and so plugin), with compiled target
// matchers. It is immutable; a config change builds a new one.
type Registry struct {
	actions map[string]*ActionSpec
}

// NewRegistry indexes the actions of every plugin in cfg.
func NewRegistry(cfg *Config) *Registry {
	r := &Registry{actions: map[string]*ActionSpec{}}
	if cfg == nil {
		return r
	}
	for _, p := range cfg.Plugins {
		for name, a := range p.Actions {
			r.actions[name] = a
		}
	}
	return r
}

// Action returns the action with name.
func (r *Registry) Action(name string) (*ActionSpec, bool) {
	if r == nil {
		return nil, false
	}
	a, ok := r.actions[name]
	return a, ok
}

// Actions returns every action, sorted by name.
func (r *Registry) Actions() []*ActionSpec {
	if r == nil {
		return nil
	}
	out := make([]*ActionSpec, 0, len(r.actions))
	for _, name := range slices.Sorted(maps.Keys(r.actions)) {
		out = append(out, r.actions[name])
	}
	return out
}
