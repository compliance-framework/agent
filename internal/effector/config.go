// Package effector is the agent's effector runtime: it runs effector plugins as long-lived,
// supervised processes, receives deliveries from the API, and calls the plugins with
// per-effect ordering, timeouts and retries. The contract is in the API's
// docs/effectors/plugin-runtime.md, effector-interface.md and wire-interface.md.
//
// Plugin authors import the public github.com/compliance-framework/agent/effector package;
// this package is the agent side.
package effector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/compliance-framework/api/pkg/effector/targets"
)

// DefaultConfigureTimeout bounds Describe, Configure and each ValidateAction
// (plugin-runtime.md#timeouts).
const DefaultConfigureTimeout = 30 * time.Second

// Config is the effector runtime's view of the agent configuration: the listener and every
// enabled effector plugin, with defaults and overrides already resolved.
type Config struct {
	Listen     string
	PublicURL  string
	TLSCert    string
	TLSKey     string
	StaleAfter time.Duration
	// Version is the agent version, sent with registrations.
	Version string
	Plugins map[string]*PluginSpec
}

// MinReconcileInterval is the shortest reconcile_interval the agent accepts: every Reconcile
// sends the plugin every effect it holds, and an API overlay can set the interval.
const MinReconcileInterval = time.Minute

// PluginSpec is one enabled effector plugin.
type PluginSpec struct {
	Name   string
	Source string // as configured (OCI reference or local path)
	Path   string // the local plugin binary
	Digest string // of what Path runs, when known
	Config map[string]string

	ApplyTimeout      time.Duration
	ReconcileTimeout  time.Duration
	ReconcileInterval time.Duration
	MaxConcurrency    int

	Actions map[string]*ActionSpec
}

// ActionSpec is one effector action.
type ActionSpec struct {
	Name           string
	Plugin         string
	Description    string
	Effect         string
	Include        []string
	Exclude        []string
	RuleKinds      []string // empty: what the plugin declares for the effect
	OnClear        string   // empty: the plugin's default for the effect
	OnStale        string   // resolved: action, plugin, defaults, keep
	PublishTargets bool
	Config         map[string]any
	Params         *agentconfig.ActionParams // the operator's params (nil: none)

	matcher *targets.Matcher
}

// Allows reports whether the target identity is in the action's allowlist.
func (a *ActionSpec) Allows(identity string) bool {
	id, err := targets.ParseIdentity(identity)
	if err != nil {
		return false
	}
	return a.matcher.Allows(id)
}

// processKey identifies what a plugin process runs: a change means the process must be
// restarted (source, binary or plugin config).
func (p *PluginSpec) processKey() string {
	raw, _ := json.Marshal(struct {
		Source, Path, Digest string
		Config               map[string]string
	}{p.Source, p.Path, p.Digest, p.Config})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// actionsKey identifies a plugin's actions: a change means ValidateAction and a
// registry update.
func (p *PluginSpec) actionsKey() string {
	raw, _ := json.Marshal(p.Actions)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// BinaryFunc returns the local binary of a plugin source and its digest.
type BinaryFunc func(name, source string) (path, digest string, err error)

// BuildConfig resolves the runtime config from the agent's (env-resolved) declared config:
// the effector block and the enabled effector plugins. It assumes the config passed
// agentconfig validation, but re-parses durations and patterns defensively.
func BuildConfig(block *agentconfig.Effector, plugins map[string]*agentconfig.Plugin, version string, binary BinaryFunc) (*Config, error) {
	if block == nil {
		return nil, fmt.Errorf("effector: the effector block is required when an effector plugin is enabled")
	}
	cfg := &Config{
		Listen:    strings.TrimSpace(block.Listen),
		PublicURL: strings.TrimSpace(block.PublicURL),
		Version:   version,
		Plugins:   map[string]*PluginSpec{},
	}
	if block.TLS != nil {
		cfg.TLSCert, cfg.TLSKey = block.TLS.Cert, block.TLS.Key
	}
	var err error
	if cfg.StaleAfter, err = duration(block.StaleAfter, agentconfig.DefaultStaleAfter); err != nil {
		return nil, fmt.Errorf("effector.stale_after: %w", err)
	}
	defaultInterval, err := reconcileInterval(block.Defaults.ReconcileInterval, agentconfig.DefaultReconcileInterval)
	if err != nil {
		return nil, fmt.Errorf("effector.defaults.reconcile_interval: %w", err)
	}
	for _, name := range slices.Sorted(maps.Keys(plugins)) {
		p := plugins[name]
		if !p.IsEffector() || !p.IsEnabled() {
			continue
		}
		spec := &PluginSpec{
			Name:           name,
			Source:         p.Source,
			Config:         maps.Clone(p.Config),
			MaxConcurrency: p.MaxConcurrency,
			Actions:        map[string]*ActionSpec{},
		}
		if spec.MaxConcurrency <= 0 {
			spec.MaxConcurrency = agentconfig.DefaultMaxConcurrency
		}
		if spec.ApplyTimeout, err = duration(p.ApplyTimeout, agentconfig.DefaultApplyTimeout); err != nil {
			return nil, fmt.Errorf("plugins.%s.apply_timeout: %w", name, err)
		}
		if spec.ReconcileTimeout, err = duration(p.ReconcileTimeout, agentconfig.DefaultReconcileTimeout); err != nil {
			return nil, fmt.Errorf("plugins.%s.reconcile_timeout: %w", name, err)
		}
		if spec.ReconcileInterval, err = reconcileInterval(p.ReconcileInterval, defaultInterval); err != nil {
			return nil, fmt.Errorf("plugins.%s.reconcile_interval: %w", name, err)
		}
		if binary != nil {
			if spec.Path, spec.Digest, err = binary(name, p.Source); err != nil {
				return nil, fmt.Errorf("plugins.%s.source: %w", name, err)
			}
		}
		for _, aname := range slices.Sorted(maps.Keys(p.Actions)) {
			a := p.Actions[aname]
			m, err := targets.NewMatcher(a.Targets.Include, a.Targets.Exclude)
			if err != nil {
				return nil, fmt.Errorf("plugins.%s.actions.%s.targets: %w", name, aname, err)
			}
			spec.Actions[aname] = &ActionSpec{
				Name:           aname,
				Plugin:         name,
				Description:    a.Description,
				Effect:         a.Effect,
				Include:        slices.Clone(a.Targets.Include),
				Exclude:        slices.Clone(a.Targets.Exclude),
				RuleKinds:      slices.Clone(a.RuleKinds),
				OnClear:        a.OnClear,
				OnStale:        firstNonEmpty(a.OnStale, p.OnStale, block.Defaults.OnStale, agentconfig.DefaultOnStale),
				PublishTargets: a.PublishTargets,
				Config:         maps.Clone(a.Config),
				Params:         actionParams(a.Params),
				matcher:        m,
			}
		}
		cfg.Plugins[name] = spec
	}
	return cfg, nil
}

func duration(s string, def time.Duration) (time.Duration, error) {
	if strings.TrimSpace(s) == "" {
		return def, nil
	}
	d, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return 0, err
	}
	if d <= 0 {
		return 0, fmt.Errorf("must be greater than zero")
	}
	return d, nil
}

// reconcileInterval is duration, refusing a value under MinReconcileInterval.
func reconcileInterval(s string, def time.Duration) (time.Duration, error) {
	d, err := duration(s, def)
	if err == nil && d < MinReconcileInterval {
		err = ReconcileIntervalError(d)
	}
	return d, err
}

// ReconcileIntervalError is the error for a reconcile_interval under MinReconcileInterval.
func ReconcileIntervalError(d time.Duration) error {
	return fmt.Errorf("%s is under the minimum of %s: every Reconcile sends the plugin every effect it holds", d, MinReconcileInterval)
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
