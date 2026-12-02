package effector

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/hashicorp/go-hclog"
)

// ErrPluginUnavailable is returned for calls to a plugin that is starting, restarting or
// stopped.
var ErrPluginUnavailable = errors.New("effector plugin unavailable")

// supervised is one supervised plugin process.
type supervised struct {
	name   string // immutable: spec.Name (spec itself changes under mu)
	logger hclog.Logger

	mu       sync.RWMutex
	spec     *PluginSpec
	client   Plugin
	proc     Process
	manifest *proto.Manifest
	ready    bool
}

// Supervisor runs one long-lived process per effector plugin, initialized with Describe,
// Configure and ValidateAction for every action. Helper returns the EffectorHelper served
// to a plugin (nil: one that holds no effects).
type Supervisor struct {
	Launcher Launcher
	Logger   hclog.Logger
	Helper   func(plugin string) ef.HelperServer

	mu      sync.Mutex
	plugins map[string]*supervised
}

func (s *Supervisor) logger() hclog.Logger {
	if s.Logger == nil {
		return hclog.NewNullLogger()
	}
	return s.Logger
}

// Start launches and initializes spec's plugin (Describe, Configure, ValidateAction for
// every action) and keeps it. An error leaves nothing running.
func (s *Supervisor) Start(ctx context.Context, spec *PluginSpec) error {
	s.mu.Lock()
	_, running := s.plugins[spec.Name]
	s.mu.Unlock()
	if running {
		return fmt.Errorf("effector plugin %s is already running", spec.Name)
	}
	sp := s.newSupervised(spec)
	if err := s.launch(ctx, sp); err != nil {
		return err
	}
	s.add(sp)
	return nil
}

func (s *Supervisor) newSupervised(spec *PluginSpec) *supervised {
	return &supervised{name: spec.Name, spec: spec, logger: s.logger().Named(spec.Name)}
}

func (s *Supervisor) add(sp *supervised) {
	s.mu.Lock()
	if s.plugins == nil {
		s.plugins = map[string]*supervised{}
	}
	s.plugins[sp.name] = sp
	s.mu.Unlock()
}

// launch starts a process and initializes it; on failure the process is killed.
func (s *Supervisor) launch(ctx context.Context, sp *supervised) error {
	sp.mu.RLock()
	spec := sp.spec
	sp.mu.RUnlock()
	client, proc, err := s.Launcher.Launch(ctx, spec, sp.logger)
	if err != nil {
		return fmt.Errorf("start effector plugin %s: %w", spec.Name, err)
	}
	var helper ef.HelperServer
	if s.Helper != nil {
		helper = s.Helper(spec.Name)
	}
	manifest, err := initPlugin(ctx, client, spec, helper)
	if err != nil {
		proc.Kill()
		return fmt.Errorf("effector plugin %s: %w", spec.Name, err)
	}
	sp.mu.Lock()
	sp.client, sp.proc, sp.manifest, sp.ready = client, proc, manifest, true
	sp.mu.Unlock()
	sp.logger.Info("Effector plugin ready", "name", manifest.GetName(), "version", manifest.GetVersion())
	return nil
}

// initPlugin runs Describe, Configure and ValidateAction for every action.
func initPlugin(ctx context.Context, client Plugin, spec *PluginSpec, helper ef.HelperServer) (*proto.Manifest, error) {
	cctx, cancel := context.WithTimeout(ctx, DefaultConfigureTimeout)
	defer cancel()
	manifest, err := client.Describe(cctx)
	if err != nil {
		return nil, fmt.Errorf("describe: %w", err)
	}
	cfg, err := toStruct(stringMapToAny(spec.Config))
	if err != nil {
		return nil, fmt.Errorf("plugin config: %w", err)
	}
	if helper == nil {
		helper = nopHelper{}
	}
	cctx2, cancel2 := context.WithTimeout(ctx, DefaultConfigureTimeout)
	defer cancel2()
	if _, err := client.Configure(cctx2, &proto.ConfigureRequest{Config: cfg}, helper); err != nil {
		return nil, fmt.Errorf("configure: %w", err)
	}
	if err := validateActions(ctx, client, manifest, spec.Actions); err != nil {
		return nil, err
	}
	return manifest, nil
}

// validateActions checks each action against the manifest (effect declared, target schemes
// declared, rule kinds supported) and runs the plugin's ValidateAction.
func validateActions(ctx context.Context, client Plugin, manifest *proto.Manifest, actions map[string]*ActionSpec) error {
	var errs []error
	for _, a := range sortedActions(actions) {
		capability := CapabilityFor(manifest, a.Effect)
		if capability == nil {
			errs = append(errs, fmt.Errorf("action %s: the plugin does not declare effect %q", a.Name, a.Effect))
			continue
		}
		schemes := map[string]bool{}
		for _, ts := range capability.GetTargetSchemes() {
			schemes[ts.GetName()] = true
		}
		for _, p := range append(slices.Clone(a.Include), a.Exclude...) {
			pat, err := targets.ParsePattern(p)
			if err != nil {
				errs = append(errs, fmt.Errorf("action %s: %w", a.Name, err))
				continue
			}
			if !schemes[pat.Scheme] {
				errs = append(errs, fmt.Errorf("action %s: target pattern %q uses scheme %q, which the plugin does not declare for effect %q", a.Name, p, pat.Scheme, a.Effect))
			}
		}
		for _, k := range a.RuleKinds {
			if !slices.Contains(capability.GetRuleKinds(), k) {
				errs = append(errs, fmt.Errorf("action %s: rule kind %q is not supported by effect %q", a.Name, k, a.Effect))
			}
		}
		cfg, err := toStruct(a.Config)
		if err != nil {
			errs = append(errs, fmt.Errorf("action %s: config: %w", a.Name, err))
			continue
		}
		vctx, cancel := context.WithTimeout(ctx, DefaultConfigureTimeout)
		resp, err := client.ValidateAction(vctx, &proto.ValidateActionRequest{Action: a.Name, Effect: a.Effect, Config: cfg})
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("action %s: validate: %w", a.Name, err))
			continue
		}
		for _, msg := range resp.GetErrors() {
			errs = append(errs, fmt.Errorf("action %s: %s", a.Name, msg))
		}
	}
	return errors.Join(errs...)
}

// CapabilityFor returns the manifest capability declaring effect.
func CapabilityFor(m *proto.Manifest, effect string) *proto.Capability {
	for _, c := range m.GetCapabilities() {
		if c.GetEffect() == effect {
			return c
		}
	}
	return nil
}

// Client returns the plugin's client while it is ready.
func (s *Supervisor) Client(name string) (Plugin, error) {
	s.mu.Lock()
	sp := s.plugins[name]
	s.mu.Unlock()
	if sp == nil {
		return nil, ErrPluginUnavailable
	}
	sp.mu.RLock()
	defer sp.mu.RUnlock()
	if !sp.ready || sp.client == nil {
		return nil, ErrPluginUnavailable
	}
	return sp.client, nil
}

// Ready reports whether the plugin is up and configured.
func (s *Supervisor) Ready(name string) bool {
	_, err := s.Client(name)
	return err == nil
}

// Manifest returns the plugin's last manifest.
func (s *Supervisor) Manifest(name string) *proto.Manifest {
	s.mu.Lock()
	sp := s.plugins[name]
	s.mu.Unlock()
	if sp == nil {
		return nil
	}
	sp.mu.RLock()
	defer sp.mu.RUnlock()
	return sp.manifest
}

// UpdateActions validates new actions for a running plugin (no restart) and makes them its
// actions.
func (s *Supervisor) UpdateActions(ctx context.Context, spec *PluginSpec) error {
	s.mu.Lock()
	sp := s.plugins[spec.Name]
	s.mu.Unlock()
	if sp == nil {
		return ErrPluginUnavailable
	}
	sp.mu.RLock()
	client, manifest := sp.client, sp.manifest
	sp.mu.RUnlock()
	if client == nil {
		return ErrPluginUnavailable
	}
	if err := validateActions(ctx, client, manifest, spec.Actions); err != nil {
		return fmt.Errorf("effector plugin %s: %w", spec.Name, err)
	}
	sp.mu.Lock()
	sp.spec = spec
	sp.mu.Unlock()
	return nil
}

// Stop kills the plugin and forgets it.
func (s *Supervisor) Stop(name string) {
	s.mu.Lock()
	sp := s.plugins[name]
	delete(s.plugins, name)
	s.mu.Unlock()
	if sp == nil {
		return
	}
	sp.mu.Lock()
	sp.ready = false
	if sp.proc != nil {
		sp.proc.Kill()
	}
	sp.client, sp.proc = nil, nil
	sp.mu.Unlock()
}

// Names returns the supervised plugins.
func (s *Supervisor) Names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.plugins))
	for n := range s.plugins {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}
