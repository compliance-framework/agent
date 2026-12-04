package effector

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/hashicorp/go-hclog"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Restart backoff for crashed plugins (plugin-runtime.md#processes).
const (
	DefaultRestartBase   = time.Second
	DefaultRestartMax    = time.Minute
	DefaultCheckInterval = time.Second
	// DefaultPingTimeout bounds a health ping: a plugin that doesn't answer in time is
	// restarted like one that exited.
	DefaultPingTimeout = 5 * time.Second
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

	stop chan struct{}
	done chan struct{}
	// wake makes the watcher check the process now, not at its next tick: a call or a
	// delivery found it gone.
	wake chan struct{}

	// Restart backoff, used only by the watch goroutine: the next restart's delay, kept
	// across crashes, and when the current process came up.
	delay   time.Duration
	upSince time.Time
}

// Supervisor runs one long-lived process per effector plugin, initialized with Describe,
// Configure and ValidateAction for every action, and restarts crashed or hung ones with
// backoff (1s doubling to 1m). After a restart it calls OnRestart, which replays the
// plugin's effects and reconciles. Helper returns the EffectorHelper served to a plugin
// (nil: one that holds no effects).
type Supervisor struct {
	Launcher      Launcher
	Logger        hclog.Logger
	Helper        func(plugin string) ef.HelperServer
	OnRestart     func(plugin string)
	Metrics       *Metrics
	RestartBase   time.Duration
	RestartMax    time.Duration
	CheckInterval time.Duration
	PingTimeout   time.Duration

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
// every action) and supervises it. An error leaves nothing running.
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

// Supervise supervises spec's plugin without starting it first: the watcher finds it down
// and starts it with the restart backoff, calling OnRestart once it is up. It is for a
// plugin that failed to start, so it isn't left unsupervised.
func (s *Supervisor) Supervise(spec *PluginSpec) {
	s.add(s.newSupervised(spec))
}

func (s *Supervisor) newSupervised(spec *PluginSpec) *supervised {
	return &supervised{name: spec.Name, spec: spec, logger: s.logger().Named(spec.Name), stop: make(chan struct{}), done: make(chan struct{}), wake: make(chan struct{}, 1)}
}

// wakeWatcher makes the watcher check the process now.
func (sp *supervised) wakeWatcher() {
	select {
	case sp.wake <- struct{}{}:
	default:
	}
}

func (s *Supervisor) get(name string) *supervised {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.plugins[name]
}

func (s *Supervisor) add(sp *supervised) {
	s.mu.Lock()
	if s.plugins == nil {
		s.plugins = map[string]*supervised{}
	}
	s.plugins[sp.name] = sp
	s.mu.Unlock()
	go s.watch(sp)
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

// RefusedError is a configuration the plugin refused (Configure's InvalidArgument,
// ValidateAction's errors), or one the agent refuses for it (the manifest, params and
// registration checks): starting it again unchanged fails the same way. A launch failure
// or an unavailable plugin is not one.
type RefusedError struct{ Err error }

func (e *RefusedError) Error() string { return e.Err.Error() }
func (e *RefusedError) Unwrap() error { return e.Err }

// refused marks err as a RefusedError.
func refused(err error) error { return &RefusedError{Err: err} }

// refusedIf marks err as a RefusedError when it is the plugin's InvalidArgument answer.
func refusedIf(err error) error {
	if status.Code(err) == codes.InvalidArgument {
		return refused(err)
	}
	return err
}

// IsRefused reports whether err, or any error joined or wrapped in it, is a RefusedError.
func IsRefused(err error) bool {
	var r *RefusedError
	return errors.As(err, &r)
}

// initPlugin runs Describe, Configure and ValidateAction for every action.
func initPlugin(ctx context.Context, client Plugin, spec *PluginSpec, helper ef.HelperServer) (*proto.Manifest, error) {
	cctx, cancel := context.WithTimeout(ctx, DefaultConfigureTimeout)
	defer cancel()
	manifest, err := client.Describe(cctx)
	if err != nil {
		return nil, fmt.Errorf("describe: %w", err)
	}
	if err := checkManifestSchemas(manifest); err != nil {
		return nil, refused(fmt.Errorf("describe: %w", err))
	}
	cfg, err := toStruct(stringMapToAny(spec.Config))
	if err != nil {
		return nil, refused(fmt.Errorf("plugin config: %w", err))
	}
	if helper == nil {
		helper = nopHelper{}
	}
	cctx2, cancel2 := context.WithTimeout(ctx, DefaultConfigureTimeout)
	defer cancel2()
	if _, err := client.Configure(cctx2, &proto.ConfigureRequest{Config: cfg}, helper); err != nil {
		return nil, refusedIf(fmt.Errorf("configure: %w", err))
	}
	if err := validateActions(ctx, client, manifest, spec.Actions); err != nil {
		return nil, err
	}
	return manifest, nil
}

// validateActions checks each action against the manifest (effect declared, target schemes
// declared, rule kinds supported, params, and what the API's registration validation would
// refuse: rule kinds, on-clear, scheme names, value patterns, a NUL character) and runs the
// plugin's ValidateAction.
func validateActions(ctx context.Context, client Plugin, manifest *proto.Manifest, actions map[string]*ActionSpec) error {
	var errs []error
	refuse := func(err ...error) {
		for _, e := range err {
			errs = append(errs, refused(e))
		}
	}
	for _, a := range sortedActions(actions) {
		capability := CapabilityFor(manifest, a.Effect)
		if capability == nil {
			refuse(fmt.Errorf("action %s: the plugin does not declare effect %q", a.Name, a.Effect))
			continue
		}
		schemes := map[string]bool{}
		for _, ts := range capability.GetTargetSchemes() {
			schemes[ts.GetName()] = true
		}
		for _, p := range append(slices.Clone(a.Include), a.Exclude...) {
			pat, err := targets.ParsePattern(p)
			if err != nil {
				refuse(fmt.Errorf("action %s: %w", a.Name, err))
				continue
			}
			if !schemes[pat.Scheme] {
				refuse(fmt.Errorf("action %s: target pattern %q uses scheme %q, which the plugin does not declare for effect %q", a.Name, p, pat.Scheme, a.Effect))
			}
		}
		for _, k := range a.RuleKinds {
			if !slices.Contains(capability.GetRuleKinds(), k) {
				refuse(fmt.Errorf("action %s: rule kind %q is not supported by effect %q", a.Name, k, a.Effect))
			}
		}
		refuse(checkActionParams(a, capability.GetParamsSchema())...)
		refuse(checkRegistrationAction(a, capability)...)
		refuse(checkRegistrationNUL(a, capability)...)
		cfg, err := toStruct(a.Config)
		if err != nil {
			refuse(fmt.Errorf("action %s: config: %w", a.Name, err))
			continue
		}
		vctx, cancel := context.WithTimeout(ctx, DefaultConfigureTimeout)
		resp, err := client.ValidateAction(vctx, &proto.ValidateActionRequest{Action: a.Name, Effect: a.Effect, Config: cfg})
		cancel()
		if err != nil {
			errs = append(errs, refusedIf(fmt.Errorf("action %s: validate: %w", a.Name, err)))
			continue
		}
		for _, msg := range resp.GetErrors() {
			refuse(fmt.Errorf("action %s: %s", a.Name, msg))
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

// watch restarts the plugin when its process exits or stops answering pings. It checks
// every CheckInterval, and at once when woken (wakeWatcher).
func (s *Supervisor) watch(sp *supervised) {
	defer close(sp.done)
	defer recoverPanic(sp.logger, "plugin watcher", nil)
	interval := s.CheckInterval
	if interval <= 0 {
		interval = DefaultCheckInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-sp.stop:
			return
		case <-ticker.C:
		case <-sp.wake:
		}
		sp.mu.RLock()
		proc := sp.proc
		sp.mu.RUnlock()
		if proc != nil && !proc.Exited() && s.ping(proc) == nil {
			continue
		}
		sp.logger.Warn("Effector plugin is down; restarting")
		sp.mu.Lock()
		sp.ready = false
		old := sp.proc
		sp.client, sp.proc = nil, nil
		sp.mu.Unlock()
		if old != nil {
			old.Kill() // without sp.mu: killing a frozen process takes the launcher's kill timeout
		}
		if !s.restart(sp) {
			return
		}
		if s.OnRestart != nil {
			s.OnRestart(sp.name)
		}
	}
}

// errPingTimeout is a health ping that didn't answer in time.
var errPingTimeout = errors.New("effector plugin did not answer a ping in time")

// ping pings proc, giving up after PingTimeout (the stuck call ends when the process is
// killed for the restart).
func (s *Supervisor) ping(proc Process) error {
	timeout := s.PingTimeout
	if timeout <= 0 {
		timeout = DefaultPingTimeout
	}
	done := make(chan error, 1)
	go func() { done <- proc.Ping() }()
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case err := <-done:
		return err
	case <-t.C:
		return errPingTimeout
	}
}

// restart relaunches with backoff until it succeeds (true) or the plugin is stopped. The
// delay (base doubling to max) carries across crashes and goes back to the base only after
// the plugin stayed up for max, so one that crashes right after each start is not
// relaunched every second.
func (s *Supervisor) restart(sp *supervised) bool {
	base, max := s.RestartBase, s.RestartMax
	if base <= 0 {
		base = DefaultRestartBase
	}
	if max <= 0 {
		max = DefaultRestartMax
	}
	if sp.delay <= 0 || (!sp.upSince.IsZero() && time.Since(sp.upSince) >= max) {
		sp.delay = base
	}
	for {
		delay := sp.delay
		sp.delay = min(delay*2, max)
		select {
		case <-sp.stop:
			return false
		case <-time.After(delay):
		}
		s.Metrics.pluginRestart(sp.name)
		ctx, cancel := context.WithCancel(context.Background())
		go func() {
			select {
			case <-sp.stop:
				cancel()
			case <-ctx.Done():
			}
		}()
		err := s.launch(ctx, sp)
		cancel()
		if err == nil {
			sp.upSince = time.Now()
			return true
		}
		sp.logger.Error("Effector plugin restart failed", "error", err, "retry_in", sp.delay)
	}
}

// Client returns the plugin's client while it is ready. A process that has exited is not
// ready, even before the watcher's next check: the watcher is woken to restart it.
func (s *Supervisor) Client(name string) (Plugin, error) {
	sp := s.get(name)
	if sp == nil {
		return nil, ErrPluginUnavailable
	}
	sp.mu.RLock()
	client, proc, ready := sp.client, sp.proc, sp.ready
	sp.mu.RUnlock()
	if !ready || client == nil || proc == nil {
		return nil, ErrPluginUnavailable
	}
	if proc.Exited() {
		sp.wakeWatcher()
		return nil, ErrPluginUnavailable
	}
	return client, nil
}

// Gone reports whether a call on client failed because the plugin process is gone rather
// than answering. Any error from a client that has been stopped or replaced since the call
// started is (a killed process's connection fails with Canceled, "the client connection is
// closing", not only Unavailable). For the current client, only gRPC Unavailable from a
// process that has exited or doesn't answer a ping is; the watcher is woken to restart it.
// Any other error, or Unavailable from a process that still answers pings, is the plugin's
// answer.
func (s *Supervisor) Gone(name string, client Plugin, err error) bool {
	if err == nil {
		return false
	}
	sp := s.get(name)
	if sp == nil {
		return true // stopped
	}
	sp.mu.RLock()
	current, proc := sp.client, sp.proc
	sp.mu.RUnlock()
	if current != client || proc == nil {
		return true // restarted or stopped since the call started
	}
	if status.Code(err) != codes.Unavailable {
		return false
	}
	if !proc.Exited() && s.ping(proc) == nil {
		return false
	}
	sp.wakeWatcher()
	return true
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

// Stop stops supervising the plugin, kills it and forgets it.
func (s *Supervisor) Stop(name string) {
	s.mu.Lock()
	sp := s.plugins[name]
	delete(s.plugins, name)
	s.mu.Unlock()
	if sp == nil {
		return
	}
	close(sp.stop)
	<-sp.done
	sp.mu.Lock()
	sp.ready = false
	proc := sp.proc
	sp.client, sp.proc = nil, nil
	sp.mu.Unlock()
	if proc != nil {
		proc.Kill()
	}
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
