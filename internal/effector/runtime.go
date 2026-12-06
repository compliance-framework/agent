package effector

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/google/uuid"
	"github.com/hashicorp/go-hclog"
)

// Reporter sends a result for one generation of an effect to the API. observedAt is when
// the plugin saw the status (its call returned, or it reported through the helper), the
// same on every attempt.
type Reporter interface {
	Report(ctx context.Context, effectID string, generation int64, result *proto.Result, observedAt time.Time) error
}

// ErrStaleReport is returned (wrapped) by a Reporter when the API already has a status for a
// higher generation, or no longer has the effect; the runtime drops the report.
var ErrStaleReport = errors.New("effector: status report for an older generation")

// Options configure a Runtime.
type Options struct {
	Logger   hclog.Logger
	Launcher Launcher
	// Reporter receives every Result (nil: the API's status route when API is set, else
	// results are only logged).
	Reporter Reporter

	// API returns the API client (nil: run without the API: no registration, fetch,
	// status reports or staleness).
	API APIFunc
	// InstanceID is the agent instance registering its actions.
	InstanceID uuid.UUID

	// Test seams (zero: defaults).
	RetryBase, RetryMax  time.Duration
	ReportRetryBase      time.Duration
	ReportRetryMax       time.Duration
	DrainTimeoutOverride time.Duration
	// ReconcileTimeoutOverride replaces every plugin's reconcile_timeout.
	ReconcileTimeoutOverride time.Duration
	DisableReconcileTimers   bool
	RestartBase, RestartMax  time.Duration
	CheckInterval            time.Duration
	PingTimeout              time.Duration
	BootstrapRetryBase       time.Duration
	BootstrapRetryMax        time.Duration
	StalenessCheckInterval   time.Duration
	// SkipListenerForTests runs without the HTTP listener.
	SkipListenerForTests bool
	// MaxMessageBytesOverride replaces the gRPC message cap (effector.MaxMessageBytes) the
	// runtime checks a Reconcile request and a ListEffects answer against.
	MaxMessageBytesOverride int
	// FetchTimeoutOverride replaces the deadline over a whole fetch of the effects list
	// (fetchTimeout; each page has its own, sdkAPI's).
	FetchTimeoutOverride time.Duration
}

// pluginRT is the runtime state of one plugin: its spec, call queue and reconcile gate.
type pluginRT struct {
	spec        atomic.Pointer[PluginSpec]
	gate        *sync.RWMutex
	q           *queue
	changing    atomic.Bool // a config change is draining or restarting it
	stop        chan struct{}
	specChanged chan struct{} // signalled by setSpec, so the reconcile timer re-reads its interval

	// prevManifest is the manifest from before a config change's restart, while the new
	// process isn't up: deliveries are still checked against a value_pattern.
	prevManifest atomic.Pointer[proto.Manifest]
}

// setSpec replaces the plugin's spec and tells the reconcile timer.
func (rt *pluginRT) setSpec(spec *PluginSpec) {
	rt.spec.Store(spec)
	select {
	case rt.specChanged <- struct{}{}:
	default:
	}
}

// Runtime runs effector plugins: supervised processes, the listener, the in-memory effects
// and the API side (registration, effects fetch, heartbeat block).
type Runtime struct {
	opts     Options
	logger   hclog.Logger
	store    *Store
	sup      *Supervisor
	metrics  *Metrics
	verifier *Verifier
	receiver *Receiver

	ctx    context.Context
	cancel context.CancelFunc

	// mu serializes Apply and Shutdown. Background goroutines never take it (Shutdown
	// waits for them while holding it).
	mu       sync.Mutex
	cfg      atomic.Pointer[Config]
	registry atomic.Pointer[Registry]
	plugins  map[string]*pluginRT
	pmu      sync.RWMutex // guards plugins
	started  atomic.Bool
	apiState apiState

	reg         *registrar // the registration worker's requests
	ready       atomic.Bool
	fetched     atomic.Bool // the startup fetch finished (or there is no API)
	released    atomic.Bool // startup reached step 4: plugin queues are released
	closing     atomic.Bool
	outbox      atomic.Pointer[outbox]
	patterns    sync.Map     // value_pattern -> *targets.ValuePattern (nil when it doesn't compile)
	lastContact atomic.Int64 // unix nanoseconds of the last successful API call

	// bg counts background goroutines; Shutdown waits for them. Start them with
	// goBackground: bgMu makes its "not closing, then bg.Add" atomic with Shutdown setting
	// closing before bg.Wait, so no Add can race the Wait. It is not mu, which Shutdown
	// holds while it waits.
	bgMu sync.Mutex
	bg   sync.WaitGroup

	// deregistering makes every registration empty (Deregister), until the next start.
	deregistering atomic.Bool
}

var _ Deliveries = (*Runtime)(nil)

// New returns a Runtime. Call Apply to start it.
func New(opts Options) *Runtime {
	if opts.Logger == nil {
		opts.Logger = hclog.NewNullLogger()
	}
	if opts.Launcher == nil {
		opts.Launcher = GoPluginLauncher{}
	}
	r := &Runtime{
		opts:     opts,
		logger:   opts.Logger,
		store:    NewStore(),
		plugins:  map[string]*pluginRT{},
		verifier: &Verifier{},
		reg:      newRegistrar(),
	}
	if opts.Reporter == nil && opts.API != nil {
		r.opts.Reporter = apiReporter{r: r}
	}
	r.metrics = NewMetrics(r.LastContact, r.heldCounts)
	r.sup = &Supervisor{
		Launcher:      opts.Launcher,
		Logger:        opts.Logger,
		Helper:        r.helperFor,
		OnRestart:     r.onRestart,
		Metrics:       r.metrics,
		RestartBase:   opts.RestartBase,
		RestartMax:    opts.RestartMax,
		CheckInterval: opts.CheckInterval,
		PingTimeout:   opts.PingTimeout,
	}
	r.registry.Store(NewRegistry(nil))
	return r
}

// Store returns the in-memory effects.
func (r *Runtime) Store() *Store { return r.store }

// Verifier returns the delivery signature verifier.
func (r *Runtime) Verifier() *Verifier { return r.verifier }

// ListenAddr returns the listener's bound address, or "".
func (r *Runtime) ListenAddr() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.receiver == nil || r.receiver.Addr() == nil {
		return ""
	}
	return r.receiver.Addr().String()
}

// Handler returns the listener's HTTP handler (for tests and embedding).
func (r *Runtime) Handler() http.Handler {
	return (&Receiver{Deliveries: r, Verifier: r.verifier, Metrics: r.metrics, Logger: r.logger}).Handler()
}

// Metrics returns the runtime's metrics.
func (r *Runtime) Metrics() *Metrics { return r.metrics }

// Ready reports whether startup completed (plugins configured, first fetch processed).
func (r *Runtime) Ready() bool { return r.ready.Load() && !r.closing.Load() }

// LastContact is the time of the last successful API call (zero before the first).
func (r *Runtime) LastContact() time.Time {
	n := r.lastContact.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// Contacted records a successful API call.
func (r *Runtime) Contacted() { r.lastContact.Store(time.Now().UnixNano()) }

// Running reports whether the runtime has been started and not shut down.
func (r *Runtime) Running() bool { return r.started.Load() }

func (r *Runtime) plugin(name string) *pluginRT {
	r.pmu.RLock()
	defer r.pmu.RUnlock()
	return r.plugins[name]
}

// Apply starts the runtime with cfg, or applies a changed configuration to a running one.
// An error at start leaves nothing running. A plugin whose Configure fails at start without
// refusing the configuration isn't one: it is retried with backoff while the others run
// (startPlugin, Supervisor.StartOrRetry).
func (r *Runtime) Apply(ctx context.Context, cfg *Config) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.started.Load() {
		return r.update(ctx, cfg)
	}
	r.ctx, r.cancel = context.WithCancel(context.Background())
	r.ready.Store(false) // not ready until this run's startup completes
	r.deregistering.Store(false)
	r.setClosing(false)
	r.fetched.Store(false)
	r.released.Store(false)
	r.outbox.Store(newOutbox(r, r.ctx))
	for _, name := range sortedKeys(cfg.Plugins) {
		if err := r.startPlugin(ctx, cfg.Plugins[name], true); err != nil {
			r.stopAllLocked(ctx)
			r.cancel()
			return err
		}
	}
	r.cfg.Store(cfg)
	r.registry.Store(NewRegistry(cfg))
	if err := r.startServices(cfg); err != nil {
		r.stopAllLocked(ctx)
		r.cancel()
		return err
	}
	r.started.Store(true)
	r.goBackground(func() { r.registrationWorker(r.ctx) })
	r.goBackground(func() { r.bootstrap(r.ctx) })
	return nil
}

// goBackground runs fn in a goroutine Shutdown waits for, unless the runtime is closing
// (false: fn doesn't run).
func (r *Runtime) goBackground(fn func()) bool {
	r.bgMu.Lock()
	defer r.bgMu.Unlock()
	if r.closing.Load() {
		return false
	}
	r.bg.Add(1)
	go func() {
		defer r.bg.Done()
		defer recoverPanic(r.logger, "background work", nil)
		fn()
	}()
	return true
}

// setClosing sets closing under bgMu (see goBackground).
func (r *Runtime) setClosing(closing bool) {
	r.bgMu.Lock()
	r.closing.Store(closing)
	r.bgMu.Unlock()
}

// startPlugin starts spec's process and its queue. The queue is held until startup's step
// 4 (bootstrap releases every queue), so a plugin a configuration change adds during
// startup doesn't start calls before it either.
//
// At startup, a Configure error that isn't a refusal doesn't fail it (Supervisor.StartOrRetry):
// the plugin is registered with its actions, from its manifest, but not configured; its
// deliveries get 503 (plugin-unavailable), its fetched effects stay held and its calls are
// dropped, and the supervisor's restart replays them and reconciles once it is up. Readiness
// doesn't wait for it. A configuration change keeps failing on any error (Supervisor.Start):
// the agent falls back to the previous configuration.
func (r *Runtime) startPlugin(ctx context.Context, spec *PluginSpec, atStartup bool) error {
	rt := &pluginRT{gate: &sync.RWMutex{}, stop: make(chan struct{}), specChanged: make(chan struct{}, 1)}
	rt.spec.Store(spec)
	rt.q = newQueue(r.ctx, spec.MaxConcurrency, r.execFor(spec.Name), rt.gate)
	if r.opts.RetryBase > 0 {
		rt.q.retryBase = r.opts.RetryBase
	}
	if r.opts.RetryMax > 0 {
		rt.q.retryMax = r.opts.RetryMax
	}
	rt.q.exclusive = r.suspect
	rt.q.Hold()
	r.pmu.Lock()
	r.plugins[spec.Name] = rt
	r.pmu.Unlock()
	if r.released.Load() {
		rt.q.Release() // startup is past step 4 (released is set before bootstrap releases)
	}
	var err error
	if atStartup {
		var retrying error
		retrying, err = r.sup.StartOrRetry(ctx, spec)
		if retrying != nil {
			r.logger.Warn("Effector plugin could not be configured; retrying it with backoff (its deliveries are answered 503 until it is up)",
				"plugin", spec.Name, "error", retrying)
		}
	} else {
		err = r.sup.Start(ctx, spec)
	}
	if err != nil {
		r.pmu.Lock()
		delete(r.plugins, spec.Name)
		r.pmu.Unlock()
		rt.q.Stop()
		return err
	}
	if !r.opts.DisableReconcileTimers {
		// Tracked, so Shutdown waits for it, and on this run's ctx: the next Apply replaces
		// r.ctx. It stops when the plugin is removed (rt.stop) or the runtime shuts down.
		ctx := r.ctx
		r.goBackground(func() { r.reconcileTimer(ctx, spec.Name, rt) })
	}
	return nil
}

// stopPlugin drains (up to its apply timeout) and stops a plugin.
func (r *Runtime) stopPlugin(ctx context.Context, name string) {
	rt := r.plugin(name)
	if rt == nil {
		return
	}
	close(rt.stop)
	rt.q.Pause()
	dctx, cancel := context.WithTimeout(ctx, r.drainTimeout(rt.spec.Load()))
	drained := rt.q.Drain(dctx)
	locked := lockGate(dctx, rt.gate) // a Reconcile in flight finishes too
	if !drained || !locked {
		r.logger.Warn("Timed out waiting for effector plugin calls to finish", "plugin", name)
	}
	cancel()
	rt.q.Stop()
	r.sup.Stop(name)
	r.pmu.Lock()
	delete(r.plugins, name)
	r.pmu.Unlock()
	if locked {
		rt.gate.Unlock()
	}
}

// lockGate takes a plugin's gate for writing, waiting within ctx for what holds it: a
// Reconcile in flight (Reconcile takes it for writing), or calls (for reading; a drained
// queue has none). It reports whether it took it.
func lockGate(ctx context.Context, gate *sync.RWMutex) bool {
	for !gate.TryLock() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(5 * time.Millisecond):
		}
	}
	return true
}

func (r *Runtime) drainTimeout(spec *PluginSpec) time.Duration {
	if r.opts.DrainTimeoutOverride > 0 {
		return r.opts.DrainTimeoutOverride
	}
	if spec == nil {
		return DefaultConfigureTimeout
	}
	return spec.ApplyTimeout
}

// stopAllLocked stops every plugin, in parallel.
func (r *Runtime) stopAllLocked(ctx context.Context) {
	r.pmu.RLock()
	names := slices.Sorted(maps.Keys(r.plugins))
	r.pmu.RUnlock()
	var wg sync.WaitGroup
	for _, name := range names {
		wg.Go(func() { r.stopPlugin(ctx, name) })
	}
	wg.Wait()
}

// StopAccepting is the first step of a shutdown, for a caller that drains other work before
// or alongside Shutdown: from now on deliveries get 503, /readyz fails and no new
// background work starts (replays, reconciles). Calls already queued or in flight
// are left to Shutdown. It doesn't wait for a configuration change in progress.
func (r *Runtime) StopAccepting() {
	r.setClosing(true)
	r.ready.Store(false)
}

// Shutdown stops accepting deliveries (503, /readyz fails), lets in-flight calls finish up
// to their timeout, sends their status reports (up to reportSettleTimeout, within ctx),
// then stops the plugins and the listener.
func (r *Runtime) Shutdown(ctx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.started.Load() {
		return
	}
	r.setClosing(true)
	r.ready.Store(false)
	r.stopAllLocked(ctx)
	// The outbox sends on r.ctx: the drained calls' reports go out before it is cancelled.
	r.settleReports(ctx)
	r.stopServices(ctx)
	r.cancel()
	if o := r.outbox.Load(); o != nil {
		o.close()
	}
	r.bg.Wait()
	r.started.Store(false)
	r.cfg.Store(nil)
	r.registry.Store(NewRegistry(nil))
}

// bootstrap runs the startup steps after the plugins are up: register and fetch every
// effect when an API is configured, apply or clear what's behind, reconcile every plugin
// (concurrently), then report ready.
func (r *Runtime) bootstrap(ctx context.Context) {
	if !r.startupSync(ctx) {
		return
	}
	// Step 4: release every queue held since its plugin started. A configuration change in
	// progress keeps its own pause: it resumes the queue once the plugin is back.
	r.released.Store(true)
	r.forEachPlugin(func(_ string, rt *pluginRT) { rt.q.Release() })
	r.waitIdle(ctx)
	// Step 5: reconcile every plugin, concurrently, so one slow or hung plugin's Reconcile
	// (each is bounded by its own reconcile_timeout) doesn't hold up the others'. Ready waits
	// for all of them.
	var wg sync.WaitGroup
	r.forEachPlugin(func(name string, _ *pluginRT) {
		wg.Go(func() {
			defer recoverPanic(r.logger, "startup reconcile", nil)
			r.Reconcile(ctx, name, true)
		})
	})
	wg.Wait()
	if !r.setReady(ctx) {
		return
	}
	r.logger.Info("Effector runtime ready")
}

// setReady marks the runtime ready unless ctx (the run's) is done or the runtime is
// closing. It checks closing under bgMu, as setClosing sets it: a Shutdown or StopAccepting
// that has begun clears ready after this, or makes this a no-op, so a startup finishing
// during a shutdown can't leave ready set for the next run.
func (r *Runtime) setReady(ctx context.Context) bool {
	r.bgMu.Lock()
	defer r.bgMu.Unlock()
	if ctx.Err() != nil || r.closing.Load() {
		return false
	}
	r.ready.Store(true)
	return true
}

// waitIdle waits until every plugin's queue has nothing queued or in flight, then (for a
// bounded time) until their status reports are sent.
func (r *Runtime) waitIdle(ctx context.Context) {
	r.forEachPlugin(func(_ string, rt *pluginRT) { rt.q.WaitIdle(ctx) })
	r.settleReports(ctx)
}

// settleReports waits, up to reportSettleTimeout, for queued status reports to be sent and
// merged, so a following Reconcile sees the refs they carry.
func (r *Runtime) settleReports(ctx context.Context) {
	o := r.outbox.Load()
	if o == nil {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, reportSettleTimeout)
	defer cancel()
	o.waitIdle(sctx)
}

func (r *Runtime) forEachPlugin(fn func(name string, rt *pluginRT)) {
	r.pmu.RLock()
	names := slices.Sorted(maps.Keys(r.plugins))
	r.pmu.RUnlock()
	for _, name := range names {
		if rt := r.plugin(name); rt != nil {
			fn(name, rt)
		}
	}
}

// pluginOf returns the action and the plugin that owns it, via the registry.
func (r *Runtime) pluginOf(action string) (*ActionSpec, *pluginRT, bool) {
	a, ok := r.registry.Load().Action(action)
	if !ok {
		return nil, nil, false
	}
	rt := r.plugin(a.Plugin)
	return a, rt, rt != nil
}

// Accept checks a delivered effect against the registry (410), the action's targets (403),
// the plugin's availability (503) and the held generation (409), then stores and queues it
// (202). A duplicate of the held generation is answered 202 without queuing. A 410 or 403
// is held without queuing (holdRefused).
func (r *Runtime) Accept(e *Entry) DeliveryOutcome {
	if r.closing.Load() {
		return DeliveryOutcome{http.StatusServiceUnavailable, "shutting-down"}
	}
	a, rt, ok := r.pluginOf(e.Action())
	if !ok {
		r.holdRefused(e)
		return DeliveryOutcome{http.StatusGone, "unknown-action"}
	}
	manifest := r.manifestOf(a.Plugin, rt)
	if reason := r.checkTargetWith(a, e, manifest); reason != "" {
		r.holdRefused(e)
		return DeliveryOutcome{http.StatusForbidden, reason}
	}
	if manifest == nil {
		// Never described: the target's value can't be checked. The API retries.
		return DeliveryOutcome{http.StatusServiceUnavailable, "plugin-unavailable"}
	}
	if !rt.changing.Load() && !r.sup.Ready(a.Plugin) {
		return DeliveryOutcome{http.StatusServiceUnavailable, "plugin-unavailable"}
	}
	switch r.store.Offer(e) {
	case OfferStale:
		return DeliveryOutcome{http.StatusConflict, "older-generation"}
	case OfferDuplicate:
		return DeliveryOutcome{Status: http.StatusAccepted}
	}
	rt.q.Enqueue(Task{EffectID: e.ID(), Generation: e.Generation()})
	return DeliveryOutcome{Status: http.StatusAccepted}
}

// holdRefused stores a refused delivery without queuing it, as the startup fetch holds a
// refused effect: the API keeps holding it, and a configuration change that makes it
// actionable (its target allowed, its action back) applies it (enqueueOwed). Until then
// nothing calls the plugin for it: execFor and entriesFor refuse it too.
func (r *Runtime) holdRefused(e *Entry) {
	r.store.Offer(e)
}

// Reasons checkTarget refuses an effect for (403 to a delivery).
const (
	reasonTargetMismatch     = "target-mismatch"
	reasonTargetNotAllowed   = "target-not-allowed"
	reasonTargetValueInvalid = "target-value-invalid"
	reasonEffectMismatch     = "effect-mismatch"
	reasonRuleKindNotAllowed = "rule-kind-not-allowed"
)

// refusedMessage is the failed status message for an effect checkTarget refuses.
func refusedMessage(reason string) string {
	if reason == reasonEffectMismatch || reason == reasonRuleKindNotAllowed {
		return "effect refused by the agent: " + reason
	}
	return "target refused by the agent: " + reason
}

// checkTarget returns why e is refused for action a under the current config and manifest,
// or "" when it is allowed. Its action.effect must be the action's effect, and its
// rule.kind one of the action's rule kinds (its rule_kinds, or what the plugin declares for
// the effect): the API's own classifier treats either as widening what the action does.
// Plugins act on target.scheme and target.value, so
// both must be empty or equal to the parsed identity; the identity must be in the action's
// targets, and its value must match its scheme's value_pattern. Every path that hands an
// effect to a plugin checks it, so a compromised or misconfigured API can't make the agent
// act outside what its operator wrote. A document with a top-level "effect" object (in any
// letter case) is a mismatch too: a plugin that unwraps it would act on a target nobody
// checked.
func (r *Runtime) checkTarget(a *ActionSpec, e *Entry) string {
	return r.checkTargetWith(a, e, r.manifestOf(a.Plugin, r.plugin(a.Plugin)))
}

// manifestOf returns the plugin's manifest or, while a configuration change restarts it
// (rt.prevManifest), the one it had before: the call is checked again against the new one
// when it runs. nil when the plugin has never been described.
func (r *Runtime) manifestOf(plugin string, rt *pluginRT) *proto.Manifest {
	if m := r.sup.Manifest(plugin); m != nil {
		return m
	}
	if rt != nil {
		return rt.prevManifest.Load()
	}
	return nil
}

// checkTargetWith is checkTarget against manifest. Without a manifest the target's value,
// and the rule kind of an action without rule_kinds, can't be checked and are allowed:
// callers that act on it (execFor) need the plugin up, and Accept answers 503 instead.
func (r *Runtime) checkTargetWith(a *ActionSpec, e *Entry, manifest *proto.Manifest) string {
	if e.wrapped || e.ambiguous {
		return reasonTargetMismatch
	}
	if e.Effect.Action.Effect != a.Effect {
		return reasonEffectMismatch
	}
	if kinds := ruleKinds(a, manifest); kinds != nil && !slices.Contains(kinds, e.Effect.Rule.Kind) {
		return reasonRuleKindNotAllowed
	}
	t := e.Effect.Target
	id, err := targets.ParseIdentity(t.Identity)
	if err != nil {
		return reasonTargetNotAllowed
	}
	if (t.Scheme != "" && t.Scheme != id.Scheme) || (t.Value != "" && t.Value != id.Value) {
		return reasonTargetMismatch
	}
	if !a.Allows(t.Identity) {
		return reasonTargetNotAllowed
	}
	if manifest != nil && !r.targetValueValid(manifest, a, id) {
		return reasonTargetValueInvalid
	}
	return ""
}

// ruleKinds is the action's effective rule kinds: its rule_kinds, or what the plugin
// declares for its effect in manifest (as registration sends them; empty, not nil, when it
// declares none). nil without either: unknown.
func ruleKinds(a *ActionSpec, manifest *proto.Manifest) []string {
	if len(a.RuleKinds) > 0 {
		return a.RuleKinds
	}
	if manifest == nil {
		return nil
	}
	if kinds := CapabilityFor(manifest, a.Effect).GetRuleKinds(); kinds != nil {
		return kinds
	}
	return []string{}
}

// targetValueValid checks the target's value against the value_pattern of its scheme in
// manifest, anchored as the API matches it. A scheme the capability doesn't declare, or a
// pattern that doesn't compile, rejects it.
func (r *Runtime) targetValueValid(manifest *proto.Manifest, a *ActionSpec, id targets.Identity) bool {
	for _, ts := range CapabilityFor(manifest, a.Effect).GetTargetSchemes() {
		if ts.GetName() != id.Scheme {
			continue
		}
		if ts.GetValuePattern() == "" {
			return true
		}
		vp := r.valuePattern(ts.GetValuePattern())
		return vp != nil && vp.MatchValue(id.Value)
	}
	return false
}

// valuePattern compiles (once) a scheme's value_pattern with the API's anchored grammar.
func (r *Runtime) valuePattern(expr string) *targets.ValuePattern {
	if v, ok := r.patterns.Load(expr); ok {
		return v.(*targets.ValuePattern)
	}
	vp, err := targets.CompileValuePattern(expr)
	if err != nil {
		vp = nil
	}
	r.patterns.Store(expr, vp)
	return vp
}

// String describes the runtime for logs.
func (r *Runtime) String() string {
	cfg := r.cfg.Load()
	if cfg == nil {
		return "effector runtime (stopped)"
	}
	return fmt.Sprintf("effector runtime (%d plugins)", len(cfg.Plugins))
}
