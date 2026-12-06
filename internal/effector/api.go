package effector

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/compliance-framework/api/pkg/effector/targets"
	"github.com/compliance-framework/api/sdk"
	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
)

// API is the part of the sdk's effector client the runtime uses (sdk.Client.Effector
// implements it).
type API interface {
	Register(ctx context.Context, instanceID uuid.UUID, reg sdktypes.EffectorRegistration) (*sdktypes.EffectorRegistrationResult, error)
	ListAllEffects(ctx context.Context, plugin, state string) ([]sdktypes.Effect, error)
	ReportStatus(ctx context.Context, effectID string, report sdktypes.EffectStatusReport) error
}

// RawEffectLister is implemented by API clients that can return the effects list as raw
// effect objects. Fetch prefers it, so fetched effect documents are exactly what the API
// sent (as webhook deliveries are), without a round trip through sdktypes.Effect that would
// drop fields this agent's SDK doesn't know.
type RawEffectLister interface {
	ListAllEffectsRaw(ctx context.Context, plugin, state string) ([]json.RawMessage, error)
}

// APIFunc returns the current API client (the agent rebuilds it when the api block
// changes), or nil when none is configured.
type APIFunc func() API

// Timeouts and backoff for API calls. A fetch's pages each get fetchPageTimeout (sdkAPI),
// so a slow fetch that keeps progressing completes; fetchTimeout only stops one that pages
// on and on.
const (
	apiCallTimeout       = 30 * time.Second
	fetchPageTimeout     = 2 * time.Minute
	fetchTimeout         = time.Hour
	defaultBootstrapBase = time.Second
	defaultBootstrapMax  = 5 * time.Minute
)

// apiState is the runtime's API-facing state.
type apiState struct {
	revision atomic.Int64
	stale    atomic.Bool
	agentID  atomic.Pointer[string] // the agent's ID (Runtime.AgentID)
}

func (r *Runtime) api() API {
	if r.opts.API == nil {
		return nil
	}
	return r.opts.API()
}

// apiReporter forwards results to PUT /api/agent/effects/{id}/status.
type apiReporter struct {
	r *Runtime
}

// Report sends one result once; the runtime's outbox retries failures. A 409 (the API has a
// higher generation) and a 404 (the effect is gone) yield ErrStaleReport; a 400, 422 or any
// other 4xx the same report can never get past yields ErrReportRejected. 401 and 403 (an
// invalid or expired token, an inactive agent, a revoked or expired key) and 429 are
// transient: once the agent's credentials work again the API takes the report.
func (rep apiReporter) Report(ctx context.Context, effectID string, generation int64, res *proto.Result, observedAt time.Time) error {
	client := rep.r.api()
	if client == nil {
		return errors.New("no API client")
	}
	cctx, cancel := context.WithTimeout(ctx, apiCallTimeout)
	defer cancel()
	err := client.ReportStatus(cctx, effectID, StatusReport(generation, res, observedAt))
	switch {
	case err == nil:
		rep.r.Contacted()
		return nil
	case errors.Is(err, sdk.ErrEffectGenerationConflict), errors.Is(err, sdk.ErrEffectNotFound):
		rep.r.Contacted()
		return fmt.Errorf("%w: %w", ErrStaleReport, err)
	}
	var apiErr *sdk.APIStatusError
	if errors.As(err, &apiErr) && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 && !transientReportStatus(apiErr.StatusCode) {
		rep.r.Contacted()
		return fmt.Errorf("%w: %w", ErrReportRejected, err)
	}
	return err
}

// transientReportStatus reports whether a 4xx answer to a status report is retried: the
// report itself is fine, the agent's credentials (401, 403) or rate (429) are not.
func transientReportStatus(code int) bool {
	return code == http.StatusUnauthorized || code == http.StatusForbidden || code == http.StatusTooManyRequests
}

// StatusReport converts a plugin Result into the status route's body. Empty links keep the
// stored links; refs are passed through (a null value removes a key).
func StatusReport(generation int64, res *proto.Result, observedAt time.Time) sdktypes.EffectStatusReport {
	report := sdktypes.EffectStatusReport{
		Generation: generation,
		Status:     res.GetStatus(),
		Message:    res.GetMessage(),
		ObservedAt: observedAt,
	}
	for _, l := range res.GetLinks() {
		report.Links = append(report.Links, sdktypes.EffectLink{Rel: l.GetRel(), Href: l.GetHref(), Title: l.GetTitle()})
	}
	if res.GetRefs() != nil {
		report.Refs = res.GetRefs().AsMap()
	}
	return report
}

// Registration builds the registration body from the config and the plugins' manifests.
// Action config is never sent. After Deregister it has no plugins and no actions.
func (r *Runtime) Registration() sdktypes.EffectorRegistration {
	cfg := r.cfg.Load()
	reg := sdktypes.EffectorRegistration{Plugins: []sdktypes.EffectorPlugin{}, Actions: []sdktypes.EffectorAction{}}
	if cfg == nil {
		return reg
	}
	reg.Version, reg.BaseURL = cfg.Version, cfg.PublicURL
	if r.deregistering.Load() {
		return reg
	}
	for _, name := range sortedKeys(cfg.Plugins) {
		spec := cfg.Plugins[name]
		if rt := r.plugin(name); rt != nil {
			spec = rt.spec.Load()
		}
		manifest := r.sup.Manifest(name)
		reg.Plugins = append(reg.Plugins, sdktypes.EffectorPlugin{Name: name, Version: manifest.GetVersion(), Digest: spec.Digest})
		for _, a := range sortedActions(spec.Actions) {
			ra := registrationAction(a, CapabilityFor(manifest, a.Effect))
			ra.Params = registrationParams(a, paramsSchema(manifest, a.Effect))
			reg.Actions = append(reg.Actions, ra)
		}
	}
	return reg
}

func registrationAction(a *ActionSpec, c *proto.Capability) sdktypes.EffectorAction {
	out := sdktypes.EffectorAction{
		Name:               a.Name,
		Description:        a.Description,
		Plugin:             a.Plugin,
		Effect:             a.Effect,
		RuleKinds:          slices.Clone(a.RuleKinds),
		Targets:            sdktypes.EffectorActionTargets{Include: nonNil(a.Include), Exclude: nonNil(a.Exclude)},
		TargetSchemes:      []sdktypes.EffectorTargetScheme{},
		OnClear:            firstNonEmpty(a.OnClear, c.GetDefaultOnClear(), agentconfig.OnClearNone),
		PublishTargets:     a.PublishTargets,
		SupportsExceptions: c.GetSupportsExceptions(),
		Observations:       []sdktypes.EffectorObservationType{},
	}
	if len(out.RuleKinds) == 0 {
		out.RuleKinds = nonNil(c.GetRuleKinds())
	}
	for _, ts := range c.GetTargetSchemes() {
		out.TargetSchemes = append(out.TargetSchemes, sdktypes.EffectorTargetScheme{
			Name: ts.GetName(), ValuePattern: ts.GetValuePattern(), Description: ts.GetDescription(), Example: ts.GetExample(),
		})
	}
	for _, o := range c.GetObservations() {
		out.Observations = append(out.Observations, sdktypes.EffectorObservationType{Type: o.GetType(), Kind: o.GetKind()})
	}
	return out
}

// checkRegistrationAction refuses what the API's registration validation answers 422 for in
// action a's registration, with the API's own validators: no rule kind or an unknown one, an
// on-clear outside revert, resolve and none, an invalid target scheme name, or a
// value_pattern that doesn't compile. The agent would otherwise retry the registration
// forever and never be ready.
func checkRegistrationAction(a *ActionSpec, c *proto.Capability) []error {
	ra := registrationAction(a, c)
	var errs []error
	if len(ra.RuleKinds) == 0 {
		errs = append(errs, fmt.Errorf("action %s: effect %q declares no rule kinds", a.Name, a.Effect))
	}
	for _, k := range ra.RuleKinds {
		if !slices.Contains(agentconfig.RuleKinds, k) {
			errs = append(errs, fmt.Errorf("action %s: unknown rule kind %q (one of %s)", a.Name, k, strings.Join(agentconfig.RuleKinds, ", ")))
		}
	}
	if !slices.Contains(agentconfig.OnClearValues, ra.OnClear) {
		errs = append(errs, fmt.Errorf("action %s: on-clear %q must be one of %s", a.Name, ra.OnClear, strings.Join(agentconfig.OnClearValues, ", ")))
	}
	for i, ts := range ra.TargetSchemes {
		if !targets.ValidScheme(ts.Name) {
			errs = append(errs, fmt.Errorf("action %s: target-schemes[%d].name: invalid scheme %q", a.Name, i, ts.Name))
		}
		if ts.ValuePattern == "" {
			continue
		}
		if _, err := targets.CompileValuePattern(ts.ValuePattern); err != nil {
			errs = append(errs, fmt.Errorf("action %s: target-schemes[%d].value-pattern: %w", a.Name, i, err))
		}
	}
	return errs
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return slices.Clone(s)
}

// Deregister registers the instance with no actions, under the same instance ID and base
// URL, and waits within ctx until the API has accepted it. It is for a configuration change
// that removes the last effector plugin, before Shutdown: the API deletes the actions and
// stops delivering to a listener that is about to close, instead of retrying each delivery
// for a day. It goes through the registration worker, so an older body can't land after it,
// and every registration after it is empty too, until the runtime starts again. An agent
// that stops (SIGINT, SIGTERM) doesn't deregister: the API retries its deliveries until it
// is back.
func (r *Runtime) Deregister(ctx context.Context) error {
	if !r.Running() {
		return nil
	}
	r.deregistering.Store(true)
	if !r.waitRegistered(ctx, r.requestRegistration(nil)) {
		return fmt.Errorf("the registration without actions wasn't accepted: %w", ctx.Err())
	}
	return nil
}

// Revision is the registration revision the API last returned (0 before the first).
func (r *Runtime) Revision() int64 { return r.apiState.revision.Load() }

// Register registers the instance's actions once and installs the delivery keys.
func (r *Runtime) Register(ctx context.Context) error {
	client := r.api()
	if client == nil {
		return errors.New("no API client")
	}
	cctx, cancel := context.WithTimeout(ctx, apiCallTimeout)
	defer cancel()
	var agent agentIDCapture
	res, err := client.Register(withAgentIDCapture(cctx, &agent), r.opts.InstanceID, r.Registration())
	if err != nil {
		return err
	}
	r.Contacted()
	r.apiState.revision.Store(res.Revision)
	// The agent's ID before the keys, so a delivery the keys verify can be checked for its
	// recipient (recipient.go).
	switch id := agent.get(); {
	case id != "":
		if prev := r.AgentID(); prev != "" && prev != id {
			r.logger.Warn("The agent's credentials now name another agent", "agent_id", id, "previous", prev)
		}
		r.setAgentID(id)
	case r.AgentID() == "":
		r.logger.Error("The registration's token names no agent_id: deliveries are answered 503 until a registration's does")
	}
	if err := r.verifier.SetKeys(res.DeliveryKeys); err != nil {
		r.logger.Warn("Some delivery keys were not usable", "error", err)
	}
	r.logger.Info("Registered effector actions", "revision", res.Revision, "delivery_keys", len(res.DeliveryKeys), "agent_id", r.AgentID())
	return nil
}

// retry runs fn with exponential backoff until it succeeds (true) or ctx is done.
func (r *Runtime) retry(ctx context.Context, what string, fn func(context.Context) error) bool {
	base, max := r.opts.BootstrapRetryBase, r.opts.BootstrapRetryMax
	if base <= 0 {
		base = defaultBootstrapBase
	}
	if max <= 0 {
		max = defaultBootstrapMax
	}
	delay := base
	for {
		err := fn(ctx)
		if err == nil {
			return true
		}
		r.logger.Error("Effector "+what+" failed; retrying", "error", err, "retry_in", delay)
		select {
		case <-ctx.Done():
			return false
		case <-time.After(delay):
		}
		delay = min(delay*2, max)
	}
}

// Fetch replaces the in-memory effects with every effect the API holds for the agent and
// returns the fetched entries. The runtime fetches at startup only: from then on the API
// delivers every change, retries a failed delivery and records one it gives up on.
func (r *Runtime) Fetch(ctx context.Context) ([]*Entry, error) {
	client := r.api()
	if client == nil {
		return nil, errors.New("no API client")
	}
	mark := r.store.Mark()
	cctx, cancel := context.WithTimeout(ctx, cmp.Or(r.opts.FetchTimeoutOverride, fetchTimeout))
	defer cancel()
	entries, err := listEntries(cctx, client)
	if err != nil {
		return nil, err
	}
	r.Contacted()
	r.store.Replace(entries, mark)
	r.logger.Info("Fetched effects", "count", len(entries))
	return entries, nil
}

// listEntries fetches every effect as entries, from the raw documents when the client can
// return them.
func listEntries(ctx context.Context, client API) ([]*Entry, error) {
	if raw, ok := client.(RawEffectLister); ok {
		docs, err := raw.ListAllEffectsRaw(ctx, "", "")
		if err != nil {
			return nil, err
		}
		entries := make([]*Entry, 0, len(docs))
		for i, doc := range docs {
			entry, err := ParseEntry(doc)
			if err != nil {
				return nil, fmt.Errorf("effect %d of the list: %w", i, err)
			}
			entries = append(entries, entry)
		}
		return entries, nil
	}
	effects, err := client.ListAllEffects(ctx, "", "")
	if err != nil {
		return nil, err
	}
	entries := make([]*Entry, 0, len(effects))
	for _, e := range effects {
		entry, err := EntryFromEffect(e)
		if err != nil {
			return nil, fmt.Errorf("effect %s: %w", e.ID, err)
		}
		entries = append(entries, entry)
	}
	return entries, nil
}

// enqueueBehind queues Apply or Clear for the entries the API has no status for at their
// current generation.
func (r *Runtime) enqueueBehind(entries []*Entry) {
	for _, e := range entries {
		if !e.Behind() || r.store.Generation(e.ID()) != e.Generation() {
			continue
		}
		if _, rt, ok := r.pluginOf(e.Action()); ok {
			rt.q.Enqueue(Task{EffectID: e.ID(), Generation: e.Generation()})
		}
	}
}

// enqueueOwed queues Apply or Clear, as their state says, for the held entries of a plugin
// the plugin owes a call (Entry.owed) and whose target the current configuration allows:
// after a configuration change, the effects it makes actionable (a target allowed since a
// 403, an action moved to the plugin, a plugin added again after 410s). Effects with a call
// queued, running or waiting for a retry are left alone.
func (r *Runtime) enqueueOwed(plugin string, rt *pluginRT) {
	for _, e := range r.entriesFor(r.registry.Load(), plugin) {
		if e.owed() {
			t := Task{EffectID: e.ID(), Generation: e.Generation()}
			rt.q.EnqueueOwed(t, r.stillOwed(t))
		}
	}
}

// stillOwed reports, when called, whether the held effect is still at t's generation and
// owed a call (Entry.owed), for queue.EnqueueOwed to check under its lock: a call for it
// may have finished since the caller looked.
func (r *Runtime) stillOwed(t Task) func() bool {
	return func() bool {
		e, ok := r.store.Get(t.EffectID)
		return ok && e.Generation() == t.Generation && e.owed()
	}
}

// startupSync registers (through the registration worker, which retries) and fetches every
// effect (retrying), then queues what's behind (startup steps 2-4).
func (r *Runtime) startupSync(ctx context.Context) bool {
	if r.api() == nil {
		r.fetched.Store(true)
		return ctx.Err() == nil
	}
	if !r.waitRegistered(ctx, r.requestRegistration(nil)) {
		return false
	}
	var fetched []*Entry
	if !r.retry(ctx, "effects fetch", func(ctx context.Context) error {
		var err error
		fetched, err = r.Fetch(ctx)
		return err
	}) {
		return false
	}
	r.fetched.Store(true)
	r.enqueueBehind(fetched)
	return true
}

// HeartbeatBlock is the heartbeat's effector block, or nil when the runtime isn't running or
// hasn't finished its startup fetch yet: the API takes a heartbeat with the block as the
// instance's effector being up.
func (r *Runtime) HeartbeatBlock() *sdktypes.EffectorHeartbeat {
	if !r.Running() || !r.fetched.Load() {
		return nil
	}
	return &sdktypes.EffectorHeartbeat{RegistrationRevision: r.Revision()}
}

// HandleHeartbeat processes a heartbeat response: its delivery keys replace the
// verifier's. The API never asks for a fetch: the runtime fetches its effects at startup
// only.
func (r *Runtime) HandleHeartbeat(resp *sdktypes.HeartbeatResponse) {
	r.Contacted()
	if resp == nil || resp.Effector == nil {
		return
	}
	if err := r.verifier.SetKeys(resp.Effector.DeliveryKeys); err != nil {
		r.logger.Warn("Some delivery keys were not usable", "error", err)
	}
}
