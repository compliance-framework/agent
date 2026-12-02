package effector

import (
	"context"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
)

// defaultStaleCheckEvery caps how often staleness is checked.
const defaultStaleCheckEvery = 30 * time.Second

// watchStaleness applies each action's on_stale once API contact has been missing for
// stale_after, and undoes fail-open when contact comes back.
func (r *Runtime) watchStaleness(ctx context.Context, staleAfter time.Duration) {
	every := r.opts.StalenessCheckInterval
	if every <= 0 {
		every = min(max(staleAfter/10, time.Second), defaultStaleCheckEvery)
	}
	started := time.Now()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		last := r.LastContact()
		if last.IsZero() {
			last = started
		}
		stale := time.Since(last) > staleAfter
		switch {
		case stale && r.apiState.stale.CompareAndSwap(false, true):
			r.logger.Warn("No successful API contact; applying on_stale", "last_contact", last, "stale_after", staleAfter)
			r.applyOnStale()
		case !stale && r.apiState.stale.CompareAndSwap(true, false):
			r.logger.Info("API contact restored; undoing on_stale")
			r.recoverFromStale(ctx)
		}
	}
}

// applyOnStale applies on_stale per action: keep changes nothing; fail-open clears the
// action's held state effects through their queues (see failOpenStep); fail-closed keeps
// blocks (blocking targets without an effect is not supported in phase 1).
func (r *Runtime) applyOnStale() {
	r.apiState.failedOpenMu.Lock()
	if r.apiState.failedOpen == nil {
		r.apiState.failedOpen = map[string]int64{}
	}
	r.apiState.failedOpenMu.Unlock()
	reg := r.registry.Load()
	for _, a := range reg.Actions() {
		switch a.OnStale {
		case agentconfig.OnStaleFailOpen:
			rt := r.plugin(a.Plugin)
			if rt == nil {
				continue
			}
			for _, e := range r.store.Filter(func(e *Entry) bool { return e.Action() == a.Name && failOpenApplies(a, e) }) {
				rt.q.Enqueue(Task{EffectID: e.ID(), Generation: e.Generation()})
			}
		case agentconfig.OnStaleFailClosed:
			r.logger.Warn("on_stale fail-closed: keeping effects as they are (blocking targets without an effect is not supported yet)", "action", a.Name)
		}
	}
}

// failOpenApplies reports whether on_stale: fail-open acts on e: a fail-open action's state
// effect whose call is Apply.
func failOpenApplies(a *ActionSpec, e *Entry) bool {
	return a.OnStale == agentconfig.OnStaleFailOpen && !e.IsEvent() && e.Method() == MethodApply
}

// failingOpen reports whether fail-open is in effect for e (from applyOnStale until
// recoverFromStale), so its Apply must not reach the plugin.
func (r *Runtime) failingOpen(a *ActionSpec, e *Entry) bool {
	if !failOpenApplies(a, e) {
		return false
	}
	r.apiState.failedOpenMu.Lock()
	defer r.apiState.failedOpenMu.Unlock()
	return r.apiState.failedOpen != nil
}

// failOpenStep runs in the effect's queue slot, so it never overlaps another call for the
// effect. While fail-open is in effect for e it returns failingOpen true and records e for
// recoverFromStale; clearNow is true the first time only (the call then clears the effect
// instead of applying it), so a retry, a redelivery or a replay while still stale doesn't
// undo the clear. Nothing is reported (the API is unreachable) or retried.
func (r *Runtime) failOpenStep(a *ActionSpec, e *Entry) (failingOpen, clearNow bool) {
	if !failOpenApplies(a, e) {
		return false, false
	}
	r.apiState.failedOpenMu.Lock()
	defer r.apiState.failedOpenMu.Unlock()
	if r.apiState.failedOpen == nil {
		return false, false
	}
	_, cleared := r.apiState.failedOpen[e.ID()]
	r.apiState.failedOpen[e.ID()] = e.Generation()
	return true, !cleared
}

// recoverFromStale ends fail-open and re-queues what it cleared or skipped (the current
// generation is applied as usual), then reconciles.
func (r *Runtime) recoverFromStale(ctx context.Context) {
	r.apiState.failedOpenMu.Lock()
	failedOpen := r.apiState.failedOpen
	r.apiState.failedOpen = nil
	r.apiState.failedOpenMu.Unlock()
	if len(failedOpen) == 0 {
		return
	}
	for id := range failedOpen {
		e, ok := r.store.Get(id)
		if !ok {
			continue
		}
		if _, rt, ok := r.pluginOf(e.Action()); ok {
			rt.q.Enqueue(Task{EffectID: e.ID(), Generation: e.Generation()})
		}
	}
	r.waitIdle(ctx)
	r.forEachPlugin(func(name string, _ *pluginRT) { r.Reconcile(ctx, name, true) })
}

// callClear calls Clear for e regardless of its transition (on_stale: fail-open).
func callClear(ctx context.Context, client Plugin, spec *PluginSpec, req *proto.EffectRequest, m *Metrics) *proto.Result {
	cctx, cancel := context.WithTimeout(ctx, spec.ApplyTimeout)
	defer cancel()
	start := time.Now()
	res, err := client.Clear(cctx, req)
	res = normalizeResult(cctx, res, err)
	m.call(spec.Name, MethodClear, res.GetStatus(), time.Since(start))
	return res
}
