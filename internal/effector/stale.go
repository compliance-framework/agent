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
			r.applyOnStale(ctx)
		case !stale && r.apiState.stale.CompareAndSwap(true, false):
			r.logger.Info("API contact restored; undoing on_stale")
			r.recoverFromStale(ctx)
		}
	}
}

// applyOnStale applies on_stale per action: keep changes nothing; fail-open clears the
// action's held state effects (without reporting: the API is unreachable); fail-closed
// keeps blocks (blocking targets without an effect is not supported in phase 1).
func (r *Runtime) applyOnStale(ctx context.Context) {
	failedOpen := map[string]int64{}
	reg := r.registry.Load()
	for _, a := range reg.Actions() {
		switch a.OnStale {
		case agentconfig.OnStaleFailOpen:
			rt := r.plugin(a.Plugin)
			if rt == nil {
				continue
			}
			for _, e := range r.store.Filter(func(e *Entry) bool { return e.Action() == a.Name && !e.IsEvent() && e.Method() == MethodApply }) {
				client, err := r.sup.Client(a.Plugin)
				if err != nil {
					continue
				}
				req, err := r.effectRequest(a, e)
				if err != nil {
					r.logger.Warn("on_stale fail-open: not cleared", "effect", e.ID(), "action", a.Name, "error", err)
					continue
				}
				rt.gate.RLock()
				res := callClear(ctx, client, rt.spec.Load(), req, r.metrics)
				rt.gate.RUnlock()
				r.logger.Warn("on_stale fail-open: cleared", "effect", e.ID(), "action", a.Name, "status", res.GetStatus(), "message", res.GetMessage())
				failedOpen[e.ID()] = e.Generation()
			}
		case agentconfig.OnStaleFailClosed:
			r.logger.Warn("on_stale fail-closed: keeping effects as they are (blocking targets without an effect is not supported yet)", "action", a.Name)
		}
	}
	r.apiState.failedOpenMu.Lock()
	r.apiState.failedOpen = failedOpen
	r.apiState.failedOpenMu.Unlock()
}

// recoverFromStale re-applies what fail-open cleared, then reconciles.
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
