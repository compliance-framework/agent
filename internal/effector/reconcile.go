package effector

import (
	"context"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
)

// Reconcile calls the plugin's Reconcile with every effect it holds and reports the
// outcomes. With wait false it is skipped while calls for the plugin are in flight;
// with wait true it waits for them.
func (r *Runtime) Reconcile(ctx context.Context, plugin string, wait bool) {
	rt := r.plugin(plugin)
	if rt == nil {
		return
	}
	if wait {
		rt.gate.Lock()
	} else if !rt.gate.TryLock() {
		r.logger.Debug("Skipping reconcile: calls in flight", "plugin", plugin)
		return
	}
	defer rt.gate.Unlock()
	client, err := r.sup.Client(plugin)
	if err != nil {
		return
	}
	spec := rt.spec.Load()
	reg := r.registry.Load()
	entries := r.entriesFor(plugin)
	req := &proto.ReconcileRequest{}
	byID := map[string]*Entry{}
	for _, e := range entries {
		a, _ := reg.Action(e.Action())
		er, err := r.effectRequest(a, e)
		if err != nil {
			continue
		}
		req.Effects = append(req.Effects, er)
		byID[e.ID()] = e
	}
	timeout := spec.ReconcileTimeout
	if r.opts.ReconcileTimeoutOverride > 0 {
		timeout = r.opts.ReconcileTimeoutOverride
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := client.Reconcile(cctx, req)
	if err != nil {
		r.logger.Warn("Reconcile failed", "plugin", plugin, "error", err)
	}
	for _, o := range resp.GetOutcomes() {
		e := byID[o.GetEffectId()]
		if e == nil || o.GetResult() == nil {
			continue
		}
		r.report(e, normalizeResult(cctx, o.GetResult(), nil))
	}
}

// reconcileTimer runs Reconcile every reconcile_interval once the runtime is ready. A
// changed interval (setSpec) resets the ticker.
func (r *Runtime) reconcileTimer(plugin string, rt *pluginRT) {
	interval := rt.spec.Load().ReconcileInterval
	var ticker *time.Ticker
	var tick <-chan time.Time
	reset := func() {
		if ticker != nil {
			ticker.Stop()
			ticker, tick = nil, nil
		}
		if interval > 0 {
			ticker = time.NewTicker(interval)
			tick = ticker.C
		}
	}
	reset()
	defer func() {
		if ticker != nil {
			ticker.Stop()
		}
	}()
	for {
		select {
		case <-rt.stop:
			return
		case <-r.ctx.Done():
			return
		case <-rt.specChanged:
			if next := rt.spec.Load().ReconcileInterval; next != interval {
				r.logger.Debug("Reconcile interval changed", "plugin", plugin, "interval", next)
				interval = next
				reset()
			}
		case <-tick:
			if r.Ready() && !rt.changing.Load() {
				r.Reconcile(r.ctx, plugin, false)
			}
		}
	}
}

// onRestart replays the current effect for each of the plugin's effects, then reconciles.
func (r *Runtime) onRestart(plugin string) {
	rt := r.plugin(plugin)
	if rt == nil || r.closing.Load() {
		return
	}
	r.logger.Info("Effector plugin restarted; replaying its effects", "plugin", plugin)
	r.bg.Add(1)
	go func() {
		defer r.bg.Done()
		r.replay(r.ctx, plugin, rt)
	}()
}

// replay queues every held effect of the plugin, waits for the queue, then reconciles.
func (r *Runtime) replay(ctx context.Context, plugin string, rt *pluginRT) {
	for _, e := range r.entriesFor(plugin) {
		rt.q.Enqueue(Task{EffectID: e.ID(), Generation: e.Generation()})
	}
	rt.q.WaitIdle(ctx)
	r.settleReports(ctx)
	r.Reconcile(ctx, plugin, true)
}
