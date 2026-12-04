package effector

import (
	"cmp"
	"context"
	"errors"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	gproto "google.golang.org/protobuf/proto"
)

// Reconcile calls the plugin's Reconcile with every effect it holds and reports the
// outcomes. With wait false it is skipped while calls for the plugin are in flight;
// with wait true it waits for them. Before the startup fetch has finished it does nothing:
// the agent doesn't hold every effect yet, and bootstrap reconciles every plugin after the
// fetch (startup step 5), so a configuration change or a crash restart during startup
// doesn't hand a plugin a partial set.
func (r *Runtime) Reconcile(ctx context.Context, plugin string, wait bool) {
	rt := r.plugin(plugin)
	if rt == nil || !r.fetched.Load() {
		return
	}
	if wait {
		if !waitGate(ctx, rt) {
			return
		}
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
	entries := r.entriesFor(reg, plugin)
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
	if r.tooLarge(plugin, MethodReconcile, req, len(req.Effects)) {
		return
	}
	timeout := spec.ReconcileTimeout
	if r.opts.ReconcileTimeoutOverride > 0 {
		timeout = r.opts.ReconcileTimeoutOverride
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	resp, err := client.Reconcile(cctx, req)
	result := "ok"
	if err != nil {
		result = ef.StatusFailed
		if status.Code(err) == codes.DeadlineExceeded || errors.Is(cctx.Err(), context.DeadlineExceeded) {
			result = "timeout"
		}
		r.logger.Warn("Reconcile failed", "plugin", plugin, "error", err)
	}
	r.metrics.call(plugin, MethodReconcile, result, time.Since(start))
	for _, o := range resp.GetOutcomes() {
		e := byID[o.GetEffectId()]
		if e == nil || o.GetResult() == nil {
			continue
		}
		res := normalizeResult(cctx, o.GetResult(), nil)
		r.produced(e, res)
		r.report(e, res)
	}
}

// waitGate takes rt's gate for a Reconcile, waiting for the calls in flight, unless the
// plugin is stopped (removed, or the runtime shuts down) or ctx is done first: a removed
// plugin's call that hasn't returned yet must not hold up startup or a resync. The gate is
// taken with Lock, so a waiting Reconcile still keeps new calls out; when it gives up, the
// lock is released as soon as it is acquired.
func waitGate(ctx context.Context, rt *pluginRT) bool {
	if rt.gate.TryLock() {
		return true
	}
	locked := make(chan struct{})
	go func() {
		rt.gate.Lock()
		close(locked)
	}()
	select {
	case <-locked:
		return true
	case <-rt.stop:
	case <-ctx.Done():
	}
	go func() {
		<-locked
		rt.gate.Unlock()
	}()
	return false
}

// maxMessageBytes is the gRPC message cap between the agent and a plugin.
func (r *Runtime) maxMessageBytes() int {
	return cmp.Or(r.opts.MaxMessageBytesOverride, ef.MaxMessageBytes)
}

// tooLarge reports whether msg, carrying n effects for plugin's method, is over the gRPC
// message cap; if so it logs an error with its size and the cap and counts it
// (ccf_effector_messages_too_large_total). Reconcile and ListEffects carry every effect the
// plugin holds in one message: over the cap gRPC refuses to send it, so the agent checks
// first and makes the failure its own, and loud.
func (r *Runtime) tooLarge(plugin, method string, msg gproto.Message, n int) bool {
	size, limit := gproto.Size(msg), r.maxMessageBytes()
	if size <= limit {
		return false
	}
	r.logger.Error("Not sent: the effects the plugin holds are over the gRPC message cap", "plugin", plugin,
		"method", method, "effects", n, "bytes", size, "cap", limit)
	r.metrics.messageTooLarge(plugin, method)
	return true
}

// reconcileTimer runs Reconcile every reconcile_interval once the runtime is ready, until
// the plugin is removed or ctx (the run's) is done. A changed interval (setSpec) resets the
// ticker.
func (r *Runtime) reconcileTimer(ctx context.Context, plugin string, rt *pluginRT) {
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
		case <-ctx.Done():
			return
		case <-rt.specChanged:
			if next := rt.spec.Load().ReconcileInterval; next != interval {
				r.logger.Debug("Reconcile interval changed", "plugin", plugin, "interval", next)
				interval = next
				reset()
			}
		case <-tick:
			if r.Ready() && !rt.changing.Load() {
				r.Reconcile(ctx, plugin, false)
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
	r.goBackground(func() { r.replay(r.ctx, plugin, rt) })
}

// replay queues every held effect of the plugin, waits for the queue, then reconciles.
func (r *Runtime) replay(ctx context.Context, plugin string, rt *pluginRT) {
	for _, e := range r.entriesFor(r.registry.Load(), plugin) {
		rt.q.Enqueue(Task{EffectID: e.ID(), Generation: e.Generation()})
	}
	rt.q.WaitIdle(ctx)
	r.settleReports(ctx)
	r.Reconcile(ctx, plugin, true)
}
