package effector

import (
	"context"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
)

// onClear is the action's on_clear: its own, else the plugin's default for the effect, else
// none (what registration sends).
func (r *Runtime) onClear(a *ActionSpec) string {
	return firstNonEmpty(a.OnClear, CapabilityFor(r.sup.Manifest(a.Plugin), a.Effect).GetDefaultOnClear(), agentconfig.OnClearNone)
}

// effectRequest builds the request for e with the action's resolved on_clear.
func (r *Runtime) effectRequest(a *ActionSpec, e *Entry) (*proto.EffectRequest, error) {
	return effectRequest(a, e, r.onClear(a))
}

// execFor returns the queue's exec function for a plugin: call Apply or Clear for the
// task's generation and report the result. A failed state effect is retried.
func (r *Runtime) execFor(plugin string) ExecFunc {
	return func(ctx context.Context, t Task) bool {
		e, ok := r.store.Get(t.EffectID)
		if !ok || e.Generation() != t.Generation {
			return false // dropped, or a newer generation is queued
		}
		a, rt, ok := r.pluginOf(e.Action())
		if !ok || a.Plugin != plugin {
			return false
		}
		if reason := r.checkTarget(a, e); reason != "" {
			// The current config refuses the target (a fetched effect the API shouldn't
			// hold, or one held from before the action's targets narrowed): report failed
			// without calling the plugin, and don't retry.
			r.report(ctx, e, failedResult("target refused by the agent: "+reason))
			return false
		}
		client, err := r.sup.Client(plugin)
		if err != nil {
			// The plugin is restarting: the restart replays every effect it holds.
			return false
		}
		req, err := r.effectRequest(a, e)
		if err != nil {
			// An unusable request fails the same way on a retry: report failed without
			// calling the plugin, and don't retry. A new generation is delivered as usual.
			r.report(ctx, e, failedResult(err.Error()))
			return false
		}
		res := callEffect(ctx, client, rt.spec.Load(), e, req)
		r.report(ctx, e, res)
		return res.GetStatus() == ef.StatusFailed && !e.IsEvent()
	}
}

// report sends a result to the API, dropping it when a newer generation is held.
func (r *Runtime) report(ctx context.Context, e *Entry, res *proto.Result) {
	if held := r.store.Generation(e.ID()); held > e.Generation() {
		r.logger.Debug("Dropping a report for an older generation", "effect", e.ID(), "generation", e.Generation(), "held", held)
		return
	}
	log := r.logger.With("effect", e.ID(), "generation", e.Generation(), "action", e.Action(), "status", res.GetStatus())
	if res.GetStatus() == ef.StatusFailed {
		log.Warn("Effect failed", "message", res.GetMessage())
	} else {
		log.Debug("Effect result", "message", res.GetMessage())
	}
	if r.opts.Reporter == nil {
		return
	}
	if err := r.opts.Reporter.Report(ctx, e.ID(), e.Generation(), res); err != nil {
		log.Error("Failed to report effect status", "error", err)
	}
}
