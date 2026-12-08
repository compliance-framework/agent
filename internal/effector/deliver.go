package effector

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	sdktypes "github.com/compliance-framework/api/sdk/types"
)

// onClear is the action's on_clear: its own, else the plugin's default for the effect in
// manifest, else none (what registration sends).
func onClear(a *ActionSpec, manifest *proto.Manifest) string {
	return firstNonEmpty(a.OnClear, CapabilityFor(manifest, a.Effect).GetDefaultOnClear(), agentconfig.OnClearNone)
}

// errNoManifest: the plugin has never been described, so the action's default on_clear and
// the params schema the operator's defaults and locks apply to are unknown.
var errNoManifest = errors.New("the plugin's manifest is not known yet")

// effectRequest builds the request for e with the action's resolved on_clear and the
// effective params for the plugin's parameter schema, from its manifest or, while a
// configuration change restarts it, the one it had before (manifestOf): the helper is live
// while the new process is configured, before its manifest is known. Without either it is
// errNoManifest: an effect is never sent without its on_clear and its params' locks.
func (r *Runtime) effectRequest(a *ActionSpec, e *Entry) (*proto.EffectRequest, error) {
	manifest := r.manifestOf(a.Plugin, r.plugin(a.Plugin))
	if manifest == nil {
		return nil, errNoManifest
	}
	return effectRequest(a, e, onClear(a, manifest), paramsSchema(manifest, a.Effect))
}

// maxCallCrashes is how many consecutive calls for an effect's generation may end with the
// plugin process crashing before the agent reports the effect failed and stops calling the
// plugin for that generation: an effect that kills its plugin every time would otherwise be
// delivered again forever, by the retry and by the restart's replay, with nothing reported.
const maxCallCrashes = 3

// crashedMessage is the status message of an effect given up on after maxCallCrashes. It is
// fixed: no transport or error text reaches a status message.
var crashedMessage = fmt.Sprintf("the effector plugin exited during the call %d times", maxCallCrashes)

// givenUp reports whether e's generation was given up on after maxCallCrashes: the plugin
// isn't called for it again (execFor, entriesFor) until the agent restarts, as the counts
// aren't persisted (Store.crashes).
func (r *Runtime) givenUp(e *Entry) bool {
	return r.store.Crashes(e.ID(), e.Generation()) >= maxCallCrashes
}

// suspect reports whether the plugin process crashed during a call for t's generation: its
// next call runs alone (queue.exclusive). Every call in flight when the process went counts
// the crash, as the agent can't tell which one caused it; running a suspect alone pins the
// next crash on it, and clears an effect that was only in flight (its call returns, which
// resets its count), so only an effect that crashes the process by itself reaches
// maxCallCrashes.
func (r *Runtime) suspect(t Task) bool {
	return r.store.Crashes(t.EffectID, t.Generation) > 0
}

// execFor returns the queue's exec function for a plugin: call Apply or Clear for the
// task's generation and report the result. A failed state effect is retried, and so is a
// call whose plugin process was gone (not reported), until the process has crashed during
// maxCallCrashes consecutive calls for the generation: then it is reported failed and not
// called again.
func (r *Runtime) execFor(plugin string) ExecFunc {
	return func(ctx context.Context, t Task) (retry bool) {
		defer recoverPanic(r.logger, "effect call", nil) // not retried
		e, ok := r.store.Get(t.EffectID)
		if !ok || e.Generation() != t.Generation {
			return false // dropped, or a newer generation is queued
		}
		if r.givenUp(e) {
			return false // reported failed after crashes: the plugin isn't called for it again
		}
		a, rt, ok := r.pluginOf(e.Action())
		if !ok {
			return false
		}
		if a.Plugin != plugin {
			// A configuration change moved the action to another plugin while the task was
			// queued here: that plugin owes the call, unless it has made it already (the
			// change queued it there too).
			rt.q.EnqueueOwed(t, r.stillOwed(t))
			return false
		}
		if reason := r.checkTarget(a, e); reason != "" {
			// The current config refuses the effect (a fetched effect the API shouldn't
			// hold, or one held from before the action's targets narrowed): report failed
			// without calling the plugin, and don't retry.
			r.report(e, failedResult(refusedMessage(reason)))
			return false
		}
		stops := r.sup.Stops(plugin)
		client, err := r.sup.Client(plugin)
		if err != nil {
			// The plugin is restarting: the restart replays every effect it holds.
			return false
		}
		req, err := r.effectRequest(a, e)
		if errors.Is(err, errNoManifest) {
			// The plugin went down after Client: its restart replays every effect it holds.
			return false
		}
		if err != nil {
			// Invalid rule params (or an unusable action config) fail the same way on a
			// retry: report failed without calling the plugin, and don't retry. A new
			// generation (the rule's params fixed) is delivered as usual.
			r.report(e, failedResult(err.Error()))
			return false
		}
		res, err := callEffect(ctx, client, rt.spec.Load(), e, req, r.metrics)
		if r.sup.Gone(plugin, client, err) {
			// The process died under the call: the call says nothing about the effect, so
			// nothing is reported. The restart's replay delivers it again, and so does the
			// retry when the process was replaced without a replay (a configuration change).
			log := r.logger.With("plugin", plugin, "effect", e.ID(), "generation", e.Generation())
			if r.sup.Stops(plugin) != stops {
				// The agent stopped it (a configuration change's restart, the plugin's
				// removal, Shutdown): not a crash, so not counted against the effect.
				log.Warn("Effector plugin stopped during a call; the effect is delivered again once it is back")
				return true
			}
			if n := r.store.CallCrashed(e.ID(), e.Generation()); n < maxCallCrashes {
				log.Warn("Effector plugin process gone during a call; the effect is delivered again once it is back", "crashes", n)
				return true
			}
			log.Error("Effector plugin process exited during every call for this generation; reporting it failed and not calling the plugin for it again",
				"crashes", maxCallCrashes)
			r.report(e, failedResult(crashedMessage))
			return false
		}
		r.store.CallReturned(e.ID(), e.Generation())
		if err == nil {
			r.produced(e, res) // a result the plugin returned, not the agent's for an error
		}
		r.report(e, res)
		return res.GetStatus() == ef.StatusFailed && !e.IsEvent()
	}
}

// produced records a result the plugin returned for e's generation (Store.MergeProduced):
// its refs and links reach the held entry at once, whatever generation is held by now, and
// the generation is recorded as produced.
func (r *Runtime) produced(e *Entry, res *proto.Result) {
	if err := r.store.MergeProduced(e.ID(), e.Generation(), res); err != nil {
		r.logger.Warn("Could not keep the plugin's refs on the held effect", "effect", e.ID(), "error", err)
	}
}

// report queues a result for the API (see outbox: in order per effect, retried until the
// API accepts or refuses it), dropping it when a newer generation is held. A report carries
// the refs and links the plugin returned that no document from the API reflects yet
// (Store.WithLocal), so those of a dropped report reach the API with the effect's next one.
func (r *Runtime) report(e *Entry, res *proto.Result) {
	if held := r.store.Generation(e.ID()); held > e.Generation() {
		r.logger.Debug("Dropping a report for an older generation", "effect", e.ID(), "generation", e.Generation(), "held", held)
		return
	}
	res, local := r.store.WithLocal(e.ID(), res)
	log := r.logger.With("effect", e.ID(), "generation", e.Generation(), "action", e.Action(), "status", res.GetStatus())
	if res.GetStatus() == ef.StatusFailed {
		log.Warn("Effect failed", "message", res.GetMessage())
	} else {
		log.Debug("Effect result", "message", res.GetMessage())
	}
	o := r.outbox.Load()
	if r.opts.Reporter == nil || o == nil {
		r.accepted(&pendingReport{e: e, res: res, local: local, at: time.Now().UTC()})
		return
	}
	o.submit(e, res, local)
}

// accepted records a report the API accepted: it is merged into the held entry's applied
// block, and a final status drops the effect from memory (the API no longer holds it).
func (r *Runtime) accepted(p *pendingReport) {
	if err := r.store.MergeApplied(p.e.ID(), p.e.Generation(), p.res, p.at); err != nil {
		r.logger.Warn("Could not merge the reported status into the held effect", "effect", p.e.ID(), "error", err)
	}
	if isFinal(p.e, p.res.GetStatus()) {
		r.store.Remove(p.e.ID(), p.e.Generation())
	}
}

// heldCounts counts the effects held in memory by plugin (every plugin, zero included), for
// the held-effects gauge. It walks every held effect, so it runs when the metrics are
// scraped, not on every delivery.
func (r *Runtime) heldCounts() map[string]int {
	counts := map[string]int{}
	r.forEachPlugin(func(name string, _ *pluginRT) { counts[name] = 0 })
	reg := r.registry.Load()
	if reg == nil {
		return counts
	}
	for _, e := range r.store.Filter(nil) {
		if a, ok := reg.Action(e.Action()); ok {
			if _, ok := counts[a.Plugin]; ok {
				counts[a.Plugin]++
			}
		}
	}
	return counts
}

// isFinal reports whether, after reporting status for e, the API no longer holds e
// (wire-interface.md "What the agent holds"), so the agent drops it too:
//   - a finished or inactive state effect reported applied;
//   - an event effect with any final status (applied, failed, dismissed).
func isFinal(e *Entry, statusValue string) bool {
	if e.IsEvent() {
		return statusValue == ef.StatusApplied || statusValue == ef.StatusFailed || statusValue == ef.StatusDismissed
	}
	switch e.Effect.State {
	case sdktypes.EffectStateFinished, sdktypes.EffectStateInactive:
		return statusValue == ef.StatusApplied
	}
	return false
}

// entriesFor returns the held effects for plugin's actions in reg whose target the config
// allows (checkTarget) and that weren't given up on after crashes (givenUp). Refused ones
// stay held (a configuration change may allow them) but are never passed to the plugin, and
// neither is a generation given up on: replays, Reconcile and ListEffects leave it out.
// Callers look the entries' actions up in the same reg: a configuration change can swap the
// runtime's registry at any time, and an action added between two loads would have no spec
// in the first.
func (r *Runtime) entriesFor(reg *Registry, plugin string) []*Entry {
	held := r.store.Filter(func(e *Entry) bool {
		a, ok := reg.Action(e.Action())
		return ok && a.Plugin == plugin
	})
	return slices.DeleteFunc(held, func(e *Entry) bool {
		a, _ := reg.Action(e.Action())
		return r.checkTarget(a, e) != "" || r.givenUp(e)
	})
}
