package effector

import (
	"context"
	"time"
)

// defaultStaleCheckEvery caps how often staleness is checked.
const defaultStaleCheckEvery = 30 * time.Second

// watchStaleness marks the agent stale once its own API calls have failed for stale_after,
// and not stale when one succeeds again. Staleness is logged (and visible as the
// ccf_effector_api_last_contact_age_seconds metric) but changes no effect: the only
// on_stale value is keep, because an agent that can't reach the API may still receive its
// webhooks. stale_after (and the check interval derived from it) is read from the current
// configuration on every check, so a configuration change takes effect without a restart.
//
// TODO: add more on_stale behaviours in the future (fail-open, fail-closed)
func (r *Runtime) watchStaleness(ctx context.Context) {
	cfg := r.cfg.Load()
	if cfg == nil {
		return
	}
	every := r.staleCheckEvery(cfg.StaleAfter)
	started := time.Now()
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		cfg := r.cfg.Load()
		if cfg == nil {
			return
		}
		staleAfter := cfg.StaleAfter
		if e := r.staleCheckEvery(staleAfter); e != every {
			every = e
			ticker.Reset(every)
		}
		last := r.LastContact()
		if last.IsZero() {
			last = started
		}
		stale := time.Since(last) > staleAfter
		switch {
		case stale && r.apiState.stale.CompareAndSwap(false, true):
			r.logger.Warn("No successful API contact; agent is stale, effects are kept (on_stale: keep)", "last_contact", last, "stale_after", staleAfter)
		case !stale && r.apiState.stale.CompareAndSwap(true, false):
			r.logger.Info("API contact restored; agent is no longer stale")
		}
	}
}

// staleCheckEvery is how often staleness is checked for staleAfter: a tenth of it, between
// a second and defaultStaleCheckEvery, unless Options.StalenessCheckInterval sets it.
func (r *Runtime) staleCheckEvery(staleAfter time.Duration) time.Duration {
	if r.opts.StalenessCheckInterval > 0 {
		return r.opts.StalenessCheckInterval
	}
	return min(max(staleAfter/10, time.Second), defaultStaleCheckEvery)
}
