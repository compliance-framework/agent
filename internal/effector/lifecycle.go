package effector

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// startServices starts what runs next to the plugins: the listener (it keeps running
// through configuration changes: the effector block is locked) and, with an API, the
// staleness watcher.
func (r *Runtime) startServices(cfg *Config) error {
	if !r.opts.SkipListenerForTests {
		rc := &Receiver{Deliveries: r, Verifier: r.verifier, Metrics: r.metrics, Logger: r.logger.Named("listener")}
		if err := rc.Start(cfg); err != nil {
			return fmt.Errorf("effector listener on %s: %w", cfg.Listen, err)
		}
		r.receiver = rc
	}
	if r.api() != nil {
		r.goBackground(func() { r.watchStaleness(r.ctx) })
	}
	return nil
}

// stopServices stops the listener.
func (r *Runtime) stopServices(ctx context.Context) {
	if r.receiver != nil {
		sctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		r.receiver.Shutdown(sctx)
		cancel()
		r.receiver = nil
	}
}

// update applies a changed configuration to a running runtime
// (plugin-runtime.md#configuration-changes). For each plugin whose source, config or
// actions changed: stop starting calls for it (deliveries are queued), let in-flight calls
// finish up to their timeout, restart it if its source or config changed (otherwise only
// run ValidateAction), queue the calls it owes the effects the change makes actionable
// (enqueueOwed), then resume (process the queue) and ask the registration worker to
// re-register, which then reconciles them. Added plugins are queued and reconciled the same
// way.
// Plugins that didn't change aren't touched; effects in memory are kept.
//
// On an error the runtime keeps running with what could be applied (a plugin that failed
// keeps its previous configuration) and records that as its configuration, so the caller
// can re-apply the previous one (the agent falls back to it).
func (r *Runtime) update(ctx context.Context, cfg *Config) error {
	cur := r.cfg.Load()
	applied := *cfg
	applied.Plugins = map[string]*PluginSpec{}
	if cur.Listen != cfg.Listen || cur.TLSCert != cfg.TLSCert || cur.TLSKey != cfg.TLSKey {
		r.logger.Warn("effector.listen and effector.tls changes take effect after an agent restart")
	}
	var touched []string // plugins to resume and reconcile
	reregister := cur.PublicURL != cfg.PublicURL || cur.Version != cfg.Version
	var errs []error

	for _, name := range sortedKeys(cur.Plugins) {
		if _, ok := cfg.Plugins[name]; !ok {
			r.logger.Info("Effector plugin removed or disabled; stopping it", "plugin", name)
			r.stopPlugin(ctx, name)
			reregister = true
		}
	}
	for _, name := range sortedKeys(cfg.Plugins) {
		next := cfg.Plugins[name]
		old, existed := cur.Plugins[name]
		if !existed {
			r.logger.Info("Effector plugin added", "plugin", name)
			if err := r.startPlugin(ctx, next, false); err != nil {
				errs = append(errs, err)
				continue
			}
			applied.Plugins[name] = next
			touched = append(touched, name) // its effects held meanwhile (410) are owed calls
			reregister = true
			continue
		}
		rt := r.plugin(name)
		if rt == nil {
			continue
		}
		applied.Plugins[name] = old
		restart := old.processKey() != next.processKey()
		revalidate := old.actionsKey() != next.actionsKey()
		if !restart && !revalidate {
			rt.setSpec(next) // timeouts, concurrency, reconcile interval
			rt.q.setMax(next.MaxConcurrency)
			applied.Plugins[name] = next
			continue
		}
		rt.changing.Store(true)
		rt.q.Pause()
		dctx, cancel := context.WithTimeout(ctx, r.drainTimeout(rt.spec.Load()))
		drained := rt.q.Drain(dctx)
		// A restart also waits for a Reconcile in flight, and keeps the next one out until
		// the new process is up: killing the process would end it mid-call.
		locked := restart && lockGate(dctx, rt.gate)
		if !drained || (restart && !locked) {
			r.logger.Warn("Timed out waiting for effector plugin calls to finish", "plugin", name)
		}
		cancel()
		var err error
		if restart {
			r.logger.Info("Effector plugin source or config changed; restarting it", "plugin", name)
			rt.prevManifest.Store(r.sup.Manifest(name))
			r.sup.Stop(name)
			if err = r.sup.Start(ctx, next); err != nil {
				r.logger.Error("Effector plugin failed to start with the new configuration; restarting the previous one", "plugin", name, "error", err)
				if perr := r.sup.Start(ctx, old); perr != nil {
					r.logger.Error("Effector plugin failed to restart with its previous configuration; retrying it with backoff", "plugin", name, "error", perr)
					// Keep supervising it: the watcher retries the previous configuration
					// with the restart backoff and replays its effects once it is up.
					r.sup.Supervise(old)
				}
			}
			rt.prevManifest.Store(nil)
			if locked {
				rt.gate.Unlock()
			}
		} else {
			r.logger.Info("Effector plugin actions changed; validating them", "plugin", name)
			err = r.sup.UpdateActions(ctx, next)
		}
		if err != nil {
			errs = append(errs, err)
			rt.changing.Store(false)
			rt.q.Resume()
			continue
		}
		rt.setSpec(next)
		rt.q.setMax(next.MaxConcurrency)
		applied.Plugins[name] = next
		touched = append(touched, name)
		reregister = true
	}

	r.cfg.Store(&applied)
	r.registry.Store(NewRegistry(&applied))
	for _, name := range touched {
		if rt := r.plugin(name); rt != nil {
			if r.fetched.Load() { // before it, the startup fetch queues what is behind
				r.enqueueOwed(name, rt)
			}
			rt.changing.Store(false)
			rt.q.Resume()
		}
	}
	if reregister {
		r.requestRegistration(touched)
	}
	return errors.Join(errs...)
}
