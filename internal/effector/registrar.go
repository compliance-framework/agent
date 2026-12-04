package effector

import (
	"context"
	"sync"
	"time"
)

// changingPoll is how often the registration worker looks again while a plugin is being
// restarted or revalidated for a configuration change.
const changingPoll = 50 * time.Millisecond

// registrar is the state of the runtime's single registration worker. Registration is
// last-writer-wins in the API, so registrations are sent one at a time, each with the body
// built from the configuration current when it is sent: an older body can't land after a
// newer one. Requests made meanwhile collapse into the next registration.
type registrar struct {
	mu      sync.Mutex
	want    uint64              // the last request
	done    uint64              // the last request a successful registration covers
	touched map[string]struct{} // plugins to reconcile once their change is registered
	changed chan struct{}       // closed and replaced when done advances
	wake    chan struct{}       // a request is waiting
}

func newRegistrar() *registrar {
	return &registrar{touched: map[string]struct{}{}, changed: make(chan struct{}), wake: make(chan struct{}, 1)}
}

// requestRegistration asks the registration worker to register the current configuration,
// then reconcile the touched plugins. It returns the request for waitRegistered.
func (r *Runtime) requestRegistration(touched []string) uint64 {
	g := r.reg
	g.mu.Lock()
	g.want++
	n := g.want
	for _, name := range touched {
		g.touched[name] = struct{}{}
	}
	g.mu.Unlock()
	select {
	case g.wake <- struct{}{}:
	default:
	}
	return n
}

// waitRegistered waits until a registration covering request n succeeded (true) or ctx is
// done (false).
func (r *Runtime) waitRegistered(ctx context.Context, n uint64) bool {
	g := r.reg
	for {
		g.mu.Lock()
		ok, ch := g.done >= n, g.changed
		g.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

// registrationWorker sends the requested registrations until ctx is done: one at a time,
// the latest body, retried with backoff (at once when a newer request arrives meanwhile).
// It waits while a plugin is restarting for a configuration change, so a body never lacks a
// plugin's manifest. After a successful registration it reconciles the plugins whose change
// it covers. Without an API there is nothing to send: requests succeed at once.
func (r *Runtime) registrationWorker(ctx context.Context) {
	g := r.reg
	base, max := r.opts.BootstrapRetryBase, r.opts.BootstrapRetryMax
	if base <= 0 {
		base = defaultBootstrapBase
	}
	if max <= 0 {
		max = defaultBootstrapMax
	}
	delay := base
	for {
		g.mu.Lock()
		pending := g.want != g.done
		g.mu.Unlock()
		if !pending || r.pluginChanging() {
			var poll <-chan time.Time
			if pending {
				poll = time.After(changingPoll)
			}
			select {
			case <-ctx.Done():
				return
			case <-g.wake:
			case <-poll:
			}
			continue
		}
		g.mu.Lock()
		want, touched := g.want, g.touched
		g.touched = map[string]struct{}{}
		g.mu.Unlock()
		var err error
		if r.api() != nil {
			err = r.Register(ctx)
		}
		if err != nil {
			g.mu.Lock()
			for name := range touched {
				g.touched[name] = struct{}{}
			}
			g.mu.Unlock()
			if ctx.Err() != nil {
				return
			}
			r.logger.Error("Effector registration failed; retrying", "error", err, "retry_in", delay)
			select {
			case <-ctx.Done():
				return
			case <-g.wake: // a newer configuration: send it now
			case <-time.After(delay):
				delay = min(delay*2, max)
			}
			continue
		}
		delay = base
		g.mu.Lock()
		g.done = want
		close(g.changed)
		g.changed = make(chan struct{})
		g.mu.Unlock()
		if len(touched) > 0 {
			r.goBackground(func() { r.reconcileTouched(ctx, touched) })
		}
	}
}

// pluginChanging reports whether a configuration change is draining, restarting or
// revalidating a plugin.
func (r *Runtime) pluginChanging() bool {
	changing := false
	r.forEachPlugin(func(_ string, rt *pluginRT) { changing = changing || rt.changing.Load() })
	return changing
}

// reconcileTouched reconciles the plugins a registered configuration change touched, once
// their queues are idle.
func (r *Runtime) reconcileTouched(ctx context.Context, touched map[string]struct{}) {
	for _, name := range sortedKeys(touched) {
		if rt := r.plugin(name); rt != nil {
			rt.q.WaitIdle(ctx)
			r.Reconcile(ctx, name, true)
		}
	}
}
