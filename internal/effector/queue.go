package effector

import (
	"context"
	"sync"
	"time"
)

// Retry backoff for failed Apply and Clear results (plugin-runtime.md#retries).
const (
	DefaultRetryBase = 30 * time.Second
	DefaultRetryMax  = time.Hour
)

// Task is one call to make for an effect: its current generation.
type Task struct {
	EffectID   string
	Generation int64
}

// ExecFunc runs a task and reports whether it should be retried (a failed result for a
// state effect).
type ExecFunc func(ctx context.Context, t Task) (retry bool)

// queue serializes calls per effect for one plugin:
//   - one call at a time per effect;
//   - newest generation wins: a newer generation replaces a queued older one, and one that
//     arrives while an older one runs runs next;
//   - across effects, up to max calls in parallel;
//   - failed calls are retried with exponential backoff until they succeed or a newer
//     generation replaces them;
//   - calls hold gate for reading, so Reconcile (which takes it for writing) never runs
//     while calls for the plugin are in flight, and vice versa. A task whose exclusive
//     reports true holds gate for writing, so its call runs alone.
type queue struct {
	exec      ExecFunc
	gate      *sync.RWMutex
	retryBase time.Duration
	retryMax  time.Duration
	// exclusive, when set, reports whether a task's call must run with no other call for the
	// plugin in flight (an effect the plugin process crashed under: Runtime.suspect). Set it
	// before the queue is released.
	exclusive func(Task) bool

	mu      sync.Mutex
	ctx     context.Context
	max     int
	paused  bool // Pause: a configuration change or a stop
	held    bool // Hold: startup, until its step 4 (Release)
	stopped bool
	running int
	slots   map[string]*slot
	ready   []string
	changed chan struct{} // closed and replaced on every state change
}

type slot struct {
	pending  *Task
	running  *Task
	queued   bool // in ready
	timer    *time.Timer
	retryGen int64
	attempts int
}

func newQueue(ctx context.Context, max int, exec ExecFunc, gate *sync.RWMutex) *queue {
	if max <= 0 {
		max = 1
	}
	return &queue{
		ctx:       ctx,
		exec:      exec,
		gate:      gate,
		max:       max,
		retryBase: DefaultRetryBase,
		retryMax:  DefaultRetryMax,
		slots:     map[string]*slot{},
		changed:   make(chan struct{}),
	}
}

// setMax changes the concurrency cap.
func (q *queue) setMax(max int) {
	if max <= 0 {
		max = 1
	}
	q.mu.Lock()
	q.max = max
	q.dispatchLocked()
	q.mu.Unlock()
}

// Enqueue queues t. An older generation than one queued or running is dropped; a newer one
// replaces the queued one and cancels a pending retry. The same generation as a running call
// runs again after it: a retry, or a replay after the plugin restarted (a redelivery of the
// held generation isn't queued: Store.Offer answers it as a duplicate).
func (q *queue) Enqueue(t Task) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.enqueueLocked(t)
}

func (q *queue) enqueueLocked(t Task) {
	if q.stopped {
		return
	}
	s := q.slots[t.EffectID]
	if s == nil {
		s = &slot{}
		q.slots[t.EffectID] = s
	}
	if (s.running != nil && s.running.Generation > t.Generation) || (s.pending != nil && s.pending.Generation > t.Generation) {
		return
	}
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
	if s.retryGen != t.Generation {
		s.retryGen, s.attempts = t.Generation, 0
	}
	tc := t
	s.pending = &tc
	if s.running == nil && !s.queued {
		s.queued = true
		q.ready = append(q.ready, t.EffectID)
	}
	q.dispatchLocked()
	q.notifyLocked()
}

// EnqueueOwed queues t unless the effect already has a call for its generation, or a newer
// one, queued, running or waiting for its retry, or owed (nil: always) says the call is no
// longer owed: a call the runtime owes the effect, not a delivery (Runtime.enqueueOwed).
// The checks and the enqueue happen under one hold of the queue's lock, so two callers
// can't both queue the call. owed is checked after the calls in hand: a call for t that has
// finished recorded what it produced (Store.MergeProduced) before the queue let it go, so
// owed sees it.
func (q *queue) EnqueueOwed(t Task, owed func() bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if s := q.slots[t.EffectID]; s != nil {
		if (s.running != nil && s.running.Generation >= t.Generation) ||
			(s.pending != nil && s.pending.Generation >= t.Generation) ||
			(s.timer != nil && s.retryGen >= t.Generation) {
			return
		}
	}
	if owed != nil && !owed() {
		return
	}
	q.enqueueLocked(t)
}

func (q *queue) dispatchLocked() {
	for !q.paused && !q.held && !q.stopped && q.running < q.max && len(q.ready) > 0 {
		id := q.ready[0]
		q.ready = q.ready[1:]
		s := q.slots[id]
		if s == nil {
			continue
		}
		s.queued = false
		if s.pending == nil || s.running != nil {
			continue
		}
		t := *s.pending
		s.pending = nil
		s.running = &t
		q.running++
		go q.work(s, t)
	}
}

func (q *queue) work(s *slot, t Task) {
	var retry bool
	if q.exclusive != nil && q.exclusive(t) {
		q.gate.Lock()
		retry = q.exec(q.ctx, t)
		q.gate.Unlock()
	} else {
		q.gate.RLock()
		retry = q.exec(q.ctx, t)
		q.gate.RUnlock()
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	q.running--
	s.running = nil
	switch {
	case s.pending != nil:
		if !s.queued {
			s.queued = true
			q.ready = append(q.ready, t.EffectID)
		}
	case retry && !q.stopped:
		if s.retryGen != t.Generation {
			s.retryGen, s.attempts = t.Generation, 0
		}
		s.attempts++
		delay := q.retryBase << (s.attempts - 1)
		if delay > q.retryMax || delay <= 0 {
			delay = q.retryMax
		}
		s.timer = time.AfterFunc(delay, func() { q.Enqueue(t) })
	default:
		if s.timer == nil {
			delete(q.slots, t.EffectID)
		}
	}
	q.dispatchLocked()
	q.notifyLocked()
}

func (q *queue) notifyLocked() {
	close(q.changed)
	q.changed = make(chan struct{})
}

// Pause stops starting new calls; deliveries keep being queued.
func (q *queue) Pause() {
	q.mu.Lock()
	q.paused = true
	q.mu.Unlock()
}

// Resume starts processing queued calls again.
func (q *queue) Resume() {
	q.mu.Lock()
	q.paused = false
	q.dispatchLocked()
	q.notifyLocked()
	q.mu.Unlock()
}

// Hold stops starting new calls until Release, independently of Pause: startup holds a
// queue until its step 4, and a configuration change pausing and resuming it meanwhile
// doesn't release it, nor does Release resume a queue a configuration change paused.
func (q *queue) Hold() {
	q.mu.Lock()
	q.held = true
	q.mu.Unlock()
}

// Release ends Hold.
func (q *queue) Release() {
	q.mu.Lock()
	q.held = false
	q.dispatchLocked()
	q.notifyLocked()
	q.mu.Unlock()
}

// waitFor waits until cond holds (checked under the lock) or ctx is done.
func (q *queue) waitFor(ctx context.Context, cond func() bool) bool {
	for {
		q.mu.Lock()
		ok := cond()
		ch := q.changed
		q.mu.Unlock()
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

// Drain waits until no call is in flight (queued calls stay queued while paused), or the
// queue is stopped.
func (q *queue) Drain(ctx context.Context) bool {
	return q.waitFor(ctx, func() bool { return q.stopped || q.running == 0 })
}

// WaitIdle waits until no call is in flight or queued, or the queue is stopped: a stopped
// queue never runs what it still holds (a removed plugin's), so waiting for it would never
// end. Scheduled retries don't count.
func (q *queue) WaitIdle(ctx context.Context) bool {
	return q.waitFor(ctx, func() bool {
		if q.stopped {
			return true
		}
		if q.running > 0 {
			return false
		}
		for _, s := range q.slots {
			if s.pending != nil {
				return false
			}
		}
		return true
	})
}

// Stop stops the queue: no new calls, retries cancelled, and WaitIdle and Drain return.
// In-flight calls finish.
func (q *queue) Stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopped = true
	for _, s := range q.slots {
		if s.timer != nil {
			s.timer.Stop()
			s.timer = nil
		}
	}
	q.notifyLocked()
}

// Pending returns the queued (not running) tasks, for tests and diagnostics.
func (q *queue) Pending() []Task {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []Task
	for _, s := range q.slots {
		if s.pending != nil {
			out = append(out, *s.pending)
		}
	}
	return out
}
