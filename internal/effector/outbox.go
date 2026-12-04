package effector

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/sdk"
	"google.golang.org/protobuf/types/known/structpb"
)

// Status report retry backoff (independent of the plugin call retries).
const (
	DefaultReportRetryBase = time.Second
	DefaultReportRetryMax  = 5 * time.Minute
	// reportSettleTimeout bounds how long Reconcile waits for queued status reports, so it
	// sees the refs they carry without blocking on an unreachable API.
	reportSettleTimeout = 10 * time.Second
)

// ErrReportRejected is returned (wrapped) by a Reporter when the API rejected a report for
// good (a 4xx other than 401, 403, 404, 409 and 429): retrying the same report can't succeed.
var ErrReportRejected = errors.New("effector: status report rejected")

// pendingReport is a result waiting to be sent for one generation of an effect. at is when
// the plugin saw the status: every attempt sends it as observed-at.
type pendingReport struct {
	e   *Entry
	res *proto.Result
	// local is the effect's local record res carries (Store.WithLocal), settled once the API
	// accepts or rejects res.
	local *proto.Result
	at    time.Time
}

// outbox sends status reports, one effect at a time and in order:
//   - reports for an effect are sent one after the other, in the order they were made
//     (Apply's returned Result and the helper's ReportStatus calls);
//   - a report waiting to be sent is replaced by a later one (a later generation, or a later
//     report for the same generation); refs and links of the replaced one are carried over,
//     so the API ends up with what sending both would have given it;
//   - a report that fails (a network error, 401, 403, 429 or 5xx) is retried with backoff
//     until the API accepts it, answers 409 or 404, or rejects it for good (400, 422),
//     independently of the plugin call that produced it;
//   - once accepted, the report is merged into the held entry's applied block, and a final
//     status drops the effect.
type outbox struct {
	r         *Runtime
	ctx       context.Context
	base, max time.Duration
	mu        sync.Mutex
	closed    bool
	slots     map[string]*outSlot
	wg        sync.WaitGroup
	changed   chan struct{}
}

type outSlot struct {
	pending *pendingReport
	wake    chan struct{}
}

func newOutbox(r *Runtime, ctx context.Context) *outbox {
	o := &outbox{r: r, ctx: ctx, base: r.opts.ReportRetryBase, max: r.opts.ReportRetryMax, slots: map[string]*outSlot{}, changed: make(chan struct{})}
	if o.base <= 0 {
		o.base = DefaultReportRetryBase
	}
	if o.max <= 0 {
		o.max = DefaultReportRetryMax
	}
	return o
}

// submit queues a report for e's generation.
func (o *outbox) submit(e *Entry, res, local *proto.Result) {
	p := &pendingReport{e: e, res: res, local: local, at: time.Now().UTC()}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.closed {
		return
	}
	s := o.slots[e.ID()]
	if s == nil {
		s = &outSlot{pending: p, wake: make(chan struct{}, 1)}
		o.slots[e.ID()] = s
		o.wg.Add(1)
		go o.worker(e.ID(), s)
		return
	}
	s.pending = coalesce(s.pending, p)
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// coalesce returns the report to send instead of prev and next: the later generation wins
// (next when equal), with its time, carrying over the refs and links of the one it replaces.
func coalesce(prev, next *pendingReport) *pendingReport {
	if prev == nil {
		return next
	}
	if next == nil {
		return prev
	}
	win, lose := next, prev
	if prev.e.Generation() > next.e.Generation() {
		win, lose = prev, next
	}
	res := &proto.Result{Status: win.res.GetStatus(), Message: win.res.GetMessage(), Links: win.res.GetLinks(), Refs: win.res.GetRefs()}
	if len(res.Links) == 0 {
		res.Links = lose.res.GetLinks()
	}
	if lose.res.GetRefs() != nil {
		merged := map[string]*structpb.Value{}
		for k, v := range lose.res.GetRefs().GetFields() {
			merged[k] = v
		}
		for k, v := range win.res.GetRefs().GetFields() {
			merged[k] = v
		}
		res.Refs = &structpb.Struct{Fields: merged}
	}
	return &pendingReport{e: win.e, res: res, local: next.local, at: win.at} // next was made last
}

// take removes and returns the slot's pending report, or removes the slot when there is none.
func (o *outbox) take(id string, s *outSlot) *pendingReport {
	o.mu.Lock()
	defer o.mu.Unlock()
	p := s.pending
	s.pending = nil
	if p == nil {
		delete(o.slots, id)
		o.notifyLocked()
	}
	return p
}

func (o *outbox) notifyLocked() {
	close(o.changed)
	o.changed = make(chan struct{})
}

func (o *outbox) worker(id string, s *outSlot) {
	defer o.wg.Done()
	for {
		p := o.take(id, s)
		if p == nil {
			return
		}
		o.sendRecovered(s, p)
	}
}

// sendRecovered sends p (send); a panic drops p, and the worker goes on with the slot.
func (o *outbox) sendRecovered(s *outSlot, p *pendingReport) {
	defer recoverPanic(o.r.logger, "status report", nil)
	o.send(s, p)
}

// send sends p, retrying failures with backoff. A report that arrives meanwhile replaces it
// (coalesced) and is sent instead.
func (o *outbox) send(s *outSlot, p *pendingReport) {
	r := o.r
	delay := o.base
	for {
		if held := r.store.Generation(p.e.ID()); held > p.e.Generation() {
			r.logger.Debug("Dropping a report for an older generation", "effect", p.e.ID(), "generation", p.e.Generation(), "held", held)
			return
		}
		log := r.logger.With("effect", p.e.ID(), "generation", p.e.Generation(), "status", p.res.GetStatus())
		err := r.opts.Reporter.Report(o.ctx, p.e.ID(), p.e.Generation(), p.res, p.at)
		switch {
		case err == nil:
			r.accepted(p)
			return
		case errors.Is(err, ErrStaleReport):
			log.Debug("The API has a newer status or no longer holds the effect; report dropped")
			// The API is done with this generation: a final status still drops it, and
			// an effect the API no longer has (404) is dropped whatever its status.
			if isFinal(p.e, p.res.GetStatus()) || errors.Is(err, sdk.ErrEffectNotFound) {
				r.store.Remove(p.e.ID(), p.e.Generation())
			}
			return
		case errors.Is(err, ErrReportRejected):
			log.Error("The API rejected the status report; dropping it", "error", err)
			r.store.Settle(p.e.ID(), p.local) // not carried into later reports to be rejected again
			return
		}
		log.Error("Failed to report effect status; retrying", "error", err, "retry_in", delay)
		select {
		case <-o.ctx.Done():
			return
		case <-s.wake:
			o.mu.Lock()
			if s.pending != nil {
				p = coalesce(p, s.pending)
				s.pending = nil
			}
			o.mu.Unlock()
			continue // retry now with the newer report
		case <-time.After(delay):
		}
		delay = min(delay*2, o.max)
	}
}

// waitIdle waits until no report is queued or being sent, or ctx is done.
func (o *outbox) waitIdle(ctx context.Context) bool {
	for {
		o.mu.Lock()
		idle := len(o.slots) == 0
		ch := o.changed
		o.mu.Unlock()
		if idle {
			return true
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return false
		}
	}
}

// close stops accepting reports and waits for the workers (they stop when ctx is done).
func (o *outbox) close() {
	o.mu.Lock()
	o.closed = true
	o.mu.Unlock()
	o.wg.Wait()
}
