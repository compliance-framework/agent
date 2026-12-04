package effector

import (
	"context"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestQueue_NewestGenerationWinsAndPerEffectSerialization(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	var ran []Task
	var concurrent, maxConcurrent atomic.Int32
	q := newQueue(t.Context(), 4, func(_ context.Context, task Task) bool {
		n := concurrent.Add(1)
		defer concurrent.Add(-1)
		for {
			m := maxConcurrent.Load()
			if n <= m || maxConcurrent.CompareAndSwap(m, n) {
				break
			}
		}
		if task.Generation == 1 {
			<-release
		}
		mu.Lock()
		ran = append(ran, task)
		mu.Unlock()
		return false
	}, &sync.RWMutex{})

	q.Enqueue(Task{"e1", 1}) // starts running, blocks
	waitUntil(t, "gen 1 running", func() bool { return concurrent.Load() == 1 })
	q.Enqueue(Task{"e1", 2}) // queued behind the running one
	q.Enqueue(Task{"e1", 3}) // replaces gen 2
	q.Enqueue(Task{"e1", 2}) // older than queued: dropped
	if got := q.Pending(); len(got) != 1 || got[0].Generation != 3 {
		t.Fatalf("pending = %v, want only gen 3", got)
	}
	close(release)
	if !q.WaitIdle(t.Context()) {
		t.Fatal("not idle")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ran) != 2 || ran[0].Generation != 1 || ran[1].Generation != 3 {
		t.Fatalf("ran = %v, want gen 1 then 3", ran)
	}
	if maxConcurrent.Load() != 1 {
		t.Fatalf("calls for one effect overlapped: %d", maxConcurrent.Load())
	}
}

func TestQueue_ConcurrencyCap(t *testing.T) {
	release := make(chan struct{})
	var concurrent, maxConcurrent atomic.Int32
	q := newQueue(t.Context(), 2, func(context.Context, Task) bool {
		n := concurrent.Add(1)
		for {
			m := maxConcurrent.Load()
			if n <= m || maxConcurrent.CompareAndSwap(m, n) {
				break
			}
		}
		<-release
		concurrent.Add(-1)
		return false
	}, &sync.RWMutex{})
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		q.Enqueue(Task{id, 1})
	}
	waitUntil(t, "two running", func() bool { return concurrent.Load() == 2 })
	time.Sleep(20 * time.Millisecond)
	if concurrent.Load() != 2 {
		t.Fatalf("running = %d, want the cap 2", concurrent.Load())
	}
	close(release)
	q.WaitIdle(t.Context())
	if maxConcurrent.Load() != 2 {
		t.Fatalf("max concurrent = %d, want 2", maxConcurrent.Load())
	}
}

func TestQueue_RetryWithBackoffUntilSuccessOrNewerGeneration(t *testing.T) {
	var attempts atomic.Int32
	var times []time.Time
	var mu sync.Mutex
	q := newQueue(t.Context(), 1, func(_ context.Context, task Task) bool {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		return attempts.Add(1) < 4 // fail three times
	}, &sync.RWMutex{})
	q.retryBase = 20 * time.Millisecond
	q.retryMax = 50 * time.Millisecond
	q.Enqueue(Task{"e1", 1})
	waitUntil(t, "four attempts", func() bool { return attempts.Load() == 4 })
	mu.Lock()
	gaps := []time.Duration{times[1].Sub(times[0]), times[2].Sub(times[1]), times[3].Sub(times[2])}
	mu.Unlock()
	if gaps[0] < 20*time.Millisecond || gaps[1] < 40*time.Millisecond || gaps[2] < 50*time.Millisecond {
		t.Fatalf("backoff gaps = %v, want >= 20ms, 40ms, 50ms (capped)", gaps)
	}

	// A newer generation replaces a pending retry.
	var gens []int64
	q2 := newQueue(t.Context(), 1, func(_ context.Context, task Task) bool {
		mu.Lock()
		gens = append(gens, task.Generation)
		mu.Unlock()
		return task.Generation == 1
	}, &sync.RWMutex{})
	q2.retryBase = time.Hour
	q2.Enqueue(Task{"e1", 1})
	waitUntil(t, "first attempt", func() bool { mu.Lock(); defer mu.Unlock(); return len(gens) == 1 })
	q2.Enqueue(Task{"e1", 2})
	waitUntil(t, "gen 2", func() bool { mu.Lock(); defer mu.Unlock(); return len(gens) == 2 })
	mu.Lock()
	if gens[1] != 2 {
		t.Fatalf("gens = %v", gens)
	}
	mu.Unlock()
	q2.Stop()
}

func TestQueue_PauseDrainResume(t *testing.T) {
	var ran atomic.Int32
	q := newQueue(t.Context(), 1, func(context.Context, Task) bool { ran.Add(1); return false }, &sync.RWMutex{})
	q.Pause()
	q.Enqueue(Task{"a", 1})
	time.Sleep(20 * time.Millisecond)
	if ran.Load() != 0 {
		t.Fatal("ran while paused")
	}
	if !q.Drain(t.Context()) {
		t.Fatal("drain")
	}
	q.Resume()
	q.WaitIdle(t.Context())
	if ran.Load() != 1 {
		t.Fatalf("ran = %d", ran.Load())
	}
}

func TestQueue_GateExcludesReconcile(t *testing.T) {
	gate := &sync.RWMutex{}
	started := make(chan struct{})
	release := make(chan struct{})
	q := newQueue(t.Context(), 1, func(context.Context, Task) bool {
		close(started)
		<-release
		return false
	}, gate)
	q.Enqueue(Task{"a", 1})
	<-started
	if gate.TryLock() {
		t.Fatal("reconcile could start while a call is in flight")
	}
	close(release)
	q.WaitIdle(t.Context())
	if !gate.TryLock() {
		t.Fatal("gate still held after the call")
	}
	gate.Unlock()
}

// TestQueue_EnqueueOwedLeavesCallsInHand: an owed call for a generation already running,
// queued or waiting for its retry adds nothing; one for a newer generation, or an effect the
// queue has nothing for, is queued.
func TestQueue_EnqueueOwedLeavesCallsInHand(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	runs := map[Task]int{}
	q := newQueue(t.Context(), 4, func(_ context.Context, task Task) bool {
		if task.EffectID == "e1" && task.Generation == 1 {
			<-release
		}
		mu.Lock()
		runs[task]++
		mu.Unlock()
		return task.EffectID == "e3" // e3 fails: retried after an hour
	}, &sync.RWMutex{})
	q.retryBase = time.Hour

	q.Enqueue(Task{"e1", 1})
	waitUntil(t, "e1 running", func() bool { return len(q.Pending()) == 0 })
	q.EnqueueOwed(Task{"e1", 1}, nil) // running
	q.Enqueue(Task{"e3", 1})
	waitUntil(t, "e3 waiting for its retry", func() bool { mu.Lock(); defer mu.Unlock(); return runs[Task{"e3", 1}] == 1 })
	q.EnqueueOwed(Task{"e3", 1}, nil) // waiting for its retry
	q.Pause()
	q.Enqueue(Task{"e2", 1})
	q.EnqueueOwed(Task{"e2", 1}, nil) // queued
	q.EnqueueOwed(Task{"e4", 1}, nil) // nothing in hand: queued
	q.Resume()
	close(release)
	q.EnqueueOwed(Task{"e1", 2}, nil) // newer: queued
	waitUntil(t, "idle", func() bool { mu.Lock(); defer mu.Unlock(); return runs[Task{"e1", 2}] == 1 && runs[Task{"e4", 1}] == 1 })
	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, map[Task]int{{"e1", 1}: 1, {"e1", 2}: 1, {"e2", 1}: 1, {"e3", 1}: 1, {"e4", 1}: 1}, runs)
}

// TestQueue_StoppedQueueIsIdle: once stopped, a queue is idle for WaitIdle and Drain, and
// Stop wakes their waiters, though it still holds a queued task it will never run (Y5).
func TestQueue_StoppedQueueIsIdle(t *testing.T) {
	release := make(chan struct{})
	q := newQueue(t.Context(), 1, func(context.Context, Task) bool { <-release; return false }, &sync.RWMutex{})
	q.Enqueue(Task{"e1", 1}) // runs, blocks
	q.Enqueue(Task{"e2", 1}) // queued
	idle := make(chan bool, 1)
	go func() { idle <- q.WaitIdle(t.Context()) }()
	q.Pause()
	q.Stop()
	select {
	case ok := <-idle:
		assert.True(t, ok)
	case <-time.After(5 * time.Second):
		t.Fatal("WaitIdle didn't return for the stopped queue")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	assert.True(t, q.Drain(ctx), "Drain waited for the stopped queue's call")
	close(release)
	assert.Len(t, q.Pending(), 1, "e2 is never run")
}

// TestQueue_EnqueueOwedAsksWhetherTheCallIsStillOwed: with nothing in hand for the effect,
// an owed call is queued only if owed says so. A call that has finished recorded what it
// produced before the queue let it go, so owed sees it and the call isn't made twice.
func TestQueue_EnqueueOwedAsksWhetherTheCallIsStillOwed(t *testing.T) {
	var produced atomic.Bool
	var runs atomic.Int32
	q := newQueue(t.Context(), 1, func(context.Context, Task) bool {
		runs.Add(1)
		produced.Store(true) // as execFor merges the result before returning
		return false
	}, &sync.RWMutex{})
	q.Enqueue(Task{"e1", 1})
	waitUntil(t, "e1 done", func() bool { return runs.Load() == 1 && q.WaitIdle(t.Context()) })
	q.EnqueueOwed(Task{"e1", 1}, func() bool { return !produced.Load() })
	q.EnqueueOwed(Task{"e2", 1}, func() bool { return true })
	waitUntil(t, "e2 done", func() bool { return runs.Load() == 2 })
	time.Sleep(20 * time.Millisecond)
	assert.EqualValues(t, 2, runs.Load(), "e1 isn't run again")
}

// TestQueue_ConcurrentEnqueueOwedRunsTheCallOnce: two callers owing an effect the same call
// at once (a configuration change and a task moved off another plugin) queue it once: the
// slot checks, owed and the enqueue happen under one hold of the lock, so the second sees
// the first's call queued or running, or owed false once it has run.
func TestQueue_ConcurrentEnqueueOwedRunsTheCallOnce(t *testing.T) {
	const effects = 3000
	var mu sync.Mutex
	runs := map[string]int{}
	exec := func(_ context.Context, tk Task) bool {
		time.Sleep(20 * time.Microsecond)
		mu.Lock()
		runs[tk.EffectID]++
		mu.Unlock()
		return false
	}
	q := newQueue(t.Context(), 64, exec, &sync.RWMutex{})
	for i := range effects {
		tk := Task{EffectID: strconv.Itoa(i), Generation: 1}
		owed := func() bool {
			mu.Lock()
			defer mu.Unlock()
			return runs[tk.EffectID] == 0
		}
		var start, wg sync.WaitGroup
		start.Add(1)
		for range 2 {
			wg.Go(func() {
				start.Wait()
				q.EnqueueOwed(tk, owed)
			})
		}
		start.Done()
		wg.Wait()
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	require.True(t, q.WaitIdle(ctx))
	twice := 0
	mu.Lock()
	for _, n := range runs {
		if n > 1 {
			twice++
		}
	}
	assert.Len(t, runs, effects)
	mu.Unlock()
	assert.Zero(t, twice, "%d of %d effects ran more than once", twice, effects)
}
