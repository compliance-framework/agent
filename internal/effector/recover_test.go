package effector

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/hashicorp/go-hclog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// A panic the runtime recovers from fails the tests (recovered), rather than only being
// logged.
func init() {
	recovered = func(v any) { panic(fmt.Sprintf("recovered panic: %v", v)) }
}

// TestRuntime_ActionAddedDuringListEffectsOrReconcile: ListEffects and Reconcile read the
// registry once (Y1). A configuration change adding an action between two reads gave an
// entry of that action and no spec for it, and the nil spec crashed the agent. The probe's
// interleaving: a held effect of an action that appears and disappears again while the
// plugin calls ListEffects and the runtime reconciles. The registry is swapped as a
// configuration change swaps it, faster than real changes go, to hit the window every run.
func TestRuntime_ActionAddedDuringListEffectsOrReconcile(t *testing.T) {
	p := &fakePlugin{}
	r, _ := newTestRuntime(t, p, nil)
	block, plugins := testPluginConfig()
	plugins["slack"].Actions["notify-ops"] = agentconfig.Action{Effect: "notify", Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#ops*"}}}
	withOps, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	ops, err := ParseEntry([]byte(`{"id":"ops-1","generation":1,"transition":"activated","state":"active",` +
		`"rule":{"id":"r1","name":"Rule","kind":"state"},"action":{"rule-action-id":"ra2","effector-action":"notify-ops","effect":"notify"},` +
		`"target":{"identity":"slack-channel:#ops"},"trigger":{"source":"evidence","subjects":[]},"exceptions":[]}`))
	require.NoError(t, err)
	require.Equal(t, http.StatusGone, r.Accept(ops).Status, "held while the action is unknown")
	p.mu.Lock()
	helper := p.helper
	p.mu.Unlock()
	// entriesFor reads only the registry it is given.
	assert.Len(t, r.entriesFor(NewRegistry(withOps), "slack"), 1)

	var panics atomic.Int64
	var first atomic.Value
	guard := func(call func()) {
		defer func() {
			if v := recover(); v != nil {
				panics.Add(1)
				first.CompareAndSwap(nil, fmt.Sprint(v)+"\n"+string(debug.Stack()))
			}
		}()
		call()
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if i == 0 {
					guard(func() { r.Reconcile(context.Background(), "slack", false) })
				} else {
					guard(func() { _, _ = helper.ListEffects(context.Background(), &proto.ListEffectsRequest{}) })
				}
			}
		})
	}
	regs := []*Registry{NewRegistry(testConfig(t)), NewRegistry(withOps)}
	deadline := time.Now().Add(time.Second)
	for i := 0; time.Now().Before(deadline) && panics.Load() == 0; i++ {
		r.registry.Store(regs[i%2])
	}
	close(stop)
	wg.Wait()
	if v := first.Load(); v != nil {
		t.Fatalf("%d panics, the first: %v", panics.Load(), v)
	}
}

// TestRecoverPanic: a panic in a helper RPC answers Internal, and one in background work
// ends that work only; both are logged with their stack.
func TestRecoverPanic(t *testing.T) {
	var got []any
	prev := recovered
	recovered = func(v any) { got = append(got, v) }
	t.Cleanup(func() { recovered = prev })
	var logs bytes.Buffer
	logger := hclog.New(&hclog.LoggerOptions{Output: &logs, Level: hclog.Error})

	rpc := func() (_ *proto.ListEffectsResponse, err error) {
		defer recoverPanic(logger, "EffectorHelper.ListEffects", &err)
		var a *ActionSpec
		return &proto.ListEffectsResponse{Effects: []*proto.EffectRequest{{Action: a.Name}}}, nil // a nil spec, as Y1's
	}
	resp, err := rpc()
	assert.Nil(t, resp)
	assert.Equal(t, codes.Internal, status.Code(err))
	assert.Contains(t, logs.String(), "EffectorHelper.ListEffects")
	assert.Contains(t, logs.String(), "recover_test.go", "the stack")

	r := New(Options{Logger: logger})
	done := make(chan struct{})
	require.True(t, r.goBackground(func() { defer close(done); panic("boom") }))
	<-done
	r.bg.Wait() // Shutdown's wait ends
	assert.Len(t, got, 2)
	assert.Equal(t, "boom", got[1])
}
