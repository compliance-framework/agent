package effector

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registrationAPI records registrations: how many run at once, and the excludes of
// notify-platform in each body the API took, in order. Register fails while fail is set, and
// the next one waits for block when it is set.
type registrationAPI struct {
	nopAPI
	mu          sync.Mutex
	fail        error
	block       chan struct{}
	calls       int
	inFlight    int
	maxInFlight int
	committed   [][]string
}

func (a *registrationAPI) Register(ctx context.Context, _ uuid.UUID, reg sdktypes.EffectorRegistration) (*sdktypes.EffectorRegistrationResult, error) {
	a.mu.Lock()
	a.calls++
	a.inFlight++
	a.maxInFlight = max(a.maxInFlight, a.inFlight)
	block, fail := a.block, a.fail
	a.block = nil
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.inFlight--
		a.mu.Unlock()
	}()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	time.Sleep(2 * time.Millisecond) // a request takes time: concurrent loops overlap
	if fail != nil {
		return nil, fail
	}
	var excludes []string
	for _, act := range reg.Actions {
		if act.Name == "notify-platform" {
			excludes = slices.Clone(act.Targets.Exclude)
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.committed = append(a.committed, excludes)
	return &sdktypes.EffectorRegistrationResult{Revision: int64(len(a.committed))}, nil
}

func (a *registrationAPI) set(fn func(a *registrationAPI)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fn(a)
}

func (a *registrationAPI) last() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.committed) == 0 {
		return nil
	}
	return a.committed[len(a.committed)-1]
}

// excluding is the test config with extra excludes on notify-platform.
func excluding(t *testing.T, extra ...string) *Config {
	t.Helper()
	block, plugins := testPluginConfig()
	act := plugins["slack"].Actions["notify-platform"]
	act.Targets.Exclude = append(act.Targets.Exclude, extra...)
	plugins["slack"].Actions["notify-platform"] = act
	cfg, err := BuildConfig(block, plugins, "test", nil)
	require.NoError(t, err)
	return cfg
}

func newRegistrationRuntime(t *testing.T, api *registrationAPI) *Runtime {
	t.Helper()
	return newRegistrationRuntimeWith(t, api, &fakePlugin{}, 5*time.Millisecond, 20*time.Millisecond)
}

// newRegistrationRuntimeWith starts a runtime over p whose failed registrations are retried
// after base, doubling up to max.
func newRegistrationRuntimeWith(t *testing.T, api *registrationAPI, p *fakePlugin, base, max time.Duration) *Runtime {
	t.Helper()
	r := New(Options{
		Launcher: &fakeLauncher{plugin: p}, API: func() API { return api }, InstanceID: uuid.New(),
		BootstrapRetryBase: base, BootstrapRetryMax: max,
		SkipListenerForTests: true, DisableReconcileTimers: true,
	})
	require.NoError(t, r.Apply(t.Context(), testConfig(t)))
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	waitUntil(t, "ready", r.Ready)
	return r
}

// TestRuntime_ConfigChangesShareOneRegistrationLoop: configuration changes while the API
// refuses registrations don't start a loop each. One registration is in flight at a time,
// and once the API takes them the last body it took is the latest configuration.
func TestRuntime_ConfigChangesShareOneRegistrationLoop(t *testing.T) {
	api := &registrationAPI{}
	r := newRegistrationRuntime(t, api)
	api.set(func(a *registrationAPI) { a.fail = errors.New("API 503") })
	var latest []string
	for _, x := range []string{"b", "c", "d", "e", "f"} {
		cfg := excluding(t, "slack-channel:#platform-"+x)
		latest = cfg.Plugins["slack"].Actions["notify-platform"].Exclude
		require.NoError(t, r.Apply(t.Context(), cfg))
		time.Sleep(20 * time.Millisecond) // retries
	}
	api.set(func(a *registrationAPI) { a.fail = nil })
	waitUntil(t, "the latest configuration registered", func() bool { return slices.Equal(api.last(), latest) })
	time.Sleep(50 * time.Millisecond) // nothing older lands after it
	assert.Equal(t, latest, api.last())
	api.set(func(a *registrationAPI) {
		assert.Equal(t, 1, a.maxInFlight, "one registration at a time")
	})
}

// TestRuntime_NewerRegistrationLandsLast: a configuration change while a registration is in
// flight is registered after it, so the API ends up with the newer body.
func TestRuntime_NewerRegistrationLandsLast(t *testing.T) {
	api := &registrationAPI{}
	r := newRegistrationRuntime(t, api)
	release := make(chan struct{})
	api.set(func(a *registrationAPI) { a.block = release })

	require.NoError(t, r.Apply(t.Context(), excluding(t, "slack-channel:#platform-a")))
	waitUntil(t, "a registration in flight", func() bool {
		api.mu.Lock()
		defer api.mu.Unlock()
		return api.inFlight == 1
	})
	newer := excluding(t, "slack-channel:#platform-a", "slack-channel:#platform-b")
	require.NoError(t, r.Apply(t.Context(), newer))
	time.Sleep(20 * time.Millisecond)
	close(release)
	want := newer.Plugins["slack"].Actions["notify-platform"].Exclude
	waitUntil(t, "the newer body registered", func() bool { return slices.Equal(api.last(), want) })
	time.Sleep(50 * time.Millisecond)
	assert.Equal(t, want, api.last(), "the older body never lands after the newer one")
	api.set(func(a *registrationAPI) { assert.Equal(t, 1, a.maxInFlight) })
}

// TestRuntime_NoRegistrationWhilePluginChanges: the worker doesn't register while a plugin
// is being restarted for a configuration change (its manifest would be missing from the
// body); it registers once the change is over.
func TestRuntime_NoRegistrationWhilePluginChanges(t *testing.T) {
	api := &registrationAPI{}
	r := newRegistrationRuntime(t, api)
	calls := func() int {
		api.mu.Lock()
		defer api.mu.Unlock()
		return api.calls
	}
	before := calls()
	rt := r.plugin("slack")
	rt.changing.Store(true)
	r.requestRegistration(nil)
	time.Sleep(4 * changingPoll)
	assert.Equal(t, before, calls(), "no registration while the plugin changes")
	rt.changing.Store(false)
	waitUntil(t, "registered after the change", func() bool { return calls() == before+1 })
}

func (a *registrationAPI) Calls() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls
}

// TestRuntime_NewerConfigEndsTheRegistrationBackoff: a configuration change while the worker
// waits to retry a failed registration is sent at once, not after the backoff (an hour here).
func TestRuntime_NewerConfigEndsTheRegistrationBackoff(t *testing.T) {
	api := &registrationAPI{}
	r := newRegistrationRuntimeWith(t, api, &fakePlugin{}, time.Hour, time.Hour)
	api.set(func(a *registrationAPI) { a.fail = errors.New("API 503") })
	before := api.Calls()
	require.NoError(t, r.Apply(t.Context(), excluding(t, "slack-channel:#platform-b")))
	waitUntil(t, "the failed registration", func() bool { return api.Calls() > before })

	api.set(func(a *registrationAPI) { a.fail = nil })
	cfg := excluding(t, "slack-channel:#platform-c")
	require.NoError(t, r.Apply(t.Context(), cfg))
	waitUntil(t, "the newer configuration registered during the backoff", func() bool {
		return slices.Equal(api.last(), cfg.Plugins["slack"].Actions["notify-platform"].Exclude)
	})
}

// TestRuntime_ChangeRegisteredAfterFailuresIsReconciled: a configuration change whose
// registration fails at first still reconciles its plugin once a registration succeeds.
func TestRuntime_ChangeRegisteredAfterFailuresIsReconciled(t *testing.T) {
	api := &registrationAPI{}
	p := &fakePlugin{}
	r := newRegistrationRuntimeWith(t, api, p, 5*time.Millisecond, 20*time.Millisecond)
	reconciles := func() int { return countPrefix(p.Calls(), "Reconcile") }
	reconciled := reconciles()
	api.set(func(a *registrationAPI) { a.fail = errors.New("API 503") })
	before := api.Calls()
	require.NoError(t, r.Apply(t.Context(), excluding(t, "slack-channel:#platform-b")))
	waitUntil(t, "two failed registrations", func() bool { return api.Calls() >= before+2 })
	assert.Equal(t, reconciled, reconciles(), "not reconciled before the change is registered")

	api.set(func(a *registrationAPI) { a.fail = nil })
	waitUntil(t, "the changed plugin reconciled", func() bool { return reconciles() > reconciled })
}
