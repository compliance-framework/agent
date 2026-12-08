package effector

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ef "github.com/compliance-framework/agent/effector"
	"github.com/compliance-framework/agent/effector/proto"
	"github.com/compliance-framework/api/pkg/agentconfig"
	"github.com/hashicorp/go-hclog"
)

// fakePlugin is an in-process effector plugin that records calls.
type fakePlugin struct {
	valuePattern string // the slack-channel value_pattern ("": ^#[a-z0-9_-]+$)

	mu       sync.Mutex
	calls    []string // "Method:effectID:generation" or "Method"
	helper   ef.HelperServer
	apply    func(ctx context.Context, e map[string]any) (*proto.Result, error)
	validate []string
	onClears []string // EffectRequest.on_clear of each Apply/Clear
	// paramsSchema is the notify capability's params_schema.
	paramsSchema []byte
	params       []map[string]any // EffectRequest.params of each Apply/Clear (nil when unset)
	reconcile    func(req *proto.ReconcileRequest) *proto.ReconcileResponse
	// manifest edits the manifest Describe returns.
	manifest func(m *proto.Manifest)
	// configureErr and validateErr are what Configure and ValidateAction return as errors.
	configureErr, validateErr error
	// configure, when set, is called with the number of the Configure call (from 1) before
	// configureErr: an error it returns is Configure's.
	configure  func(n int) error
	configures int
}

func (p *fakePlugin) Params() []map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]map[string]any(nil), p.params...)
}

func (p *fakePlugin) OnClears() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.onClears...)
}

func (p *fakePlugin) record(s string) {
	p.mu.Lock()
	p.calls = append(p.calls, s)
	p.mu.Unlock()
}

func (p *fakePlugin) Calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.calls...)
}

func (p *fakePlugin) Describe(context.Context) (*proto.Manifest, error) {
	p.record("Describe")
	m := &proto.Manifest{Name: "fake", Version: "1.0.0", Capabilities: []*proto.Capability{{
		Effect:         "notify",
		DefaultOnClear: "resolve",
		RuleKinds:      []string{"state", "event"},
		TargetSchemes:  []*proto.TargetScheme{{Name: "slack-channel", ValuePattern: cmp.Or(p.valuePattern, "^#[a-z0-9_-]+$")}},
		ParamsSchema:   p.paramsSchema,
	}}}
	if p.manifest != nil {
		p.manifest(m)
	}
	return m, nil
}

func (p *fakePlugin) Configure(_ context.Context, _ *proto.ConfigureRequest, helper ef.HelperServer) (*proto.ConfigureResponse, error) {
	p.record("Configure")
	p.mu.Lock()
	p.helper = helper
	p.configures++
	n := p.configures
	p.mu.Unlock()
	if p.configure != nil {
		if err := p.configure(n); err != nil {
			return nil, err
		}
	}
	if p.configureErr != nil {
		return nil, p.configureErr
	}
	return &proto.ConfigureResponse{}, nil
}

func (p *fakePlugin) ValidateAction(_ context.Context, req *proto.ValidateActionRequest) (*proto.ValidateActionResponse, error) {
	p.record("ValidateAction:" + req.GetAction())
	if p.validateErr != nil {
		return nil, p.validateErr
	}
	return &proto.ValidateActionResponse{Errors: p.validate}, nil
}

func (p *fakePlugin) call(ctx context.Context, method string, req *proto.EffectRequest) (*proto.Result, error) {
	var doc map[string]any
	if err := json.Unmarshal(req.GetEffectDocument(), &doc); err != nil {
		return nil, err
	}
	p.record(fmt.Sprintf("%s:%v:%v", method, doc["id"], doc["generation"]))
	p.mu.Lock()
	p.onClears = append(p.onClears, req.GetOnClear())
	var params map[string]any
	if req.GetParams() != nil {
		params = req.GetParams().AsMap()
	}
	p.params = append(p.params, params)
	apply := p.apply
	p.mu.Unlock()
	if apply != nil {
		return apply(ctx, doc)
	}
	return &proto.Result{Status: ef.StatusApplied}, nil
}

func (p *fakePlugin) Apply(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	return p.call(ctx, MethodApply, req)
}

func (p *fakePlugin) Clear(ctx context.Context, req *proto.EffectRequest) (*proto.Result, error) {
	return p.call(ctx, MethodClear, req)
}

func (p *fakePlugin) Reconcile(_ context.Context, req *proto.ReconcileRequest) (*proto.ReconcileResponse, error) {
	p.record(fmt.Sprintf("Reconcile:%d", len(req.GetEffects())))
	p.mu.Lock()
	reconcile := p.reconcile
	p.mu.Unlock()
	if reconcile != nil {
		return reconcile(req), nil
	}
	return &proto.ReconcileResponse{}, nil
}

type fakeProc struct {
	exited atomic.Bool
	hang   atomic.Bool // Ping blocks until the process is killed
}

func (p *fakeProc) Exited() bool { return p.exited.Load() }
func (p *fakeProc) Ping() error {
	for p.hang.Load() && !p.exited.Load() {
		time.Sleep(time.Millisecond)
	}
	if p.exited.Load() {
		return fmt.Errorf("exited")
	}
	return nil
}
func (p *fakeProc) Kill() { p.exited.Store(true) }

// fakeLauncher launches fakePlugins; every launch shares plugin (a new process of the same
// plugin binary), or byName's plugin for the spec's name. With distinct, each launch's
// client is a distinct Plugin over it, as GoPluginLauncher's are, so Supervisor.Gone tells a
// call on a replaced process from one on the current process.
type fakeLauncher struct {
	plugin   *fakePlugin
	byName   map[string]*fakePlugin
	distinct bool
	mu       sync.Mutex
	procs    []*fakeProc
	launches int
	failNext int // the next failNext launches fail
}

func (l *fakeLauncher) FailNext(n int) {
	l.mu.Lock()
	l.failNext = n
	l.mu.Unlock()
}

func (l *fakeLauncher) Launch(_ context.Context, spec *PluginSpec, _ hclog.Logger) (Plugin, Process, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failNext > 0 {
		l.failNext--
		return nil, nil, fmt.Errorf("launch failed")
	}
	l.launches++
	p := &fakeProc{}
	l.procs = append(l.procs, p)
	plugin, ok := l.byName[spec.Name]
	if !ok {
		plugin = l.plugin
	}
	if l.distinct {
		return &launchedPlugin{plugin}, p, nil
	}
	return plugin, p, nil
}

// launchedPlugin is one launch's client of a shared fakePlugin (fakeLauncher.distinct).
type launchedPlugin struct{ *fakePlugin }

func (l *fakeLauncher) lastProc() *fakeProc {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.procs[len(l.procs)-1]
}

func (l *fakeLauncher) Launches() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.launches
}

// recordingReporter records reports.
type recordingReporter struct {
	mu      sync.Mutex
	reports []string // "id:gen:status:message"
	err     error
}

func (r *recordingReporter) Report(_ context.Context, id string, gen int64, res *proto.Result, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports = append(r.reports, fmt.Sprintf("%s:%d:%s:%s", id, gen, res.GetStatus(), res.GetMessage()))
	return r.err
}

func (r *recordingReporter) Reports() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reports...)
}

func countPrefix(list []string, prefix string) int {
	n := 0
	for _, s := range list {
		if strings.HasPrefix(s, prefix) {
			n++
		}
	}
	return n
}

func testPluginConfig() (*agentconfig.Effector, map[string]*agentconfig.Plugin) {
	block := &agentconfig.Effector{Listen: "127.0.0.1:0", PublicURL: "https://agent.example.test"}
	plugins := map[string]*agentconfig.Plugin{
		"slack": {
			Type:   agentconfig.PluginTypeEffector,
			Source: "./fake",
			Config: map[string]string{"token": "t"},
			Actions: map[string]agentconfig.Action{
				"notify-platform": {
					Effect:  "notify",
					Targets: agentconfig.ActionTargets{Include: []string{"slack-channel:#platform-*"}, Exclude: []string{"slack-channel:#platform-exec"}},
					Config:  map[string]any{"template": "short", "n": 3},
				},
			},
		},
	}
	return block, plugins
}

func testConfig(t *testing.T) *Config {
	t.Helper()
	block, plugins := testPluginConfig()
	cfg, err := BuildConfig(block, plugins, "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
