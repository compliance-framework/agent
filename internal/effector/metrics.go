package effector

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
)

// Metrics are the effector runtime's Prometheus metrics (plugin-runtime.md#the-listener).
// A nil *Metrics records nothing.
type Metrics struct {
	Registry *prometheus.Registry

	deliveries  prometheus.Counter
	rejected    *prometheus.CounterVec
	calls       *prometheus.CounterVec
	callLatency *prometheus.HistogramVec
	restarts    *prometheus.CounterVec
	startFails  *prometheus.CounterVec
	tooLarge    *prometheus.CounterVec
}

// heldCollector exports ccf_effector_effects_held, counted when the metrics are scraped
// instead of on every delivery (a count walks every held effect).
type heldCollector struct {
	desc *prometheus.Desc
	held func() map[string]int
}

func (c heldCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c heldCollector) Collect(ch chan<- prometheus.Metric) {
	for plugin, n := range c.held() {
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, float64(n), plugin)
	}
}

// NewMetrics registers the metrics in a new registry (with the Go and process collectors).
// lastContact returns the time of the last successful API call (zero if none yet); held
// returns the effects held in memory by plugin, called on each scrape.
func NewMetrics(lastContact func() time.Time, held func() map[string]int) *Metrics {
	m := &Metrics{
		Registry: prometheus.NewRegistry(),
		deliveries: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "ccf_effector_deliveries_received_total",
			Help: "Deliveries received on /v1/webhook.",
		}),
		rejected: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ccf_effector_deliveries_rejected_total",
			Help: "Deliveries answered with an error, by reason.",
		}, []string{"reason"}),
		calls: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ccf_effector_plugin_calls_total",
			Help: "Calls into effector plugins, by plugin, method and result.",
		}, []string{"plugin", "method", "result"}),
		callLatency: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "ccf_effector_plugin_call_duration_seconds",
			Help:    "Latency of calls into effector plugins.",
			Buckets: prometheus.ExponentialBuckets(0.01, 4, 9),
		}, []string{"plugin", "method"}),
		restarts: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ccf_effector_plugin_restarts_total",
			Help: "Effector plugin restarts after a crash or a failed ping.",
		}, []string{"plugin"}),
		startFails: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ccf_effector_plugin_start_failures_total",
			Help: "Effector plugin starts and restarts that failed and are retried with backoff: a Configure error at startup that isn't InvalidArgument, and each failed restart.",
		}, []string{"plugin"}),
		tooLarge: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "ccf_effector_messages_too_large_total",
			Help: "Reconcile requests and ListEffects answers not sent because they are over the gRPC message cap, by plugin and method.",
		}, []string{"plugin", "method"}),
	}
	since := prometheus.NewGaugeFunc(prometheus.GaugeOpts{
		Name: "ccf_effector_api_last_contact_age_seconds",
		Help: "Seconds since the last successful call to the CCF API (-1 before the first).",
	}, func() float64 {
		t := lastContact()
		if t.IsZero() {
			return -1
		}
		return time.Since(t).Seconds()
	})
	heldEffects := heldCollector{
		desc: prometheus.NewDesc("ccf_effector_effects_held", "Effects held in memory, by plugin.", []string{"plugin"}, nil),
		held: held,
	}
	m.Registry.MustRegister(m.deliveries, m.rejected, m.calls, m.callLatency, heldEffects, m.restarts, m.startFails, m.tooLarge, since,
		collectors.NewGoCollector(), collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	return m
}

func (m *Metrics) delivery() {
	if m != nil {
		m.deliveries.Inc()
	}
}

func (m *Metrics) reject(reason string) {
	if m != nil {
		m.rejected.WithLabelValues(reason).Inc()
	}
}

func (m *Metrics) call(plugin, method, result string, d time.Duration) {
	if m != nil {
		m.calls.WithLabelValues(plugin, method, result).Inc()
		m.callLatency.WithLabelValues(plugin, method).Observe(d.Seconds())
	}
}

func (m *Metrics) messageTooLarge(plugin, method string) {
	if m != nil {
		m.tooLarge.WithLabelValues(plugin, method).Inc()
	}
}

func (m *Metrics) pluginRestart(plugin string) {
	if m != nil {
		m.restarts.WithLabelValues(plugin).Inc()
	}
}

func (m *Metrics) pluginStartFailure(plugin string) {
	if m != nil {
		m.startFails.WithLabelValues(plugin).Inc()
	}
}
