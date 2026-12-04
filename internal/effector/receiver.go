package effector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/hashicorp/go-hclog"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"golang.org/x/sync/semaphore"
)

// Listener limits (docs/configuration.md "Request limits").
const (
	// MaxWebhookBytes bounds a delivery body.
	MaxWebhookBytes = 10 << 20
	// DefaultBodyBudget bounds the delivery bodies being read at once, counted by their
	// Content-Length (MaxWebhookBytes when unknown). A request that doesn't fit is answered
	// 503 before its body is read; the API retries it.
	DefaultBodyBudget = 64 << 20
	// DefaultMaxConnections bounds the listener's open connections. Past it, new connections
	// wait in the kernel's accept queue until one closes.
	DefaultMaxConnections = 256
)

// webhookBody is a delivery; effect is kept raw: it is the effect document plugins get.
type webhookBody struct {
	Type      string          `json:"type"`
	AgentID   string          `json:"agent-id,omitempty"`
	Challenge string          `json:"challenge,omitempty"`
	Effect    json.RawMessage `json:"effect,omitempty"`
}

// DeliveryOutcome is the answer to a delivery, as an HTTP status code
// (wire-interface.md "Responses and retries").
type DeliveryOutcome struct {
	Status int
	Reason string // log reason (and metric label) for non-2xx
}

// Deliveries is what the listener hands verified effects to: the runtime.
type Deliveries interface {
	// Accept checks a delivered effect and queues it, or says why not.
	Accept(e *Entry) DeliveryOutcome
	// Ready reports whether startup completed (/readyz).
	Ready() bool
}

// Receiver is the effector listener: POST /v1/webhook, GET /healthz, /readyz and, with
// Metrics, /metrics.
type Receiver struct {
	Deliveries Deliveries
	Verifier   *Verifier
	Metrics    *Metrics // nil: no /metrics, nothing counted
	Logger     hclog.Logger

	// bodyBudget and maxConns override DefaultBodyBudget and DefaultMaxConnections (tests).
	bodyBudget int64
	maxConns   int
	bodiesOnce sync.Once
	bodies     *semaphore.Weighted

	srv  *http.Server
	addr net.Addr
	done chan struct{}
}

// bodySemaphore is the budget of delivery bytes read at once.
func (rc *Receiver) bodySemaphore() *semaphore.Weighted {
	rc.bodiesOnce.Do(func() {
		n := rc.bodyBudget
		if n <= 0 {
			n = DefaultBodyBudget
		}
		rc.bodies = semaphore.NewWeighted(n)
	})
	return rc.bodies
}

// Handler serves the listener's routes.
func (rc *Receiver) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/webhook", rc.webhook)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, _ *http.Request) {
		if rc.Deliveries.Ready() {
			writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
			return
		}
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not-ready"})
	})
	if rc.Metrics != nil {
		mux.Handle("GET /metrics", promhttp.HandlerFor(rc.Metrics.Registry, promhttp.HandlerOpts{}))
	}
	return protocolHeader(mux)
}

// protocolHeader sets ccf-effector-protocol: 1 on every response.
func protocolHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(sdktypes.EffectorProtocolHeader, sdktypes.EffectorProtocolVersion)
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (rc *Receiver) logger() hclog.Logger {
	if rc.Logger == nil {
		return hclog.NewNullLogger()
	}
	return rc.Logger
}

// reject answers an error and counts it.
func (rc *Receiver) reject(w http.ResponseWriter, code int, reason, message string) {
	rc.Metrics.reject(reason)
	rc.logger().Debug("Delivery rejected", "status", code, "reason", reason, "message", message)
	writeJSON(w, code, map[string]string{"error": reason, "message": message})
}

func (rc *Receiver) webhook(w http.ResponseWriter, r *http.Request) {
	rc.Metrics.delivery()
	if v := r.Header.Get(sdktypes.EffectorProtocolHeader); v != "" && v != sdktypes.EffectorProtocolVersion {
		rc.reject(w, http.StatusBadRequest, "unsupported-protocol", "unsupported "+sdktypes.EffectorProtocolHeader+" "+v)
		return
	}
	if r.ContentLength > MaxWebhookBytes {
		rc.reject(w, http.StatusRequestEntityTooLarge, "too-large", "body exceeds 10 MiB")
		return
	}
	// Everything that can be checked without the body is, before reading it: an unsigned
	// request is refused unread.
	id := r.Header.Get(HeaderWebhookID)
	check, err := rc.Verifier.Precheck(id, r.Header.Get(HeaderWebhookTimestamp), r.Header.Get(HeaderWebhookSignature))
	if err != nil {
		rc.rejectUnverified(w, err)
		return
	}
	weight := r.ContentLength
	if weight < 0 {
		weight = MaxWebhookBytes
	}
	bodies := rc.bodySemaphore()
	if !bodies.TryAcquire(weight) {
		w.Header().Set("Retry-After", "1")
		rc.reject(w, http.StatusServiceUnavailable, "busy", "too many deliveries being read; retry")
		return
	}
	defer bodies.Release(weight)
	signed, err := readSigned(r.Body, check.Prefix, r.ContentLength)
	if err != nil {
		rc.reject(w, http.StatusBadRequest, "unreadable-body", err.Error())
		return
	}
	if len(signed)-len(check.Prefix) > MaxWebhookBytes {
		rc.reject(w, http.StatusRequestEntityTooLarge, "too-large", "body exceeds 10 MiB")
		return
	}
	if err := check.Verify(signed); err != nil {
		rc.rejectUnverified(w, err)
		return
	}
	body := signed[len(check.Prefix):]
	var msg webhookBody
	if err := json.Unmarshal(body, &msg); err != nil {
		rc.reject(w, http.StatusBadRequest, "malformed-body", err.Error())
		return
	}
	if msg.Type != sdktypes.EffectorEventVerify && rc.Verifier.Seen(id) {
		// At-least-once: an accepted delivery repeated. Nothing to do. A repeated
		// effector.verify is answered again: the API is waiting for the challenge.
		writeJSON(w, http.StatusOK, map[string]string{"status": "duplicate"})
		return
	}
	switch msg.Type {
	case sdktypes.EffectorEventVerify:
		rc.Verifier.Remember(id)
		rc.logger().Info("Answered effector.verify")
		writeJSON(w, http.StatusOK, map[string]string{"challenge": msg.Challenge})
	case sdktypes.EffectEventApply, sdktypes.EffectEventClear:
		if len(msg.Effect) == 0 || string(msg.Effect) == "null" {
			rc.reject(w, http.StatusBadRequest, "malformed-body", "missing effect")
			return
		}
		e, err := ParseEntry(msg.Effect)
		if err != nil {
			rc.reject(w, http.StatusBadRequest, "malformed-body", err.Error())
			return
		}
		out := rc.Deliveries.Accept(e)
		if out.Status >= 300 {
			rc.reject(w, out.Status, out.Reason, "effect "+e.ID())
			return
		}
		rc.Verifier.Remember(id)
		writeJSON(w, out.Status, map[string]string{"status": "accepted"})
	default:
		rc.reject(w, http.StatusUnprocessableEntity, "unknown-event", "unknown event type "+msg.Type)
	}
}

// rejectUnverified answers a delivery that failed signature checking.
func (rc *Receiver) rejectUnverified(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrNoKeys):
		// Not registered yet: the API retries.
		rc.reject(w, http.StatusServiceUnavailable, "no-keys", err.Error())
	case errors.Is(err, ErrBadTimestamp):
		rc.reject(w, http.StatusUnauthorized, "bad-timestamp", err.Error())
	default:
		rc.reject(w, http.StatusUnauthorized, "bad-signature", err.Error())
	}
}

// readSigned reads a body of at most MaxWebhookBytes (+1, to detect a longer one) into a
// single buffer that starts with prefix, so the signed content needs no copy. With a known
// length the buffer is allocated once at its size.
func readSigned(body io.Reader, prefix string, length int64) ([]byte, error) {
	limit := int64(MaxWebhookBytes) + 1
	size := limit
	if length >= 0 && length < limit {
		size = length + 1 // +1 so a body longer than announced is noticed by EOF
	}
	if length < 0 {
		size = 512 // unknown length: grow as read
	}
	buf := make([]byte, len(prefix), len(prefix)+int(size))
	copy(buf, prefix)
	r := io.LimitReader(body, limit)
	for {
		if len(buf) == cap(buf) {
			buf = append(buf, 0)[:len(buf)]
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// limitListener accepts at most n connections at once: past it, Accept waits until one
// closes (the extra connections wait in the kernel's accept queue, holding no descriptor
// in the agent). As golang.org/x/net/netutil.LimitListener.
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newLimitListener(l net.Listener, n int) *limitListener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{})}
}

func (l *limitListener) Accept() (net.Conn, error) {
	select {
	case l.sem <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, err := l.Listener.Accept()
	if err != nil {
		<-l.sem
		return nil, err
	}
	return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
}

func (l *limitListener) Close() error {
	err := l.Listener.Close()
	l.closeOnce.Do(func() { close(l.done) })
	return err
}

type limitConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

// MaxHeaderBytes bounds a request's headers on the listener. A delivery's headers are a few
// hundred bytes; Go's default (1 MiB) would let one request carry thousands of signatures.
const MaxHeaderBytes = 16 << 10

// Start listens on cfg.Listen (TLS when a certificate is configured, reloaded when its
// files change) and serves.
func (rc *Receiver) Start(cfg *Config) error {
	tcp, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	maxConns := rc.maxConns
	if maxConns <= 0 {
		maxConns = DefaultMaxConnections
	}
	var ln net.Listener = newLimitListener(tcp, maxConns)
	if cfg.TLSCert != "" {
		certs, err := newCertReloader(cfg.TLSCert, cfg.TLSKey, rc.logger())
		if err != nil {
			_ = ln.Close()
			return err
		}
		ln = tls.NewListener(ln, &tls.Config{GetCertificate: certs.GetCertificate, MinVersion: tls.VersionTLS12})
	}
	rc.addr = ln.Addr()
	// Bounded reads: the listener is reachable by anyone who can reach the agent, and
	// only a signed body is acted on.
	rc.srv = &http.Server{Handler: rc.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: MaxHeaderBytes}
	rc.done = make(chan struct{})
	go func() {
		defer close(rc.done)
		if err := rc.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			rc.logger().Error("Effector listener stopped", "error", err)
		}
	}()
	rc.logger().Info("Effector listener started", "address", rc.addr.String(), "tls", cfg.TLSCert != "")
	return nil
}

// Addr is the bound address (after Start).
func (rc *Receiver) Addr() net.Addr { return rc.addr }

// Shutdown stops the listener, letting in-flight requests finish until ctx is done.
func (rc *Receiver) Shutdown(ctx context.Context) {
	if rc.srv == nil {
		return
	}
	_ = rc.srv.Shutdown(ctx)
	<-rc.done
}
