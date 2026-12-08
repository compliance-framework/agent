package effector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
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
	// DefaultBodyBudget bounds the delivery body buffers allocated at once, counted as they
	// grow with what was received, not by the Content-Length: the first buffer (64 KiB, or
	// the Content-Length if smaller) is counted before any body byte arrives, a buffer
	// doubles only when full, and a request's replaced buffers stay counted until it ends, so
	// a request holds the larger of its first buffer and about four times what it sent. A
	// request that doesn't fit is answered 503 (the API retries it). 48 MiB keeps the heap's growth under a flood of unsigned bodies to about
	// 64 MiB: buffers replaced or refused are garbage until the next GC.
	DefaultBodyBudget = 48 << 20
	// DefaultMaxConnections bounds the listener's open connections. At the cap, the
	// connection that has gone longest without a verified delivery in progress is closed to
	// make room: idle, new and still in its handshake or headers, or with a request whose
	// delivery isn't verified (a body still arriving, a refused delivery, a health check).
	// Only while every connection is handing a verified delivery to the agent do new
	// connections wait in the kernel's accept queue, until one ends.
	DefaultMaxConnections = 256
	// BodyGrace and MinBodyRate bound how long a delivery body may take: it must arrive
	// within BodyGrace plus its received size at MinBodyRate, so a sender that stalls is cut
	// off after about BodyGrace (503 body-timeout, which the API retries).
	BodyGrace   = 5 * time.Second
	MinBodyRate = 1 << 20 // bytes a second
	// firstBodyBuffer is the size of a body's first buffer; it doubles as the body arrives.
	firstBodyBuffer = 64 << 10
)

// errBodyBudget is a body that didn't fit in the body budget.
var errBodyBudget = errors.New("too many deliveries being read")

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
	// AgentID is this agent's ID, "" until a registration has named it: a delivery must
	// name it in agent-id (recipient.go).
	AgentID() string
}

// Receiver is the effector listener: POST /v1/webhook, GET /healthz, /readyz and, with
// Metrics, /metrics.
type Receiver struct {
	Deliveries Deliveries
	Verifier   *Verifier
	Metrics    *Metrics // nil: no /metrics, nothing counted
	Logger     hclog.Logger

	// bodyBudget, maxConns and bodyGrace override DefaultBodyBudget, DefaultMaxConnections
	// and BodyGrace (tests).
	bodyBudget int64
	maxConns   int
	bodyGrace  time.Duration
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
	// Everything that can be checked without the body is, before reading it: a request
	// without well-formed, fresh webhook headers is refused without its body being used
	// (net/http may still drain up to 256 KiB of it to reuse the connection). One that only
	// looks signed can't be told apart before its body is read: the body is read only as
	// fast as it arrives (BodyGrace plus MinBodyRate), the budget is charged for the buffers
	// it fills, and at the connection cap its connection may be closed to make room until it
	// is verified.
	id := r.Header.Get(HeaderWebhookID)
	check, err := rc.Verifier.Precheck(id, r.Header.Get(HeaderWebhookTimestamp), r.Header.Get(HeaderWebhookSignature))
	if err != nil {
		rc.rejectUnverified(w, err)
		return
	}
	bodies := rc.bodySemaphore()
	var charged int64
	defer func() { bodies.Release(charged) }()
	charge := func(n int) bool {
		if !bodies.TryAcquire(int64(n)) {
			return false
		}
		charged += int64(n)
		return true
	}
	grace := rc.bodyGrace
	if grace <= 0 {
		grace = BodyGrace
	}
	ctl, start := http.NewResponseController(w), time.Now()
	received := func(n int) {
		// Not supported by every ResponseWriter (tests' recorders): the server's ReadTimeout
		// still bounds the read then.
		_ = ctl.SetReadDeadline(start.Add(grace + time.Duration(n)*time.Second/MinBodyRate))
	}
	received(0)
	signed, err := readSigned(r.Body, check.Prefix, r.ContentLength, charge, received)
	if errors.Is(err, errBodyBudget) {
		w.Header().Set("Retry-After", "1")
		rc.reject(w, http.StatusServiceUnavailable, "busy", "too many deliveries being read; retry")
		return
	}
	if isTimeout(err) {
		// The body didn't arrive in time (BodyGrace plus MinBodyRate): a slow network or a
		// stalled sender, not a malformed delivery. 503, which the API retries (it gives up on
		// 400, 413 and 422).
		rc.reject(w, http.StatusServiceUnavailable, "body-timeout", "the body didn't arrive in time; retry")
		return
	}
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
	holdConn(r) // a verified delivery: its connection is no longer closed to make room
	body := signed[len(check.Prefix):]
	var msg webhookBody
	if err := json.Unmarshal(body, &msg); err != nil {
		rc.reject(w, http.StatusBadRequest, "malformed-body", err.Error())
		return
	}
	// Every agent trusts the same key: a delivery captured at another agent verifies here
	// too. Its agent-id, inside the signed bytes, says whom it is for (recipient.go).
	own := rc.Deliveries.AgentID()
	if own == "" {
		// No registration has named the agent yet, as without keys: the API retries.
		rc.reject(w, http.StatusServiceUnavailable, "no-agent-id", "the agent doesn't know its ID yet; retry")
		return
	}
	if !sameAgent(msg.AgentID, own) {
		rc.reject(w, http.StatusMisdirectedRequest, "wrong-recipient", "the delivery doesn't name this agent in agent-id")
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

// isTimeout reports whether err is a read past the connection's read deadline.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.Is(err, os.ErrDeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout())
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

// readSigned reads a body of at most MaxWebhookBytes (+1, to detect a longer one) into one
// buffer that starts with prefix, so the signed content needs no further copy. The buffer
// starts at firstBodyBuffer and doubles only when full, up to the Content-Length (+1, so a
// longer body is noticed): what it holds follows what was received, not what was announced.
// Every buffer is charged first (errBodyBudget when charge refuses it; the caller releases
// the charges once the request is done, the replaced buffers included). received is called
// with the body bytes read so far.
func readSigned(body io.Reader, prefix string, length int64, charge func(int) bool, received func(int)) ([]byte, error) {
	limit := MaxWebhookBytes + 1
	final := limit
	if length >= 0 && length < int64(limit) {
		final = int(length) + 1
	}
	size := min(final, firstBodyBuffer)
	if !charge(len(prefix) + size) {
		return nil, errBodyBudget
	}
	buf := make([]byte, len(prefix), len(prefix)+size)
	copy(buf, prefix)
	r := io.LimitReader(body, int64(limit))
	for {
		if len(buf) == cap(buf) {
			if size == final {
				return buf, nil // limit+1 or length+1 bytes: the caller sees it's too long
			}
			size = min(2*size, final)
			if !charge(len(prefix) + size) {
				return nil, errBodyBudget
			}
			buf = append(make([]byte, 0, len(prefix)+size), buf...)
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		received(len(buf) - len(prefix))
		if err == io.EOF {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// limitListener accepts at most n connections at once, as
// golang.org/x/net/netutil.LimitListener. At the cap it closes the connection that has gone
// longest without a verified delivery in progress, so connections that send nothing, or
// send requests that carry no verified delivery, can't hold the cap: every connection can
// be closed (from http.Server's StateNew, StateActive and StateIdle, reported to connState,
// with the time of the last change) except one whose request's delivery has been verified
// (hold), until that request ends. Only when every connection is held does a new connection
// wait, until one closes or ends its request (the next ones wait in the kernel's accept
// queue, holding no descriptor in the agent).
type limitListener struct {
	net.Listener
	sem       chan struct{}
	done      chan struct{}
	closeOnce sync.Once

	mu        sync.Mutex
	evictable map[net.Conn]time.Time // connections without a verified delivery in progress, and since when
	wake      chan struct{}          // a connection became evictable
}

func newLimitListener(l net.Listener, n int) *limitListener {
	return &limitListener{Listener: l, sem: make(chan struct{}, n), done: make(chan struct{}),
		evictable: map[net.Conn]time.Time{}, wake: make(chan struct{}, 1)}
}

// connState is http.Server.ConnState: a connection is evictable from each change of state
// (a new request, or the end of one, included) until it is held or closed.
func (l *limitListener) connState(c net.Conn, state http.ConnState) {
	l.mu.Lock()
	defer l.mu.Unlock()
	switch state {
	case http.StateNew, http.StateActive, http.StateIdle:
		l.evictable[c] = time.Now()
		select {
		case l.wake <- struct{}{}:
		default:
		}
	default: // hijacked or closed
		delete(l.evictable, c)
	}
}

// hold keeps c, whose request carries a verified delivery, from being evicted until the
// request ends (its next change of state).
func (l *limitListener) hold(c net.Conn) {
	l.mu.Lock()
	delete(l.evictable, c)
	l.mu.Unlock()
}

// connKey is the request context key of the request's connection (http.Server.ConnContext).
type connKey struct{}

type connRef struct {
	l *limitListener
	c net.Conn
}

// holdConn keeps r's connection from being closed to make room until r ends: r's delivery
// is verified. A no-op without the listener (tests serving Handler directly).
func holdConn(r *http.Request) {
	if ref, ok := r.Context().Value(connKey{}).(connRef); ok {
		ref.l.hold(ref.c)
	}
}

// evict closes the evictable connection that has been evictable longest, if any.
func (l *limitListener) evict() bool {
	l.mu.Lock()
	var oldest net.Conn
	var since time.Time
	for c, t := range l.evictable {
		if oldest == nil || t.Before(since) {
			oldest, since = c, t
		}
	}
	delete(l.evictable, oldest)
	l.mu.Unlock()
	if oldest == nil {
		return false
	}
	if tc, ok := oldest.(*tls.Conn); ok {
		oldest = tc.NetConn() // no close_notify: the peer may not be reading
	}
	_ = oldest.Close() // releases its slot; the server's goroutine for it ends on the error
	return true
}

// Accept takes the next connection, then a slot for it: at the cap it closes the evictable
// connection that has been evictable longest, or, when none is, keeps the new connection
// (one descriptor past the cap) until a slot frees or a connection becomes evictable.
func (l *limitListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	for {
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
		case <-l.done:
			_ = c.Close()
			return nil, net.ErrClosed
		default:
		}
		if l.evict() {
			continue
		}
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, release: func() { <-l.sem }}, nil
		case <-l.wake:
		case <-l.done:
			_ = c.Close()
			return nil, net.ErrClosed
		}
	}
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
	limited := newLimitListener(tcp, maxConns)
	var ln net.Listener = limited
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
	// only a signed body is acted on (see webhook and limitListener for the body and
	// connection limits).
	rc.srv = &http.Server{Handler: rc.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: MaxHeaderBytes, ConnState: limited.connState,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, connRef{l: limited, c: c})
		}}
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
