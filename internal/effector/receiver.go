package effector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	sdktypes "github.com/compliance-framework/api/sdk/types"
	"github.com/hashicorp/go-hclog"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// MaxWebhookBytes bounds a delivery body.
const MaxWebhookBytes = 10 << 20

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

	srv  *http.Server
	addr net.Addr
	done chan struct{}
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
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxWebhookBytes+1))
	if err != nil {
		rc.reject(w, http.StatusBadRequest, "unreadable-body", err.Error())
		return
	}
	if len(body) > MaxWebhookBytes {
		rc.reject(w, http.StatusRequestEntityTooLarge, "too-large", "body exceeds 10 MiB")
		return
	}
	id := r.Header.Get(HeaderWebhookID)
	if err := rc.Verifier.Verify(id, r.Header.Get(HeaderWebhookTimestamp), body, r.Header.Get(HeaderWebhookSignature)); err != nil {
		switch {
		case errors.Is(err, ErrNoKeys):
			// Not registered yet: the API retries.
			rc.reject(w, http.StatusServiceUnavailable, "no-keys", err.Error())
		case errors.Is(err, ErrBadTimestamp):
			rc.reject(w, http.StatusUnauthorized, "bad-timestamp", err.Error())
		default:
			rc.reject(w, http.StatusUnauthorized, "bad-signature", err.Error())
		}
		return
	}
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

// MaxHeaderBytes bounds a request's headers on the listener. A delivery's headers are a few
// hundred bytes; Go's default (1 MiB) would let one request carry thousands of signatures.
const MaxHeaderBytes = 16 << 10

// Start listens on cfg.Listen (TLS when a certificate is configured, reloaded when its
// files change) and serves.
func (rc *Receiver) Start(cfg *Config) error {
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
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
