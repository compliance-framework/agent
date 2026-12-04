package effector

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	sdktypes "github.com/compliance-framework/api/sdk/types"
)

// Standard Webhooks headers.
const (
	HeaderWebhookID        = "webhook-id"
	HeaderWebhookTimestamp = "webhook-timestamp"
	HeaderWebhookSignature = "webhook-signature"
)

// Verifier defaults (wire-interface.md "Headers and signing").
const (
	DefaultTimestampWindow = 5 * time.Minute
	DefaultSeenTTL         = 10 * time.Minute
	// MaxSignatureParts bounds the signatures one webhook-signature header may carry. The
	// API sends one; a header with more is refused before any is checked, so an unsigned
	// request can't make the agent hash a large body once per part.
	MaxSignatureParts = 4
)

// verifySignature is ed25519.Verify (a variable so tests can count the checks).
var verifySignature = ed25519.Verify

// Verification errors.
var (
	ErrNoKeys       = errors.New("no delivery keys yet")
	ErrBadSignature = errors.New("signature does not verify")
	ErrBadTimestamp = errors.New("timestamp outside the accepted window")
)

// Verifier checks Standard Webhooks v1a signatures (Ed25519 over
// "{webhook-id}.{webhook-timestamp}.{body}") against the API's delivery keys, rejects
// timestamps more than 5 minutes off, and remembers accepted webhook-ids for 10 minutes.
type Verifier struct {
	Now     func() time.Time // nil: time.Now
	Window  time.Duration    // 0: DefaultTimestampWindow
	SeenTTL time.Duration    // 0: DefaultSeenTTL

	mu   sync.RWMutex
	keys map[string]ed25519.PublicKey // kid -> key

	seenMu     sync.Mutex
	seen       map[string]time.Time
	lastPruned time.Time
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// SetKeys replaces the delivery keys. Keys that aren't Ed25519 or don't decode are skipped
// and reported in the error; the valid ones are still installed. An empty list keeps the
// current keys (a response without keys says nothing about them).
func (v *Verifier) SetKeys(keys []sdktypes.DeliveryKey) error {
	if len(keys) == 0 {
		return nil
	}
	next := map[string]ed25519.PublicKey{}
	var errs []error
	for _, k := range keys {
		if k.Alg != "" && !strings.EqualFold(k.Alg, "Ed25519") {
			errs = append(errs, fmt.Errorf("key %s: unsupported alg %q", k.Kid, k.Alg))
			continue
		}
		pub, err := decodeKey(k.PublicKey)
		if err != nil {
			errs = append(errs, fmt.Errorf("key %s: %w", k.Kid, err))
			continue
		}
		next[k.Kid] = pub
	}
	if len(next) > 0 {
		v.mu.Lock()
		v.keys = next
		v.mu.Unlock()
	}
	return errors.Join(errs...)
}

// decodeKey decodes a base64 raw Ed25519 public key (standard encoding, with or without
// padding; URL-safe accepted too).
func decodeKey(s string) (ed25519.PublicKey, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(strings.TrimSpace(s)); err == nil {
			if len(b) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("public key is %d bytes, want %d", len(b), ed25519.PublicKeySize)
			}
			return ed25519.PublicKey(b), nil
		}
	}
	return nil, errors.New("public key is not base64")
}

// HasKeys reports whether any delivery key is installed.
func (v *Verifier) HasKeys() bool {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.keys) > 0
}

// Verify checks the timestamp and that at least one v1a signature in the header verifies
// with one of the keys.
func (v *Verifier) Verify(id, timestamp string, body []byte, signatureHeader string) error {
	if id == "" || timestamp == "" || signatureHeader == "" {
		return fmt.Errorf("%w: missing webhook headers", ErrBadSignature)
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(timestamp), 10, 64)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBadTimestamp, err)
	}
	window := v.Window
	if window <= 0 {
		window = DefaultTimestampWindow
	}
	if d := v.now().Sub(time.Unix(ts, 0)); d > window || d < -window {
		return ErrBadTimestamp
	}
	v.mu.RLock()
	keys := v.keys
	v.mu.RUnlock()
	if len(keys) == 0 {
		return ErrNoKeys
	}
	parts := strings.Fields(signatureHeader)
	if len(parts) > MaxSignatureParts {
		return fmt.Errorf("%w: more than %d signatures", ErrBadSignature, MaxSignatureParts)
	}
	msg := []byte(id + "." + strings.TrimSpace(timestamp) + "." + string(body)) // built once
	for _, part := range parts {
		version, sig, ok := strings.Cut(part, ",")
		if !ok || version != "v1a" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(sig)
		if err != nil || len(raw) != ed25519.SignatureSize {
			continue
		}
		for _, k := range keys {
			if verifySignature(k, msg, raw) {
				return nil
			}
		}
	}
	return ErrBadSignature
}

// Seen reports whether a webhook-id was already accepted within the TTL.
func (v *Verifier) Seen(id string) bool {
	v.seenMu.Lock()
	defer v.seenMu.Unlock()
	t, ok := v.seen[id]
	return ok && v.now().Sub(t) < v.seenTTL()
}

// Remember records an accepted webhook-id, pruning expired ones at most once a minute (or
// once a TTL, when shorter): a prune walks every id seen within the TTL. Seen checks the
// TTL itself, so an expired id kept until the next prune is not a replay.
func (v *Verifier) Remember(id string) {
	v.seenMu.Lock()
	defer v.seenMu.Unlock()
	now := v.now()
	if v.seen == nil {
		v.seen = map[string]time.Time{}
	}
	ttl := v.seenTTL()
	if now.Sub(v.lastPruned) >= min(time.Minute, ttl) {
		v.lastPruned = now
		for k, t := range v.seen {
			if now.Sub(t) >= ttl {
				delete(v.seen, k)
			}
		}
	}
	v.seen[id] = now
}

func (v *Verifier) seenTTL() time.Duration {
	if v.SeenTTL > 0 {
		return v.SeenTTL
	}
	return DefaultSeenTTL
}
