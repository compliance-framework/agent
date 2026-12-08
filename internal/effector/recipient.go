package effector

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"sync"

	"github.com/google/uuid"
)

// A delivery names its recipient, the agent's ID, in agent-id inside the signed bytes
// (wire-interface.md): every agent trusts the same signing key, so the signature alone
// doesn't say which agent a delivery is for. The listener refuses a body without it or
// naming another agent (421 wrong-recipient), so a delivery captured at one agent can't be
// replayed to another.
//
// The agent learns its own ID from the agent_id claim of the token its registration was
// accepted with: that is the agent the API registered the instance under, and the one it
// names in every delivery to it. Neither the registration response nor another agent route
// returns the ID, and an ID set in the agent's config could disagree with its credentials.
// The claim is read without checking the token's signature: the token comes from the API,
// over the connection the agent trusts for everything else, and a compromised API is out of
// the threat model.

type agentIDCaptureKey struct{}

// agentIDCapture records the agent ID of the token a request was accepted with.
type agentIDCapture struct {
	mu sync.Mutex
	id string
}

func (c *agentIDCapture) set(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.id = id
}

func (c *agentIDCapture) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.id
}

// withAgentIDCapture returns ctx asking HeaderTransport to record in c the agent ID of the
// token a request sent with it is accepted with (a 2xx answer).
func withAgentIDCapture(ctx context.Context, c *agentIDCapture) context.Context {
	return context.WithValue(ctx, agentIDCaptureKey{}, c)
}

// captureAgentID records in the capture ctx carries, if any, the agent ID of the bearer
// token in authorization, when the request it was sent with was answered 2xx.
func captureAgentID(ctx context.Context, authorization string, status int) {
	c, _ := ctx.Value(agentIDCaptureKey{}).(*agentIDCapture)
	if c == nil || status < 200 || status > 299 {
		return
	}
	if id, ok := agentIDFromAuthorization(authorization); ok {
		c.set(id)
	}
}

// agentIDFromAuthorization returns the agent_id claim of the agent JWT in a "Bearer" header
// value, as a canonical UUID. Its signature isn't checked (see above).
func agentIDFromAuthorization(authorization string) (string, bool) {
	scheme, token, ok := strings.Cut(authorization, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return "", false
	}
	var claims struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", false
	}
	id, err := uuid.Parse(claims.AgentID)
	if err != nil || id == uuid.Nil {
		return "", false
	}
	return id.String(), true
}

// sameAgent reports whether a delivery's agent-id names the agent whose ID is own.
func sameAgent(agentID, own string) bool {
	got, err := uuid.Parse(agentID)
	if err != nil {
		return false
	}
	want, err := uuid.Parse(own)
	return err == nil && got == want
}

// AgentID is this agent's ID, as its last accepted registration's token named it, or ""
// before one did.
func (r *Runtime) AgentID() string {
	if id := r.apiState.agentID.Load(); id != nil {
		return *id
	}
	return ""
}

// setAgentID records the agent's ID (a registration's, or a test's).
func (r *Runtime) setAgentID(id string) {
	r.apiState.agentID.Store(&id)
}
