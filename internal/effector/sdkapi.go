package effector

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/compliance-framework/api/sdk"
	sdktypes "github.com/compliance-framework/api/sdk/types"
)

// maxEffectsPageBytes bounds one effects list page (the SDK's limit).
const maxEffectsPageBytes = 32 << 20

// RequestFunc sends an authenticated request to the API (sdk.Client.NewRequest).
type RequestFunc func(ctx context.Context, method, path string, body io.Reader) (*http.Response, error)

// sdkAPI is the runtime's API on the agent's SDK client: the SDK's effector client, plus a
// raw effects list (RawEffectLister) so fetched documents are kept as the API sent them.
type sdkAPI struct {
	API
	request     RequestFunc
	pageTimeout time.Duration // per page of the effects list (0: fetchPageTimeout)
}

// NewSDKAPI wraps the SDK's effector client and its authenticated request function. The
// request function's *http.Client must use HeaderTransport (see HeaderClient), so the raw
// effects list carries ccf-effector-protocol like the SDK's effector calls do.
func NewSDKAPI(effector API, request RequestFunc) API {
	return sdkAPI{API: effector, request: request}
}

type requestHeadersKey struct{}

// withRequestHeaders returns ctx carrying headers that HeaderTransport adds to a request
// sent with it (the SDK's NewRequest takes no headers).
func withRequestHeaders(ctx context.Context, h http.Header) context.Context {
	return context.WithValue(ctx, requestHeadersKey{}, h)
}

// headerTransport adds the headers a request's context carries (withRequestHeaders), and
// records the agent ID of the token a request is accepted with when its context asks for it
// (withAgentIDCapture).
type headerTransport struct{ base http.RoundTripper }

func (t headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	out := req
	if h, _ := req.Context().Value(requestHeadersKey{}).(http.Header); len(h) > 0 {
		out = req.Clone(req.Context())
		for k, v := range h {
			out.Header[k] = v
		}
	}
	resp, err := base.RoundTrip(out)
	if err == nil {
		captureAgentID(req.Context(), req.Header.Get("Authorization"), resp.StatusCode)
	}
	return resp, err
}

// HeaderClient returns a copy of c (http.DefaultClient when nil) whose transport adds the
// headers a request's context carries, and learns the agent's ID from the registration's
// token, for the SDK client NewSDKAPI's request function belongs to. Other requests are sent
// unchanged.
func HeaderClient(c *http.Client) *http.Client {
	if c == nil {
		c = http.DefaultClient
	}
	out := *c
	out.Transport = headerTransport{base: c.Transport}
	return &out
}

// ListAllEffectsRaw pages through GET /api/agent/effects and returns each effect object as
// the API sent it. Each page, read in full, gets its own deadline (fetchPageTimeout): ctx
// bounds the whole list. It fails if the API returns the same cursor twice.
func (a sdkAPI) ListAllEffectsRaw(ctx context.Context, plugin, state string) ([]json.RawMessage, error) {
	all := []json.RawMessage{}
	seen := map[string]bool{}
	cursor := ""
	for {
		q := url.Values{}
		if plugin != "" {
			q.Set("plugin", plugin)
		}
		if state != "" {
			q.Set("state", state)
		}
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		path := "/api/agent/effects"
		if len(q) > 0 {
			path += "?" + q.Encode()
		}
		page, next, err := a.listPage(ctx, path)
		if err != nil {
			return nil, err
		}
		all = append(all, page...)
		if next == "" {
			return all, nil
		}
		if seen[next] {
			return nil, fmt.Errorf("effects list repeated cursor %q", next)
		}
		seen[next] = true
		cursor = next
	}
}

func (a sdkAPI) listPage(ctx context.Context, path string) ([]json.RawMessage, string, error) {
	ctx, cancel := context.WithTimeout(ctx, cmp.Or(a.pageTimeout, fetchPageTimeout))
	defer cancel()
	h := http.Header{sdktypes.EffectorProtocolHeader: {sdktypes.EffectorProtocolVersion}}
	resp, err := a.request(withRequestHeaders(ctx, h), http.MethodGet, path, nil)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return nil, "", &sdk.APIStatusError{StatusCode: resp.StatusCode, Body: string(body)}
	}
	var envelope struct {
		Data []json.RawMessage `json:"data"`
		Meta *struct {
			NextCursor string `json:"next-cursor"`
		} `json:"meta"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEffectsPageBytes)).Decode(&envelope); err != nil {
		return nil, "", fmt.Errorf("decode effects list: %w", err)
	}
	next := ""
	if envelope.Meta != nil {
		next = envelope.Meta.NextCursor
	}
	return envelope.Data, next, nil
}
