package effector

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/compliance-framework/api/sdk"
)

// maxEffectsPageBytes bounds one effects list page (the SDK's limit).
const maxEffectsPageBytes = 32 << 20

// RequestFunc sends an authenticated request to the API (sdk.Client.NewRequest).
type RequestFunc func(ctx context.Context, method, path string, body io.Reader) (*http.Response, error)

// sdkAPI is the runtime's API on the agent's SDK client: the SDK's effector client, plus a
// raw effects list (RawEffectLister) so fetched documents are kept as the API sent them.
type sdkAPI struct {
	API
	request RequestFunc
}

// NewSDKAPI wraps the SDK's effector client and its authenticated request function.
func NewSDKAPI(effector API, request RequestFunc) API {
	return sdkAPI{API: effector, request: request}
}

// ListAllEffectsRaw pages through GET /api/agent/effects and returns each effect object as
// the API sent it. It fails if the API returns the same cursor twice.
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
	resp, err := a.request(ctx, http.MethodGet, path, nil)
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
