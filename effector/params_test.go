package effector

import (
	"testing"

	"github.com/compliance-framework/agent/effector/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestParams(t *testing.T) {
	t.Run("no params is an empty map", func(t *testing.T) {
		assert.Equal(t, map[string]any{}, Params(&proto.EffectRequest{}))
		assert.Equal(t, map[string]any{}, Params(nil))
	})

	s, err := structpb.NewStruct(map[string]any{
		"layout": "short",
		"limit":  3,
		"on":     map[string]any{"repeated": map[string]any{"text": "again"}},
	})
	require.NoError(t, err)
	req := &proto.EffectRequest{Params: s}

	assert.Equal(t, map[string]any{
		"layout": "short",
		"limit":  float64(3),
		"on":     map[string]any{"repeated": map[string]any{"text": "again"}},
	}, Params(req))

	var p struct {
		Layout string `json:"layout"`
		Limit  int    `json:"limit"`
		On     struct {
			Repeated struct {
				Text string `json:"text"`
			} `json:"repeated"`
		} `json:"on"`
		Untouched string `json:"untouched"`
	}
	p.Untouched = "kept"
	require.NoError(t, DecodeParams(req, &p))
	assert.Equal(t, "short", p.Layout)
	assert.Equal(t, 3, p.Limit)
	assert.Equal(t, "again", p.On.Repeated.Text)
	assert.Equal(t, "kept", p.Untouched)
}
