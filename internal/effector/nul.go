package effector

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/compliance-framework/agent/effector/proto"
)

// checkRegistrationNUL refuses a NUL character anywhere in what registration sends for
// action a: its name, plugin, effect, rule kinds, targets and on-clear, the capability's
// target schemes and observations, and its params (the plugin's schema, the operator's
// defaults and locks). The API can't store a NUL in text or jsonb and answers such a
// registration 400 (StorableRegistration), which the agent would retry forever. The
// descriptions are exempt: the API drops NULs from them. Each error names the field's path
// in the registration body.
func checkRegistrationNUL(a *ActionSpec, c *proto.Capability) []error {
	ra := registrationAction(a, c)
	ra.Params = registrationParams(a, c.GetParamsSchema())
	ra.Description = ""
	for i := range ra.TargetSchemes {
		ra.TargetSchemes[i].Description = ""
	}
	var errs []error
	for _, path := range nulPaths(ra) {
		errs = append(errs, fmt.Errorf("action %s: %s: must not contain a NUL character (the API can't store it)", a.Name, path))
	}
	return errs
}

// nulPaths returns the paths of the strings and object keys of v's JSON that hold a NUL
// character, sorted. v is walked as its JSON, as the API walks a registration.
func nulPaths(v any) []string {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil // not JSON: the other checks report it
	}
	var decoded any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return nil
	}
	var out []string
	walkNUL("", decoded, &out)
	slices.Sort(out)
	return out
}

func walkNUL(path string, v any, out *[]string) {
	switch x := v.(type) {
	case string:
		if strings.ContainsRune(x, 0) {
			*out = append(*out, path)
		}
	case map[string]any:
		for k, e := range x {
			if strings.ContainsRune(k, 0) {
				*out = append(*out, joinPath(path, strconv.Quote(k)))
				continue
			}
			walkNUL(joinPath(path, k), e, out)
		}
	case []any:
		for i, e := range x {
			walkNUL(fmt.Sprintf("%s[%d]", path, i), e, out)
		}
	}
}

func joinPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
