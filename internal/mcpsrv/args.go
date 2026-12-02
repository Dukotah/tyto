package mcpsrv

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// hostKey strips scheme and port so a session established on one port/scheme is
// replayed to later actions against the same host.
func hostKey(target string) string {
	h := target
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, ":"); i >= 0 {
		h = h[:i]
	}
	return strings.ToLower(strings.TrimSpace(h))
}

func argStr(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	if v, ok := m[k]; ok {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprint(v)
	}
	return ""
}

func argBool(m map[string]any, k string) bool {
	if m == nil {
		return false
	}
	switch v := m[k].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	default:
		return false
	}
}

func argParams(m map[string]any, k string) map[string]string {
	out := map[string]string{}
	if m == nil {
		return out
	}
	raw, ok := m[k]
	if !ok {
		return out
	}
	obj, ok := raw.(map[string]any)
	if !ok {
		return out
	}
	for kk, vv := range obj {
		if s, ok := vv.(string); ok {
			out[kk] = s
		} else {
			out[kk] = fmt.Sprint(vv)
		}
	}
	return out
}

// argInt reads an integer argument. JSON numbers arrive as float64; a
// string-typed number from a sloppy client is accepted too. Anything
// unparseable is 0, which every caller reads as "use the default".
func argInt(m map[string]any, k string) int {
	if m == nil {
		return 0
	}
	switch v := m[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			return n
		}
	}
	return 0
}
