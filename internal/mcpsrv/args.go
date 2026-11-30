package mcpsrv

import (
	"fmt"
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
