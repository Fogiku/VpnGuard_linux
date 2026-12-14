// Package meduza decodes CLI responses without executing the CLI.
package meduza

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

type Item struct {
	ID, Name, Info string
	Host           string // адрес сервера (host:port), если CLI его отдаёт
}

func Field(d map[string]any, names ...string) string {
	for _, n := range names {
		if v, ok := d[n]; ok && v != nil {
			s := fmt.Sprint(v)
			if f, isF := v.(float64); isF {
				s = strconv.FormatFloat(f, 'f', -1, 64)
			}
			if s != "" {
				return s
			}
		}
	}
	return ""
}

// Array достаёт массив из JSON вида [..] или {"services":[..]}; prefer — какое поле взять, если массивов несколько.
func Array(text, prefer string) []any {
	var raw any
	if json.Unmarshal([]byte(strings.TrimSpace(text)), &raw) != nil {
		return nil
	}
	if a, ok := raw.([]any); ok {
		return a
	}
	obj, _ := raw.(map[string]any)
	if a, ok := obj[prefer].([]any); ok {
		return a
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if a, ok := obj[k].([]any); ok {
			return a
		}
	}
	return nil
}

// List — список VPN или протоколов; у элементов берётся первое непустое из известных имён полей.
func List(text, prefer string) []Item {
	var out []Item
	for _, x := range Array(text, prefer) {
		switch d := x.(type) {
		case string:
			out = append(out, Item{ID: d, Name: d})
		case map[string]any:
			if av, ok := d["available"].(bool); ok && !av {
				continue
			}
			id := Field(d, "id", "service_id", "slug", "key", "name", "protocol")
			name := Field(d, "title", "display_name", "service_name", "name", "location", "country", "id")
			var info []string
			for _, k := range []string{"country", "location", "city", "description", "engine", "status"} {
				if v := Field(d, k); v != "" && v != name && len(info) < 2 {
					info = append(info, v)
				}
			}
			out = append(out, Item{ID: id, Name: name, Info: strings.Join(info, ", "), Host: Field(d, "endpoint", "server", "host", "address", "hostname", "ip", "ipv4", "ipv6")})
		}
	}
	return out
}

// CLI 1.2.80 reports state instead of connected, and may omit interface.
func Connected(st map[string]any) bool {
	if connected, ok := st["connected"].(bool); ok {
		return connected
	}
	return Field(st, "state") == "connected"
}
