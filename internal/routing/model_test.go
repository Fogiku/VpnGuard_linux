package routing

import (
	"encoding/json"
	"testing"
)

func TestStoredModel(t *testing.T) {
	var m Model[struct{}]
	raw := `{"profiles":[{"id":"default","rules":[{"match":"service:a"}]},{"id":"private"}],"clients":{"pc":"private"},"overrides":{"pc":[{"match":"service:b"},{"match":"service:c","disabled":true}]},"policy":{"vpn":{"reserve":"legacy","reserves":["backup"]}}}`
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	ids := m.ActiveServiceIDs()
	if _, ok := ids["b"]; !ok || len(ids) != 2 || m.ProfileOf("pc") != "private" || m.ProfileOf("other") != "default" || m.Policy["vpn"].ReserveIDs()[0] != "backup" {
		t.Fatal(m)
	}
	if (Model[struct{}]{}).ProfileOf("unknown") != "" {
		t.Fatal("profile invented")
	}
}
