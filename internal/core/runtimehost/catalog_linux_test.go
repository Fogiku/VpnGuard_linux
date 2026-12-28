package runtimehost

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestCatalogReleaseOrder(t *testing.T) {
	for _, tc := range []struct {
		next, current string
		want          bool
	}{
		{"1.10.0", "1.9.9", true},
		{"1.2.3", "1.2.003", false},
		{"1.2.0", "2.0.0", false},
		{"1.2.10", "1.2.9", true},
		{"1.0.100000000000000000000", "1.0.99999999999999999999", true},
	} {
		if got := newerRelease(tc.next, tc.current); got != tc.want {
			t.Errorf("%v returned %v", tc, got)
		}
	}
}

func TestCatalogInputBoundary(t *testing.T) {
	encode := func(q ModuleRequest) []byte {
		t.Helper()
		header, err := json.Marshal(q)
		if err != nil {
			t.Fatal(err)
		}
		return append(header, '\n')
	}
	valid := encode(ModuleRequest{Action: "inspect"})
	if _, _, err := readModuleRequest(bytes.NewReader(valid)); err != nil {
		t.Fatal(err)
	}
	for _, data := range [][]byte{
		valid[:len(valid)-1],
		append(bytes.Clone(valid), 0),
		append([]byte(`{"Action":"inspect",`), valid[1:]...),
		append([]byte(`{"Extra":0,`), valid[1:]...),
		bytes.Repeat([]byte{'a'}, 32<<10),
		encode(ModuleRequest{Action: "inspect", Profile: "home"}),
		encode(ModuleRequest{Action: "run", Observe: true}),
		encode(ModuleRequest{Action: "install", ID: "probe", Profile: "home"}),
		encode(ModuleRequest{Action: "remove", ID: "../escape", Profile: "home"}),
		encode(ModuleRequest{Action: "rollback", ID: "probe", Profile: "home", Requires: []string{"source"}}),
	} {
		if _, _, err := readModuleRequest(bytes.NewReader(data)); err == nil {
			t.Fatalf("accepted %q", data[:min(len(data), 100)])
		}
	}
}
