//go:build corepilot

package main

import (
	"bytes"
	"io"
	"testing"
)

func TestTrialRejectsMismatch(t *testing.T) {
	raw := []byte(`{"Profiles":[{"Fence":{"Scope":"p0","Base":0,"Generation":1,"Epoch":1},"Members":[{"Client":"c0","Ingress":"copy"}],"Rules":[],"Default":{"Action":"direct","Exit":"","Reserve":""}}],"Cases":[{"Index":0,"Flow":{"Member":{"Client":"c0","Ingress":"copy"},"Class":"","Direction":"out","Protocol":"udp","Src":"192.0.2.1","Dst":"203.0.113.1","DstPort":53},"Action":"direct","RuleID":""}]}`)
	if err := checkRoutes(t.Context(), bytes.NewReader(raw), io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte("direct"), []byte("block"), 1),
		bytes.Replace(raw, []byte("c0"), []byte("c1"), 1),
		bytes.Replace(raw, []byte(`"RuleID":""`), []byte(`"RuleID":"other"`), 1),
		bytes.Replace(raw, []byte(`"Index":0`), []byte(`"Index":0,"Index":0`), 1),
		append(raw, '\n'),
	} {
		var out bytes.Buffer
		if checkRoutes(t.Context(), bytes.NewReader(bad), &out) == nil || out.Len() != 0 {
			t.Fatal("mismatch accepted")
		}
	}
}
