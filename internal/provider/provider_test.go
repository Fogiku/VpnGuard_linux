package provider_test

import (
	"strings"
	"testing"
	"vpnguard/internal/provider"
	"vpnguard/internal/provider/amnezia"
	"vpnguard/internal/provider/meduza"
	"vpnguard/internal/provider/wireguard"
)

func TestExitBoundaries(t *testing.T) {
	if (provider.Exit{Block: true}).Capabilities().IPv4 {
		t.Fatal("blocked exit")
	}
	items := meduza.List(`{"services":[{"id":42,"name":"A"},{"id":3,"available":false}]}`, "services")
	if len(items) != 1 || items[0].ID != "42" {
		t.Fatal(items)
	}
	conf := "[Interface]\nPrivateKey = x\nTable = auto\n[Peer]\nPublicKey = y\nEndpoint = example.test:1"
	if got, err := amnezia.Normalize(conf); err != nil || !strings.Contains(got, "Table = off") {
		t.Fatal(got, err)
	}
	if wireguard.RejectHooks("PreUp = test") == nil {
		t.Fatal("accepted hook")
	}
}
