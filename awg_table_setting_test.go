package main

import (
	"strings"
	"testing"
	awgconf "vpnguard/internal/provider/amnezia"
)

func TestAWGTableNormalization(t *testing.T) {
	const tail = "PrivateKey = a\n[Peer]\nPublicKey = b\nEndpoint = example:443\n"
	for _, tc := range []struct{ settings, want string }{
		{"Table = auto # managed\n", "Table = off # managed\n"},
		{"Table = 123\nTable = auto\n", "Table = off\nTable = off\n"},
		{"# Table = auto\n", "Table = off\n# Table = auto\n"},
		{"Table = off # managed\n", "Table = off # managed\n"},
	} {
		prefix := "# example [Interface]\n[Interface]\n"
		got, err := awgconf.Normalize(prefix + tc.settings + tail)
		if err != nil || got != prefix+tc.want+tail {
			t.Fatalf("setting %q: %q, %v", tc.settings, got, err)
		}
		again, err := awgconf.Normalize(got)
		if err != nil || again != got {
			t.Fatal("normalization changed on retry")
		}
	}
	if _, err := awgconf.Normalize(strings.ReplaceAll("# [Interface]\n"+tail, "[Peer]", "# [Peer]")); err == nil {
		t.Fatal("accepted a commented interface header")
	}
}
