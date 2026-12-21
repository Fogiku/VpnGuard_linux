package v1

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"vpnguard/contracts/manifest"
	"vpnguard/contracts/rpc"
)

// Exercise the signed advertisement through a running v1 SDK session. The
// adjacent value models a peer's declaration, not a local v2 implementation.
func TestSignedAdjacentVersionMatrix(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	trust := map[string]manifest.Key{"local": {Public: pub}}
	artifact := []byte("probe")
	offers := []struct {
		list []uint64
		v1   bool
	}{
		{[]uint64{1}, true},
		{[]uint64{1, 2}, true},
		{[]uint64{2, 1}, true},
		{[]uint64{2}, false},
	}
	for _, api := range offers {
		for _, sdk := range offers {
			t.Run(fmt.Sprintf("api%v/sdk%v", api.list, sdk.list), func(t *testing.T) {
				m := manifest.NewV1("probe", "2.0.0", "local", artifact, manifest.Limits{CPUMillis: 100, FDs: 32, MemoryMiB: 64, QueueBytes: 4096})
				m.APIVersions, m.SDKVersions = api.list, sdk.list
				data, err := m.Canonical()
				if err != nil {
					t.Fatal(err)
				}
				v, err := manifest.Verify(data, artifact, ed25519.Sign(priv, data), trust)
				if !api.v1 || !sdk.v1 {
					if !errors.Is(err, manifest.ErrIncompatible) || v.Protocol() != (manifest.Protocol{}) {
						t.Fatal(v, err)
					}
					return
				}
				p := v.Protocol()
				if err != nil || p.API != 1 || p.SDK != Version {
					t.Fatal(p, err)
				}
				r := request()
				r.APIVersion = p.API
				s := NewSession(v.Manifest().ModuleID)
				client, err := rpc.NewClient(r.ModuleID, r.ProfileID, s, time.Second, func(rpc.Method, string, string) bool { return true })
				if err != nil {
					t.Fatal(err)
				}
				ctx := t.Context()
				if ready, err := client.Start(ctx, r); err != nil || ready.Generation != r.Generation {
					t.Fatal(ready, err)
				}
				// Advertising two versions cannot upgrade an established session.
				other := r
				other.APIVersion = 2
				if _, sent, err := client.Dispatch(ctx, rpc.Stop, other); sent || err != rpc.Incompatible {
					t.Fatal(sent, err)
				}
				if ready, err := client.Health(ctx, r); err != nil || ready.Generation != r.Generation {
					t.Fatal(ready, err)
				}
				if err := client.Stop(ctx, r); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}
