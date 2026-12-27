package integration

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"vpnguard/internal/core/update"
)

func TestReviewCoreEvidence(t *testing.T) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		t.Skip("requires non-root updater")
	}
	u := updateFixture(t)
	bin := buildUpdateProgram(t, "./cmd/vpnguard-core", "-tags", "corepilot")
	updater := buildUpdateProgram(t, "./cmd/vpnguard-updater")
	sign := func(b update.Bundle) update.Bundle {
		b.Manifest.SBOM = sha256.Sum256(b.SBOM)
		b.Manifest.Provenance = sha256.Sum256(b.Provenance)
		b.Signature = ed25519.Sign(u.key, b.Manifest.SigningBytes())
		return b
	}
	makeBundle := func(version uint64) (update.Bundle, update.BuildApproval) {
		t.Helper()
		b := u.program(t, version, bin)
		approval := update.BuildApproval{Version: version, Core: b.Manifest.Core, Builder: "local.test", Revision: strings.Repeat("a", 40)}
		var err error
		b.SBOM, b.Provenance, err = update.BuildDocuments(b.Core, approval)
		if err != nil {
			t.Fatal("inventory", err)
		}
		return sign(b), approval
	}
	first, a := makeBundle(1)
	next, b := makeBundle(2)
	policy, dir := prepareTrial(t, u, next)
	if err := exec.CommandContext(t.Context(), updater, "apply-reviewed", policy, dir).Run(); err == nil {
		t.Fatal("missing policy")
	}
	u.Trust.Review = &update.ReviewPolicy{Releases: []update.BuildApproval{a, b}}
	u.pin.ManifestHash = sha256.Sum256(first.Manifest.SigningBytes())
	if _, err := u.Restore(t.Context(), first, u.pin); err != nil {
		t.Fatal("restore", err)
	}
	for _, name := range []string{"sbom", "provenance", "another builder", "another artifact", "duplicate policy"} {
		t.Run(name, func(t *testing.T) {
			changed := next
			other := b
			switch name {
			case "sbom":
				changed.SBOM = []byte("{}")
			case "provenance":
				changed.Provenance = first.Provenance
			case "another builder":
				other.Builder = "unknown"
			case "another artifact":
				other.Core[0] ^= 1
			}
			trust := u.Trust
			trust.Review = &update.ReviewPolicy{Releases: []update.BuildApproval{a, other}}
			if name == "duplicate policy" {
				trust.Review.Releases = append(trust.Review.Releases, other)
			}
			if err := trust.Verify(sign(changed)); !errors.Is(err, update.ErrRelease) {
				t.Fatal(err)
			}
		})
	}
	policy, dir = prepareTrial(t, u, next)
	if output, err := exec.CommandContext(t.Context(), updater, "apply-reviewed", policy, dir).CombinedOutput(); err != nil {
		t.Fatal(err, string(output))
	}
	if active, err := u.Recover(t.Context()); err != nil || active.Manifest != next.Manifest {
		t.Fatal("unexpected active version", err)
	}
}
