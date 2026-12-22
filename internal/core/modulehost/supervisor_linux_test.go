package modulehost

import (
	"errors"
	"math"
	"testing"

	"vpnguard/contracts/rpc"
)

func TestTrustSupervisorRevision(t *testing.T) {
	if _, err := NewTrustSupervisor(0, nil); !errors.Is(err, rpc.Validation) {
		t.Fatal("accepted unversioned policy", err)
	}
	s, err := NewTrustSupervisor(math.MaxUint64-1, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- s.UpdateTrust(math.MaxUint64, nil) }()
	}
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	if first != nil || !errors.Is(second, rpc.Conflict) {
		t.Fatal("competing publishers", first, second)
	}
	if err := s.UpdateTrust(0, nil); !errors.Is(err, rpc.Conflict) || s.Revision() != math.MaxUint64 {
		t.Fatal("policy revision wrapped", s.Revision(), err)
	}
}
