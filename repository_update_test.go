package main

import (
	"os"
	"testing"
	"time"
)

func TestReleaseUpgradeOrder(t *testing.T) {
	for _, test := range []struct {
		next, current string
		newer         bool
	}{
		{"1.10", "1.9.2", true}, {"1.9.2", "1.9", true}, {"1.9.0", "1.9", false},
		{"1.8.9", "1.9", false}, {"1.9/../main", "1.9", false}, {"1.9.1", "", false},
	} {
		if got := newerRelease(test.next, test.current); got != test.newer {
			t.Errorf("newerRelease(%q, %q) = %t", test.next, test.current, got)
		}
	}
}

func TestPendingInstallMissingJob(t *testing.T) {
	setup(t)
	if err := saveJSON("release-pending.json", map[string]string{"job": "20000101-000000-999999"}); err != nil {
		t.Fatal(err)
	}
	if _, err := readInstallReceipt(); err == nil || os.IsNotExist(err) {
		t.Fatalf("missing active job was treated as no pending update: %v", err)
	}
}

func TestPendingInstallDownloadRecovery(t *testing.T) {
	for _, test := range []struct {
		out    string
		code   int
		status string
	}{
		{"active", 0, "downloading"}, {"activating", 3, "downloading"}, {"timeout", 124, "downloading"},
		{"inactive\n", 3, "failed"}, {"failed", 3, "failed"}, {"unknown", 4, "failed"},
	} {
		r := installReceipt{Status: "downloading"}
		r.checkDownload(func(time.Duration, string, string, ...string) (string, int) { return test.out, test.code })
		if r.Status != test.status {
			t.Errorf("%v got %v", test, r)
		}
	}
}
