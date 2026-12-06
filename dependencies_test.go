package main

import (
	"slices"
	"strings"
	"testing"
	"time"
)

type testDependencyAPT struct {
	Sys
	installed, candidate string
	reader               string
	stageCode            int
	calls                []string
}

func (s *testDependencyAPT) Run(_ time.Duration, _ string, name string, args ...string) (string, int) {
	s.calls = append(s.calls, name+" "+strings.Join(args, " "))
	switch {
	case name == "ndpiReader":
		return "extcap {version=" + s.reader + "}\n", 1
	case name == "dpkg":
		return "", 0
	case slices.Contains(args, "apt-cache"):
		return "  Installed: " + s.installed + "\n  Candidate: " + s.candidate + "\n", 0
	case slices.Contains(args, "--download-only"):
		return "", s.stageCode
	case slices.Contains(args, "--no-download"):
		s.installed = strings.TrimPrefix(args[len(args)-1], ndpiPackage+"=")
		s.reader = "4.2.0"
		return "", 0
	default:
		s.installed = strings.TrimPrefix(args[len(args)-1], ndpiPackage+"=")
		s.reader = "4.12.0"
		return "", 0
	}
}

func TestDependencyUpdateStagesAndRestoresExactVersion(t *testing.T) {
	const old = "4.2-1"
	sys := &testDependencyAPT{installed: old, candidate: "4.2-2", reader: "4.2.0"}
	if _, err := updateNDPI(sys); err == nil || !strings.Contains(err.Error(), "Восстановлен пакет "+old) {
		t.Fatalf("failed compatibility check did not report rollback: %v", err)
	}
	if sys.installed != old || sys.reader != "4.2.0" {
		t.Fatalf("previous package was not restored: %+v", sys)
	}
	calls := strings.Join(sys.calls, "\n")
	stage := strings.Index(calls, "--download-only --reinstall "+ndpiPackage+"="+old)
	upgrade := strings.Index(calls, ndpiPackage+"=4.2-2")
	rollback := strings.Index(calls, "--no-download --allow-downgrades "+ndpiPackage+"="+old)
	if stage < 0 || upgrade <= stage || rollback <= upgrade {
		t.Fatalf("wrong update/rollback order:\n%s", calls)
	}

	sys.calls, sys.stageCode = nil, 100
	if _, err := updateNDPI(sys); err == nil || sys.installed != old {
		t.Fatal("package update ran without a staged rollback artifact")
	}
	if strings.Contains(strings.Join(sys.calls, "\n"), ndpiPackage+"=4.2-2") {
		t.Fatal("attempted upgrade after the rollback download failed")
	}
}
