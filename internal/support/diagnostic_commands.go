package support

import (
	"context"
	"encoding/json"
	"slices"
	"time"
)

// Direct SSH and authenticated VG1 only. The caller installs fixed handlers when opening the
// listener. Operator input is matched as one literal, never parsed as arguments.
type DiagnosticsHandler func(context.Context, string) (any, error)
type DiagnosticsAccess struct {
	Read  DiagnosticsHandler
	Check DiagnosticsHandler
}

func (a DiagnosticsAccess) commands() []string {
	names := []string{"report"}
	if a.Read != nil {
		names = append(names, "commands", "status", "network", "resources", "events", "egress", "flows", "core", "checks", "issues", "telemetry", "services")
	}
	if a.Check != nil {
		names = append(names, "dns-check", "egress-check", "core-debug", "refresh")
	}
	return names
}

func (s *Session) DiagnosticCommands() []string {
	if s.direct == nil || (s.direct.mode != "ssh" && s.direct.mode != "sealed" && s.direct.mode != "combined") {
		return nil
	}
	return s.direct.access.commands()
}

func (s *Session) diagnosticRequest(name string) ([]byte, bool) {
	protocol := "SSH"
	if s.DirectMode() == "sealed" || s.DirectMode() == "combined" {
		protocol = "HTTP+AES"
	}
	if name == "report" {
		b, ok := s.snapshot()
		if ok {
			s.audit(protocol + " report")
		}
		return b, ok
	}
	names := s.DiagnosticCommands()
	if !slices.Contains(names, name) {
		// Never write untrusted command strings to the log.
		s.audit(protocol + " denied")
		return nil, false
	}
	s.mu.Lock()
	now := time.Now()
	if s.closed || s.diagnosticBusy || now.Before(s.diagnosticNext) || !s.allowed() {
		s.mu.Unlock()
		s.audit(protocol + " denied")
		return nil, false
	}
	s.diagnosticNext = now.Add(time.Second)
	s.diagnosticBusy = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.diagnosticBusy = false
		s.mu.Unlock()
	}()
	ctx, cancel := context.WithDeadline(s.ctx, minDeadline(now.Add(7*time.Second), s.until))
	defer cancel()
	var value any
	var err error
	if ctx.Err() != nil {
		return nil, false
	}
	switch name {
	case "commands":
		value = names
	case "dns-check", "egress-check", "core-debug", "refresh":
		s.audit(protocol + " " + name + " started")
		value, err = s.direct.access.Check(ctx, name)
	default:
		value, err = s.direct.access.Read(ctx, name)
	}
	b, encodeErr := json.Marshal(map[string]any{"command": name, "at": time.Now().UTC(), "result": value})
	if err != nil || encodeErr != nil || len(b) > 1<<20 || ctx.Err() != nil || !s.allowed() {
		s.audit(protocol + " " + name + " failed")
		return nil, false
	}
	s.audit(protocol + " " + name + " ok")
	return b, true
}

func minDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
