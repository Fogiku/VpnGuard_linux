package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

const (
	candidateState = "CANDIDATE"
	testingState   = "TESTING"
	verifiedState  = "VERIFIED"
	reserveState   = "RESERVE"
	activeState    = "ACTIVE"
	retryState     = "RETRY_PENDING"
	problemState   = "PROBLEMATIC"
	archivedState  = "ARCHIVED"
	rejectedState  = "REJECTED"
)

func verificationPeriod() time.Duration {
	return time.Duration(min(24, max(1, cfgInt("strategies.hours", 24)))) * time.Hour
}
func retryPeriod() time.Duration {
	return time.Duration(min(120, max(1, cfgInt("strategies.minutes", 10)))) * time.Minute
}
func automationEnabled() bool { return strategyEnabled() && cfgBool("zapret.reservePool", true) }
func diversityKey(args string) string {
	if v, ok := parseRTC(args); ok {
		// More repetitions of the same mechanism don't provide a distinct fallback.
		return fmt.Sprintf("%s/udp=%t/tls=%d", diversityKey(v.base), v.udp != 0, v.tls)
	}
	var methods []string
	if j, ok := readJoint(strategySteps(args)); ok {
		methods = append(methods, j[:]...)
		methods = append(methods, "fakedsplit", "quic_initial")
	} else if a, ok := readRecipe(args); ok {
		methods = append(methods, a[:3]...)
		methods = append(methods, "quic_initial")
	} else if v, d, p, ok := serviceMethods(strategySteps(args)); ok {
		methods = []string{v, d, p, "quic_initial"}
	} else {
		return reserveFamily(args)
	}
	slices.Sort(methods)
	return strings.Join(slices.Compact(methods), "+")
}

type qualificationHistory struct {
	At            time.Time
	Result, Tools string
	Stages        map[string]string
}
type strategyRecord struct {
	Web, RTCVerified                                           bool
	RTCID, RTCScope, RTCResult                                 string
	History                                                    []qualificationHistory
	Tools, Parent                                              string
	Name, Args, Source, Reason, Status, Before, Result, Detail string
	Created, Last, Success, Next, LastFailure                  time.Time
	Passes, Failures, Retries, Epoch, Uncertain                int
	Traces                                                     []serviceTrace
}
type lifecycleEvent struct {
	At                  time.Time
	Name, From, To, Why string
}
type strategyLedger struct {
	Activity                                             []trialActivity `json:",omitempty"`
	WaitSince                                            time.Time       `json:"-"`
	ProgressScope                                        string
	ProgressEpoch, BestStage                             int
	Improved                                             time.Time
	LastRecheck                                          bool
	Journal                                              []strategyEvent `json:",omitempty"`
	RTC                                                  []rtcReport
	RTCBase                                              rtcReport
	RTCNext, RTCHold, RateUntil                          time.Time
	Schema                                               int
	Scope, Tools, Signature, Pending, Discovery, Control string
	Epoch, Used                                          int
	Reset, NextBaseline, NextDiscovery, Pause            time.Time
	Baseline                                             []serviceTrace
	Suggestions                                          map[string][]string
	Direct                                               []string
	Rows                                                 map[string]*strategyRecord
	Events                                               []lifecycleEvent
}

func ledgerFile(scope string) string  { return "strategy-ledger-" + draftHash(scope)[:24] + ".json" }
func (b *strategyLedger) save() error { return saveJSON(ledgerFile(b.Scope), b) }
func (b *strategyLedger) note(now time.Time, name, from, to, why string) {
	b.Events = append(b.Events, lifecycleEvent{now.UTC(), name, from, to, why})
	if len(b.Events) > 256 {
		b.Events = b.Events[len(b.Events)-256:]
	}
}
func (b *strategyLedger) move(r *strategyRecord, to, why string, now time.Time) {
	if r.Status != to {
		b.note(now, r.Name, r.Status, to, why)
		r.Status = to
	}
}
func (b *strategyLedger) add(p zStrategy, source, why string, now time.Time) *strategyRecord {
	key := draftHash(p.Args)
	if r := b.Rows[key]; r != nil {
		return r
	}
	r := &strategyRecord{Name: p.Name, Args: p.Args, Created: now, Source: source, Reason: why, Epoch: b.Epoch}
	b.Rows[key] = r
	b.move(r, candidateState, why, now)
	return r
}
func readLedger(scope string, now time.Time) (*strategyLedger, error) {
	b := &strategyLedger{Schema: 1, Scope: scope, Rows: map[string]*strategyRecord{}}
	file := ledgerFile(scope)
	if _, err := os.Stat(filepath.Join(DataDir, file)); os.IsNotExist(err) {
		return b, nil
	}
	b = &strategyLedger{}
	if !loadJSON(file, b) || b.Schema != 1 || b.Scope != scope || b.Rows == nil {
		return nil, fmt.Errorf("не удалось открыть журнал %s", file)
	}
	b.recoverJournal()
	for key, r := range b.Rows {
		if r == nil || draftHash(r.Args) != key || !eligiblePoolArgs(r.Args) {
			return nil, fmt.Errorf("повреждена запись %s", file)
		}
		if r.Status == testingState {
			b.move(r, r.Before, "Прервано перезапуском, результат не засчитан", now)
			r.Next = now
		}
	}
	b.restoreParserQueue(rtcConfig(), now)
	return b, nil
}
func (b *strategyLedger) begin(r *strategyRecord, now time.Time) {
	r.Before = r.Status
	b.move(r, testingState, r.Reason, now)
}

// Retries count completed additional attempts, excluding the initial failure.
func (b *strategyLedger) finish(r *strategyRecord, result, why string, now time.Time) {
	r.Last, r.Result, r.Detail = now, result, why
	target := r.Before
	switch result {
	case testPass:
		r.Passes++
		r.Uncertain = 0
		r.Retries = 0
		r.Success = now
		r.Next = now.Add(verificationPeriod() - min(30*time.Minute, verificationPeriod()/10))
		target = verifiedState
	case testFail:
		r.Failures++
		r.LastFailure = now
		r.Uncertain = 0
		r.Epoch = b.Epoch
		r.Next = time.Time{}
		switch {
		case r.Before == problemState:
			target = archivedState
		case r.Success.IsZero():
			target = rejectedState
		default:
			if r.Before == retryState {
				r.Retries++
			}
			target = retryState
			r.Next = now.Add(retryPeriod())
			if r.Retries >= max(1, cfgInt("strategies.retries", 3)) {
				target = problemState
				r.Next = now.Add(24 * time.Hour)
			}
		}
	default:
		r.Uncertain++
		r.Next = now.Add(retryPeriod())
		if r.Uncertain >= 3 {
			r.Next = now.Add(6 * time.Hour)
		}
		if target == "" {
			target = candidateState
		}
	}
	b.move(r, target, result+" · "+why, now)
}
func (b *strategyLedger) baseline(s *strategySample, now time.Time) bool {
	if s == nil || s.Plan != screenWeb|screenGateway {
		return false
	}
	if cfgBool("strategies.details", true) {
		for _, d := range s.Traces {
			for _, prev := range b.Baseline {
				if prev.Stage == d.Stage && prev.Address != "" && d.Address != "" && prev.Address != d.Address {
					b.note(now, d.Stage, prev.Address, d.Address, "Изменение ответа DNS. Само по себе не требует замены профиля")
				}
			}
		}
	}
	b.Baseline = s.Traces
	if !cfgBool("strategies.details", true) {
		b.Baseline = nil
	}
	control := false
	var parts []string
	for _, d := range s.Traces {
		if d.Stage == "control" {
			control = d.Status == testPass
			continue
		}
		if d.Status == testError {
			return false
		}
		parts = append(parts, d.Stage+"="+d.Status+"/"+d.Code+"/"+d.TLS+"/"+d.Protocol)
	}
	if !control || len(parts) < 4 {
		return false
	}
	slices.Sort(parts)
	sig := strings.Join(parts, ", ")
	if b.Signature == "" || sig == b.Signature {
		b.Signature, b.Pending = sig, ""
		return true
	}
	if sig != b.Pending {
		b.Pending = sig
		b.note(now, "Сеть", "", "Наблюдение", "Изменение требует повторного измерения")
		return true
	}
	b.note(now, "Сеть", b.Signature, sig, "Два последовательных изменения доступности. Причина не установлена")
	b.Epoch++
	b.RTCNext = time.Time{}
	b.Signature, b.Pending = sig, ""
	b.NextDiscovery = time.Time{}
	for _, r := range b.Rows {
		if r.Status == reserveState || r.Status == verifiedState || r.Status == activeState {
			r.Next = now
		}
	}
	return true
}
func (b *strategyLedger) ordered() []*strategyRecord {
	rows := make([]*strategyRecord, 0, len(b.Rows))
	for _, r := range b.Rows {
		rows = append(rows, r)
	}
	slices.SortFunc(rows, func(a, c *strategyRecord) int {
		if (a.Status == retryState) != (c.Status == retryState) {
			if a.Status == retryState {
				return -1
			}
			return 1
		}
		if k := a.Next.Compare(c.Next); k != 0 {
			return k
		}
		return strings.Compare(a.Name, c.Name)
	})
	return rows
}
