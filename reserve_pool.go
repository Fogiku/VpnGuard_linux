package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

//go:embed deploy/reserve_pool_setup.sh
var reserveSetupScript string

//go:embed deploy/reserve_pool_probe.py
var reservePoolWorker string

//go:embed deploy/reserve_pool_net.py
var reserveNetworkWorker string

//go:embed deploy/probe_client_playback.py
var reservePlaybackProbe string

//go:embed deploy/probe_native_watchtime.py
var reserveNativePlayback string

var validReserveVideo = regexp.MustCompile(`^[A-Za-z0-9_-]{11}$`)

func reserveTarget() int { return min(10, max(1, cfgInt("strategies.count", 3))) }

type reserveProof struct {
	Key     string
	Checked time.Time
	Passed  bool
}

func (m *zapret2) poolKey(args string) string {
	data, _ := json.Marshal([]any{args, m.targets(), cfg("zapret.reserveVideo", "jNQXAC9IVRw"), cfg("net.wan", ""), cfg("zapret.reserveDNS", "")})
	if args != "" {
		data = append(data, m.mediaNetwork()...)
		data = append(data, strategyTools()...)
		if c := rtcConfig(); c.mandatory() {
			data = append(data, c.scope()...)
		}
		if plan := scheduledNetwork(); plan != 0 {
			data = append(data, byte(plan))
		}
		if _, assembled := readRecipe(args); assembled {
			return draftHash("assembled-v2:" + m.armFile() + string(data))
		}
		return draftHash("reserve-v2:" + string(data))
	}
	return draftHash(string(data))
}

func (m *zapret2) poolSlots(current int, now time.Time) []int {
	slots := m.provenIndices(current, now)
	return slots[:min(len(slots), reserveTarget())]
}

// Different orders of the same mechanisms share a reserve slot.
func reserveFamily(args string) string {
	steps := strategySteps(args)
	if steps == "" {
		return strings.Join(strings.Fields(args), " ")
	}
	names := strings.Split(steps, "+")
	slices.Sort(names)
	return strings.Join(names, "+")
}

func (m *zapret2) provenIndices(current int, now time.Time) []int {
	var slots []int
	seen := map[string]bool{}
	if current >= 0 {
		seen[diversityKey(m.strat[current].Args)] = true
	}
	for i, s := range m.strat {
		if s.Proof == nil || !s.Proof.Passed || seen[diversityKey(s.Args)] || s.Proof.Key != m.poolKey(s.Args) || s.Proof.Checked.After(now) || now.Sub(s.Proof.Checked) >= verificationPeriod() {
			continue
		}
		slots = append(slots, i)
		seen[diversityKey(s.Args)] = true
	}
	return slots
}

// Independent transport profiles may enter the pool only after the normal measured trial.
var transportReserve = zStrategy{
	Name: "TLS fakedsplit + QUIC Initial",
	Args: "--qnum=200 --lua-init=@lua/zapret-lib.lua --lua-init=@lua/zapret-antidpi.lua " +
		"--filter-tcp=443 --payload=tls_client_hello --lua-desync=fakedsplit:pos=midsld:tcp_md5 " +
		"--new --filter-udp=443 --payload=quic_initial --lua-desync=fake:blob=fake_default_quic:repeats=2",
}

func eligiblePoolArgs(args string) bool {
	if args == transportReserve.Args {
		return true
	}
	for _, base := range builtinZapretStrategies() {
		if args == base.Args {
			return true
		}
	}
	return strategySteps(args) != ""
}

type isolatedResult struct {
	RTC                             *rtcReport `json:",omitempty"`
	BrowserIssue                    string
	MediaBytes, PlaybackMS          int64
	Suggestions                     map[string][]string `json:",omitempty"`
	SiteOutcomes                    []bool              `json:",omitempty"`
	Stages                          map[string]string   `json:",omitempty"`
	BrowserDetail                   string              `json:",omitempty"`
	Common, Paired                  bool                `json:",omitempty"`
	Screen                          *strategySample     `json:",omitempty"`
	QUICUnavailable                 bool                `json:",omitempty"`
	RetryEndurance                  bool                `json:",omitempty"`
	Passed, Measured                bool
	Detail                          string
	Focus                           string `json:",omitempty"`
	Rows                            [][]string
	Outcomes                        []bool
	Reasons                         []string `json:",omitempty"`
	CDN, Player                     string   `json:",omitempty"`
	Direct, Candidate               []string `json:",omitempty"`
	DirectSamples, CandidateSamples []applicationProbeSample
	ElapsedMS                       int64
}

// The plan selects browser playback. Qualification runs its reference separately.
func candidateProbe(ctx context.Context, args string, targets []string, video, baseline string, plan screenPlan) isolatedResult {
	return isolatedWithPlan(ctx, args, targets, video, baseline == "", baseline, "", "", false, plan)
}

func isolatedJob(args string, targets []string, video string, compare bool, base, component string, reverse bool, activeArgs string) isolatedResult {
	return isolatedJobContext(workers.Context(), args, targets, video, compare, base, component, reverse, activeArgs)
}

func isolatedJobContext(ctx context.Context, args string, targets []string, video string, compare bool, base, component string, reverse bool, activeArgs string) isolatedResult {
	return isolatedWithPlan(ctx, args, targets, video, compare, base, component, activeArgs, reverse, 0)
}

func isolatedWithPlan(ctx context.Context, args string, targets []string, video string, compare bool, base, component, activeArgs string, reverse bool, plan screenPlan) isolatedResult {
	parent, err := os.Readlink("/proc/self/ns/net")
	exe, exeErr := os.Executable()
	if err != nil || exeErr != nil {
		return isolatedResult{Detail: "Не удалось определить окружение агента"}
	}
	job := map[string]any{"args": strings.Fields(args), "targets": targets, "video": video, "browserProbe": reservePlaybackProbe, "nativeProbe": reserveNativePlayback, "exe": exe, "parent": parent, "compare": compare}
	plan.bind(job)
	if !compare || plan&screenPlayback != 0 {
		if dir, err := os.MkdirTemp("/run", "vpnguard-probe-"); err == nil {
			defer os.RemoveAll(dir)
			path := filepath.Join(dir, "progress")
			m := mod("zapret").(*zapret2)
			m.mu.Lock()
			m.reserveProgressPath = path
			m.mu.Unlock()
			defer func() { m.mu.Lock(); m.reserveProgressPath = ""; m.mu.Unlock() }()
			job["progress"] = path
		}
	}
	if base != "" && eligiblePoolArgs(base) {
		job["baseline"] = strings.Fields(base)
		var history strategyExperience
		if loadJSON(experienceFile, &history) && history.Key == (&zapret2{}).mediaNetwork() {
			job["focus"] = previousFailure(strategySteps(args), history.Trials)
		}
	}
	if component != "" {
		job["component"] = component
		job["reverse"] = reverse
		if component == "tcp" && eligiblePoolArgs(activeArgs) {
			job["activeArgs"] = strings.Fields(activeArgs)
		}
	}
	return runIsolatedReserveJobContext(ctx, job, 14*time.Minute)
}

func runIsolatedReserveJobContext(ctx context.Context, job map[string]any, timeout time.Duration) isolatedResult {
	// A dedicated lab has shared nft tables. Let its worker finish cleanup.
	command := "ip"
	cmdArgs := []string{"netns", "exec", "vpnguard-reserve", "unshare", "--mount", "--propagation", "private", "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--", "python3", "-I", "-c", reservePoolWorker}
	if _, err := os.Stat("/run/netns/vpnguard-reserve"); os.IsNotExist(err) || job["application"] != nil || job["applications"] != nil {
		job["worker"] = reservePoolWorker
		job["wan"] = wanIface()
		job["dns"] = cfg("zapret.reserveDNS", "")
		command = "unshare"
		cmdArgs = []string{"--mount", "--propagation", "private", "--pid", "--fork", "--kill-child=KILL", "--mount-proc", "--", "python3", "-I", "-c", reserveNetworkWorker}
	} else if ctx.Err() != nil {
		return isolatedResult{Detail: "Испытание отменено"}
	} else {
		ctx = context.WithoutCancel(ctx)
	}
	input, _ := json.Marshal(job)
	var out string
	var code int
	if _, ok := S.(realSys); ok {
		out, _, code = runSystemCommandContext(ctx, timeout, string(input), command, cmdArgs, true)
	} else {
		out, code = S.Run(timeout, string(input), command, cmdArgs...)
	}
	var result isolatedResult
	if code != 0 || json.Unmarshal([]byte(out), &result) != nil {
		return isolatedResult{Detail: "Испытательная сеть, Python или изоляция процессов недоступны"}
	}
	return result
}

// Invoked only by the pool worker inside its network namespace.
func reserveTargetChecks(targets []string, address, video, host, player string, report func(int, string)) isolatedResult {
	r := isolatedResult{Passed: len(targets) > 0, Measured: len(targets) > 0}
	m := &zapret2{}
	if slices.Contains(targets, "ytvideo") || slices.Contains(targets, "ytspeed") {
		if (slices.Contains(targets, "ytvideo") && host == "") || (slices.Contains(targets, "ytspeed") && player == "") {
			m.discoverVideoFor(address, video)
		}
		if host != "" {
			m.videoHost = host
		}
		if player != "" {
			m.videoJS = player
		}
		r.CDN, r.Player = m.videoHost, m.videoJS
	}
	for i, target := range targets {
		if report != nil {
			report(i, reportTarget(target, i))
		}
		row, detail, ok := m.checkTarget(address, target)
		r.Reasons = append(r.Reasons, reportTarget(target, i)+" · "+detail)
		r.Rows = append(r.Rows, row)
		r.Outcomes = append(r.Outcomes, ok)
		r.Passed = r.Passed && ok
	}
	return r
}

func (m *zapret2) invalidateProof(i int) {
	if i < 0 || i >= len(m.strat) || m.strat[i].Proof == nil || !m.strat[i].Proof.Passed {
		return
	}
	p := *m.strat[i].Proof
	p.Checked, p.Passed = time.Now().UTC(), false
	m.strat[i].Proof = &p
	if err := saveJSON("zapret2.json", m.strat); err != nil {
		Log("ERROR", "zapret2: не удалось сохранить отзыв проверки: %v", err)
	}
}

func (m *zapret2) poolTestTable() Table {
	now := time.Now()
	rows := [][]string{{"Подтверждено резервов", fmt.Sprintf("%d из %d", len(m.poolSlots(m.index(m.running), now)), reserveTarget())}}
	if m.poolLastTrial != "" {
		rows = append(rows, []string{"Последнее испытание резерва", m.poolLastTrial})
	}
	if !cfgBool("zapret.reservePool", true) {
		rows = append(rows, []string{"Поиск резервов", "Выключен"})
	} else if !m.poolBusy && m.poolNext.After(now) && len(m.poolSlots(m.index(m.running), now)) < reserveTarget() {
		rows = append(rows, []string{"Следующая попытка не раньше", m.poolNext.UTC().Format("15:04:05 UTC")})
	}
	if m.poolStatus != "" {
		rows = append(rows, []string{"Состояние поиска", m.poolStatus})
	}
	return Table{ID: "zapret-tests", Title: "Испытания zapret2", Rows: rows}
}

func (m *zapret2) poolNote(current int) string {
	if !cfgBool("zapret.reservePool", true) {
		return strings.TrimSpace("Поддержание проверенных резервов выключено. " + m.poolSetupStatus)
	}
	wait := ""
	if !m.poolBusy && m.poolNext.After(time.Now()) && len(m.poolSlots(current, time.Now())) < reserveTarget() {
		wait = "Следующая попытка не раньше " + m.poolNext.UTC().Format("15:04:05 UTC") + "."
	}
	return strings.TrimSpace(fmt.Sprintf("Подтверждено резервов: %d из %d. %s %s %s", len(m.poolSlots(current, time.Now())), reserveTarget(), m.poolStatus, wait, m.poolSetupStatus))
}

func (m *zapret2) installReserveBrowser() (string, error) {
	if Sim {
		return "Установка доступна на Linux-шлюзе", nil
	}
	if m.poolSetupBusy || m.poolBusy || m.screenWaiting || m.compareBusy {
		return "", fmt.Errorf("дождитесь окончания текущей операции с резервами")
	}
	m.poolSetupBusy = true
	m.poolSetupStatus = "Устанавливается испытательный браузер"
	workers.Go(func() {
		out, code := S.Run(30*time.Minute, reserveSetupScript, "sh", "-s")
		m.tk.Lock()
		defer m.tk.Unlock()
		m.poolSetupBusy = false
		m.poolNext = time.Time{}
		m.poolSetupStatus = "Испытательный браузер установлен"
		if code != 0 {
			m.poolSetupStatus = "Не удалось установить испытательный браузер"
			Log("ERROR", "Запуск установщика браузера: %s", firstLine(out))
		}
	})
	return "Установка начата. Результат появится под таблицей стратегий.", nil
}

func (m *zapret2) draftTable() Table {
	t := Table{Title: "Последний черновик ИИ", Cols: []string{"Профиль", "Шаги черновика", "Создан", "Исходная стратегия", "Состояние"}, Empty: "Черновик ещё не создан"}
	if aiModel() == "" {
		t.Note = "Локальная модель не выбрана"
	} else if !cfgBool("zapret.reservePool", true) {
		t.Note = "Автоматическое пополнение резервов выключено"
	}
	d, err := readLatestDraft()
	if err != nil {
		t.Empty = err.Error()
		return t
	}
	state := "Ожидает испытания"
	if d.FailureSince != 0 {
		state = "Последнее испытание не пройдено"
	}
	if b := m.controller.book; b != nil {
		if r := b.Rows[d.SHA256]; r != nil {
			state = r.Status + " · " + r.Result
		}
	}
	if !cfgBool("zapret.reservePool", true) {
		state = "Автоматическое испытание выключено"
	}
	if i := m.index(m.running); i >= 0 && d.Original != m.strat[i].Args {
		state = "Исходная стратегия изменилась"
	}
	for _, s := range m.strat {
		if s.Args == d.Args {
			state = "В списке стратегий · " + s.Last
			break
		}
	}
	t.Rows = [][]string{{"ИИ " + d.SHA256[:12], strings.Join(d.Steps, " + "), d.Created, d.Base, state}}
	return t
}

func (s *zStrategy) failureExpired(key string, passed bool, now time.Time) bool {
	if passed {
		s.FailureSince = 0
		s.FailureKey = ""
		return false
	}
	if s.FailureKey != key || s.FailureSince == 0 || now.Unix() < s.FailureSince {
		s.FailureKey = key
		s.FailureSince = now.Unix()
		return false
	}
	return now.Unix()-s.FailureSince > int64(s.failureWindow()/time.Second)
}
func (m *zapret2) canPrune(s zStrategy) bool {
	return len(m.strat) > 1 && s.Name != m.running && s.Name != m.want() && s.Name != cfg("zapret.picked", "")
}
func (m *zapret2) pruneExpired(names []string) {
	for _, name := range names {
		i := m.index(name)
		if i < 0 || m.strat[i].FailureSince == 0 || !m.canPrune(m.strat[i]) {
			continue
		}
		next := slices.Delete(slices.Clone(m.strat), i, i+1)
		if err := saveJSON("zapret2.json", next); err != nil {
			Log("ERROR", "zapret2: %v", err)
			return
		}
		m.strat = next
		Decide("INFO", "zapret2: удалена стратегия после повторной неудачной проверки: %s", name)
	}
}

func (s zStrategy) failureWindow() time.Duration {
	if s.Name == "ИИ "+draftHash(s.Args)[:12] {
		return time.Hour
	}
	return 72 * time.Hour
}
