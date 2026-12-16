package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Verified candidates are preferred. Fill remaining slots from the configured profiles.
func (m *zapret2) reserveIndices(current int) []int {
	slots := m.recoveryIndices(current)
	if len(slots) > reserveTarget() {
		return slots[:reserveTarget()]
	}
	return slots
}

func (m *zapret2) recoveryIndices(current int) []int {
	if !Sim || cfgBool("zapret.reservePool", false) {
		return m.provenIndices(current, time.Now())
	}
	seen := map[string]bool{}
	if current >= 0 {
		seen[reserveFamily(m.strat[current].Args)] = true
	}
	var order []int
	for i := len(m.strat) - 1; i >= 0; i-- {
		if m.strat[i].Qualified {
			order = append(order, i)
		}
	}
	for i, s := range m.strat {
		if !s.Qualified {
			order = append(order, i)
		}
	}
	total := len(m.targets())
	sort.SliceStable(order, func(i, j int) bool {
		return gatewayScore(m.strat[order[i]].Last, total) > gatewayScore(m.strat[order[j]].Last, total)
	})
	var slots []int
	for _, i := range order {
		args := reserveFamily(m.strat[i].Args)
		if seen[args] {
			continue
		}
		seen[args] = true
		slots = append(slots, i)
	}
	return slots
}

// Older gateways persist the last probe as the displayed summary.
func gatewayScore(summary string, total int) int {
	var passed, all int
	if _, err := fmt.Sscanf(summary, "Пройдено проверок шлюза: %d из %d", &passed, &all); err != nil || total <= 0 || all != total || passed < 0 || passed > all {
		return -1
	}
	if summary != (siteCheck{passed: passed, total: all}).summary() {
		return -1
	}
	return passed
}

func improvesTargets(base, candidate siteCheck) bool {
	if base.setupError != "" || candidate.setupError != "" || len(base.results) == 0 || len(base.results) != len(candidate.results) {
		return false
	}
	better := false
	for target, was := range base.results {
		now, ok := candidate.results[target]
		if !ok || was && !now {
			return false
		}
		better = better || now && !was
	}
	return better
}

type reserveAttempt struct {
	Revision string `json:"revision"`
	Result   string `json:"result"`
}
type reserveRecovery struct {
	Updated  string           `json:"updated"`
	Original string           `json:"original"`
	Status   string           `json:"status"`
	Attempts []reserveAttempt `json:"attempts"`
}

func latestReserveRecovery() *reserveRecovery {
	var last reserveRecovery
	if json.Unmarshal([]byte(cfg("zapret.reserveRecovery", "")), &last) != nil || last.Status == "" {
		return nil
	}
	return &last
}

// Commit the selection and its verified outcome in the same config write.
func (r *reserveRecovery) save(status, selection string) error {
	r.Updated = time.Now().UTC().Format(time.RFC3339)
	r.Status = status
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	values := map[string]string{"zapret.reserveRecovery": string(data)}
	if selection != "" {
		values["zapret.picked"] = selection
	}
	return setConfigValues(values)
}

func reserveRecoveryTable() Table {
	table := Table{Title: "Последнее автоматическое переключение", Cols: []string{"SHA-256 резерва", "Результат"}, Empty: "Автоматических попыток ещё не было"}
	if last := latestReserveRecovery(); last != nil {
		table.Note = last.Updated + " · " + last.Status + " · исходный SHA-256 " + last.Original
		for _, a := range last.Attempts {
			table.Rows = append(table.Rows, []string{a.Revision, a.Result})
		}
	}
	return table
}

type reservePair struct {
	UTC    []time.Time                          `json:"utc"`
	States []string                             `json:"states"`
	Egress []map[string]struct{ Status string } `json:"egress"`
}
type reserveSeries struct {
	Outcome string        `json:"outcome"`
	Pairs   []reservePair `json:"pairs"`
}
type reserveReport struct {
	Schema        int
	Source        string
	ProfileSource string `json:"profile_source"`
	Profiles      []string
	Comparison    map[string]reserveSeries
}

func (r reserveReport) qualifies(d zapretDraft, now time.Time) error {
	if r.Schema != 1 || r.Source != "paired_client_browser" || r.ProfileSource != "file_sha256" || len(r.Profiles) != 2 || r.Profiles[0] != d.BaseSHA256 || r.Profiles[1] != d.SHA256 {
		return errors.New("требуется парный отчёт для этих двух файлов профилей")
	}
	target := d.Scenario
	if target == "discord" {
		target = "discord_gateway"
	}
	if target != "youtube" && target != "discord_gateway" {
		return errors.New("неизвестное приложение")
	}
	if len(r.Comparison) != 2 {
		return errors.New("в отчёте нужны YouTube и Discord Gateway")
	}
	for _, service := range []string{"youtube", "discord_gateway"} {
		series := r.Comparison[service]
		if len(series.Pairs) < 2 || len(series.Pairs) > 5 || len(series.Pairs) != len(r.Comparison[target].Pairs) {
			return fmt.Errorf("%s: нужны повторные парные пробы обоих приложений", service)
		}
		var prev [2]time.Time
		for j, p := range series.Pairs {
			if len(p.UTC) != 2 || len(p.States) != 2 || p.States[1] != "observed" || (p.States[0] != "observed" && p.States[0] != "failure") {
				return fmt.Errorf("%s: нет подтверждения доступности кандидата и исправного контроля", service)
			}
			for i, t := range p.UTC {
				ref := r.Comparison[target].Pairs[j].UTC
				if len(ref) != 2 || !t.Equal(ref[i]) || t.After(now) || now.Sub(t) > 24*time.Hour || !t.After(prev[i]) {
					return errors.New("несовместимые или устаревшие измерения")
				}
				prev[i] = t
			}
			if delta := p.UTC[0].Sub(p.UTC[1]); delta < -2*time.Minute || delta > 2*time.Minute {
				return errors.New("слишком большой интервал между парными пробами")
			}
			if p.Egress != nil && (len(p.Egress) != 2 || len(p.Egress[0]) == 0 || len(p.Egress[0]) != len(p.Egress[1])) {
				return errors.New("неполная проверка выхода")
			}
			if len(p.Egress) == 2 {
				for family, check := range p.Egress[0] {
					if check.Status != "matched" || p.Egress[1][family].Status != "matched" {
						return errors.New("выход не подтверждён")
					}
				}
			}
			outcome := "both_observed"
			if p.States[0] == "failure" {
				outcome = "only_second_observed"
			}
			if outcome != series.Outcome || service == target && outcome != "only_second_observed" {
				return fmt.Errorf("%s: серия не подтвердила требуемое улучшение", service)
			}
		}
	}
	return nil
}

func (m *zapret2) admitReserve(r reserveReport) (string, error) {
	m.tk.Lock()
	defer m.tk.Unlock()
	if !draftRequest.TryLock() {
		return "", errors.New("черновик занят, повторите добавление в резерв")
	}
	defer draftRequest.Unlock()
	d, err := readLatestDraft()
	if err != nil {
		return "", err
	}
	if err = r.qualifies(d, time.Now()); err != nil {
		return "", err
	}
	current, err := S.ReadFile(zArgs)
	if err != nil || current != d.Original+"\n" || !active(zUnit) {
		return "", errors.New("рабочий профиль изменился или служба недоступна")
	}
	m.load()
	next := append([]zStrategy(nil), m.strat...)
	profile := zStrategy{Name: "ИИ " + d.SHA256[:12], Args: d.Args}
	for i, s := range next {
		if s.Args == d.Args {
			profile = s
			next = append(next[:i], next[i+1:]...)
			break
		}
		if s.Name == profile.Name {
			return "", errors.New("название профиля занято")
		}
	}
	profile.Qualified = true
	profile.Last = "Парные пробы YouTube и Discord Gateway пройдены"
	next = append(next, profile)
	if err := saveJSON("zapret2.json", next); err != nil {
		return "", err
	}
	m.strat = next
	return "Кандидат добавлен для полной проверки · " + profile.Name, nil
}

func zapretObservedTransport(r flowRow) bool {
	return (r.Protocol == "tcp" || r.Protocol == "udp" && r.DestinationPort == 443) && r.Mark>>16&255 == 19
}

func repeatedUnanswered(before, after []flowRow, complete bool) map[dpiRowKey]bool {
	if !complete {
		return nil
	}
	eligible := func(r flowRow) bool {
		return zapretObservedTransport(r) && r.ConntrackID != nil && r.SeenReply != nil && !*r.SeenReply
	}
	first := map[dpiRowKey]bool{}
	for _, r := range before {
		if eligible(r) {
			first[dpiKey(r)] = true
		}
	}
	result := map[dpiRowKey]bool{}
	for _, r := range after {
		if eligible(r) && first[dpiKey(r)] {
			result[dpiKey(r)] = true
		}
	}
	return result
}

func draftBaselines() []zStrategy {
	base := builtinZapretStrategies()
	var stored []zStrategy
	if loadJSON("zapret2.json", &stored) {
		for _, s := range stored {
			if s.Qualified {
				base = append(base, s)
			}
		}
	}
	return base
}
