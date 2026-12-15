package main

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"vpnguard/internal/flowml"
)

const behaviorKey = "flows.behaviorEnabled"
const behaviorFile = "flow-behavior-v1.json"

func behaviorReady() bool {
	return cfgBool(behaviorKey, false) && cfgBool("flows.enabled", false) &&
		cfgBool("flows.eventsEnabled", false) && cfgBool("flows.dpiEnabled", false)
}

// Derive context only from older connections still open in the pre-capture
// frame. Neither client addresses nor the observed times enter the model.
func connectionContexts(rows []flowLifetime) map[string]flowml.Context {
	groups := map[string][]flowLifetime{}
	for _, r := range rows {
		if r.Row.Zone == 0 && r.ObservedNewAt > 0 {
			groups[r.Row.Source] = append(groups[r.Row.Source], r)
		}
	}
	out := make(map[string]flowml.Context, len(rows))
	for _, group := range groups {
		slices.SortFunc(group, func(a, b flowLifetime) int {
			if a.ObservedNewAt < b.ObservedNewAt {
				return -1
			}
			if a.ObservedNewAt > b.ObservedNewAt {
				return 1
			}
			return 0
		})
		for i := 0; i < len(group); {
			j := i + 1
			for j < len(group) && group[j].ObservedNewAt == group[i].ObservedNewAt {
				j++
			}
			for _, r := range group[i:j] {
				c := flowml.Context{PreviousMS: 10000}
				if i > 0 {
					prev := group[i-1]
					gap := r.ObservedNewAt - prev.ObservedNewAt
					if gap < 10 {
						c.PreviousMS = int(gap * 1000)
						c.SameTransport = r.Row.Protocol == prev.Row.Protocol
					}
				}
				for k := i - 1; k >= 0 && c.Burst < 8 && r.ObservedNewAt-group[k].ObservedNewAt <= 2; k-- {
					c.Burst++
				}
				out[r.Generation] = c
			}
			i = j
		}
	}
	return out
}

type behaviorLearner struct {
	manual           map[string]manualDecision
	reviews          map[string]reviewSample
	dir              string
	model            flowml.Model
	dirty            bool
	recent           map[string]behaviorEvidence
	validation       map[mlClass][]mlProof
	checked, matched int // comparisons on previously unseen labelled flows this run
	savedAt          int64
}
type behaviorView struct {
	context     map[string]flowContext
	guesses     map[string]string
	tokens      map[string]string
	manual      map[string]manualDecision
	strong      map[string]mlClass
	validated   map[mlClass]int
	predictions map[string]string
	previous    map[string]string
	table       Table
}

func (l *behaviorLearner) load(now int64) {
	if l.dir != DataDir {
		*l = behaviorLearner{dir: DataDir}
		l.restore()
	}
	for id, d := range l.manual {
		if d.At <= now-flowml.RetentionSeconds || d.At > now {
			delete(l.manual, id)
			l.dirty = true
		}
	}
	if l.model.Prune(now) {
		l.dirty = true
		l.savedAt = 0
	}
}

func (l *behaviorLearner) save(now int64) error {
	// Bound flash writes on a busy gateway. First batch and explicit
	// clearing are persisted immediately. Later bursts share a checkpoint.
	if !l.dirty || (l.savedAt > 0 && now >= l.savedAt && now-l.savedAt < 300) {
		return nil
	}
	if err := l.checkpoint(); err != nil {
		return err
	}
	l.dirty = false
	l.savedAt = now
	return nil
}

func (m *flowModule) clearBehavior() (string, error) {
	m.tk.Lock()
	defer m.tk.Unlock()
	next := behaviorLearner{dir: DataDir, dirty: true}
	if err := next.save(time.Now().Unix()); err != nil {
		return "", fmt.Errorf("не удалось очистить поведенческую модель: %w", err)
	}
	m.learner = next
	learnedServices.clearML()
	m.mu.Lock()
	m.behavior = nil
	m.mu.Unlock()
	return "Примеры поведенческой модели удалены", nil
}

type behaviorInput struct {
	handshakeApp string
	generation   string
	example      flowml.Example
	at           time.Time
	key          dpiRowKey
}

// Only the original nDPI observation can teach the model. In particular,
// never use a display label, a DNS association or an earlier prediction.
func behaviorInputs(view *flowModule, scopes map[string]string, owners map[string]string, now time.Time) []behaviorInput {
	labels := view.snapshotLabels()
	var batch []behaviorInput
	for _, r := range view.rows {
		if r.ConntrackID == nil || r.Zone != 0 || r.SeenReply == nil || !*r.SeenReply || r.GatewayProcess != "" || r.DestinationPort == 53 {
			continue
		}
		o, ok := labels[dpiKey(r)]
		if !ok || o.generation == "" || o.Last.After(now) || now.Sub(o.Last) >= dpiRouteTTL {
			continue
		}
		owner := owners[r.Source]
		dst, err := netip.ParseAddr(r.Destination)
		if owner == "" || o.Source != dpiSourceInterface(owner) || err != nil || !safeApplicationIPv4(dst) {
			continue
		}
		label := dpiServiceName(o.Flow.Application)
		if label == "" && !genericBehaviorLabel(o.Flow.Application) {
			continue
		}
		scope := scopes[r.Source+"/"+r.Protocol]
		if scope == "" {
			continue
		}
		e := flowml.Example{Scope: scope, Generation: serviceHash(o.generation), Label: label, At: o.Last.Unix()}
		if o.features != nil {
			e.Features = *o.features
		}
		batch = append(batch, behaviorInput{handshakeApp: o.handshakeApp, generation: o.generation, example: e, at: o.Last, key: dpiKey(r)})
	}
	return batch
}

// Called once per tick, never during a panel refresh. The panel only gets
// a lookup for this snapshot's verified connection generations.
func (m *flowModule) updateBehavior(now time.Time) {
	l := &m.learner
	l.load(now.Unix())
	ready := behaviorReady()
	if !ready {
		l.recent = nil
		l.validation = nil
		l.reviews = nil
	}
	if !cfgBool(behaviorKey, false) {
		if err := l.save(now.Unix()); err != nil {
			Log("WARN", "Не удалось удалить старые примеры ML: %v", err)
		}
		return
	}
	view := m.pageSnapshot()
	result := &behaviorView{predictions: map[string]string{}, previous: map[string]string{}, table: Table{Top: true, Title: "Поведенческая модель · локально", Cols: []string{"Клиент / транспорт", "Примеры по приложениям", "Состояние"}, Empty: "Нужны 8 пакетов в обе стороны суммарно и метка nDPI для того же соединения."}}
	t := &result.table
	if ready {
		rtMu.Lock()
		model := rt
		rtMu.Unlock()
		zones, _ := configuredIngress()
		owners := dpiSourceOwners(model, zones, wgMod.Clients(), now)
		scopes := map[string]string{}
		for ip, owner := range owners {
			profile := lanProfile(model, zones, ip)
			for _, proto := range []string{"tcp", "udp"} {
				scopes[ip+"/"+proto] = serviceHash(ip, owner, profile, proto)
			}
		}
		batch := behaviorInputs(view, scopes, owners, now)
		stats := l.processBatch(batch, now, result)
		l.correlate(view, batch, scopes, owners, result, now)
		l.prepareReviews(batch, result, now)
		result.table.Rows = behaviorRows(l.model, scopes, result.validated)
		t.Note = fmt.Sprintf("В памяти %d из %d примеров за 30 дней. Последняя выборка добавила %d. Оценено %d из %d неизвестных потоков с подходящими данными. Для сравнения нужны два приложения по три разных соединения каждое у одного клиента с одним транспортом. Маршрутизация по ML включается отдельно для приложения. Для неё нужны три верных проверки по nDPI и три разных соединения с сильным сходством.", len(l.model), flowml.MaxExamples, stats.added, len(result.predictions), stats.queries)
		if stats.joined+len(result.previous)+stats.conflicts > 0 {
			t.Note += fmt.Sprintf(" Примеров из разных выборок — %d. Потоков с предыдущей меткой nDPI — %d. Пропущено из-за конфликта меток — %d.", stats.joined, len(result.previous), stats.conflicts)
		}
		if stats.queries > len(result.predictions) {
			t.Note += fmt.Sprintf(" Причины пропуска прогноза ML за эту выборку. Недостаточно примеров — %d, нет трёх похожих соединений — %d, похожи разные приложения — %d.", stats.insufficient, stats.unfamiliar, stats.ambiguous)
		}
		if l.checked > 0 {
			t.Note += fmt.Sprintf(" На модели до каждой выборки прогноз совпал с меткой nDPI в %d из %d сравнений за сеанс. Пропуски не учитываются.", l.matched, l.checked)
		}
		if view.truncated {
			t.Note += " Неполный снимок пропущен."
		}
	} else {
		t.Empty = "Включите снимки, наблюдение жизненного цикла соединений и nDPI."
	}
	if err := l.save(now.Unix()); err != nil {
		t.Note += " Ошибка записи модели на диск."
	}
	m.mu.Lock()
	m.behavior = result
	m.mu.Unlock()
}

func behaviorRows(model flowml.Model, scopes map[string]string, validated map[mlClass]int) [][]string {
	counts := map[string]map[string]int{}
	for _, e := range model {
		if counts[e.Scope] == nil {
			counts[e.Scope] = map[string]int{}
		}
		counts[e.Scope][e.Label]++
	}
	var rows [][]string
	for client, scope := range scopes {
		group := counts[scope]
		if len(group) == 0 {
			continue
		}
		var parts []string
		for _, label := range dpiServiceNames {
			if n := group[label]; n > 0 {
				parts = append(parts, fmt.Sprintf("%s · %d (проверки ML %d/3)", label, n, validated[mlClass{scope, label}]))
			}
		}
		status := "Накопление примеров"
		if flowml.Ready(group) {
			status = "Готова к сравнению"
		}
		rows = append(rows, []string{client, strings.Join(parts, ", "), status})
	}
	slices.SortFunc(rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })
	return rows
}
