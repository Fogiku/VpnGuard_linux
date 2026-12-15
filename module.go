// Модули. Каждый компонент (MeduzaVPN, AmneziaWG, zapret2, WG-Server …) — отдельный файл mod_*.go,
// который реализует Module и регистрируется в init(). Модуль сам описывает свою веб-страницу:
// стандартные поля, действия, таблицы и проверки. Специализированные страницы регистрируются в web/app.js.
package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"sync"
	"time"
	"vpnguard/internal/work"
)

type Status struct {
	Level int         `json:"level"` // 0 норма, 1 предупреждение, 2 сбой, -1 выключен
	State string      `json:"state"`
	Why   string      `json:"why"`
	Up    bool        `json:"up"` // может ли выход нести трафик
	Busy  string      `json:"busy"`
	KV    [][2]string `json:"kv"`
}
type Opt struct{ V, T string }
type Field struct {
	Key     string `json:"key"`
	Title   string `json:"title"`
	Type    string `json:"type"` // text, number, bool, select, textarea, password
	Value   string `json:"value"`
	Help    string `json:"help,omitempty"`
	Options []Opt  `json:"options,omitempty"`
	Group   string `json:"group,omitempty"` // поля одной группы показываются отдельным блоком с этим заголовком
}
type Action struct {
	ID      string  `json:"id"`
	Title   string  `json:"title"`
	Confirm string  `json:"confirm,omitempty"`
	Danger  bool    `json:"danger,omitempty"`
	Args    []Field `json:"args,omitempty"`
}
type tablePage struct {
	Applications []string `json:"applications,omitempty"`
	Clients      []string `json:"clients,omitempty"`
	Offset       int      `json:"offset"`
	Limit        int      `json:"limit"`
	Total        int      `json:"total"`
}
type Table struct {
	Page            *tablePage                 `json:"page,omitempty"`
	StrategyReports map[string]*strategyReport `json:"strategyReports,omitempty"`
	ID              string                     `json:"id,omitempty"`
	ProblemRows     []int                      `json:"problemRows,omitempty"`
	Title           string                     `json:"title"`
	Cols            []string                   `json:"cols"`
	Rows            [][]string                 `json:"rows"` // первая ячейка — ключ строки, передаётся действию как row
	Actions         []Action                   `json:"actions,omitempty"`
	Empty           string                     `json:"empty,omitempty"`
	Text            string                     `json:"text,omitempty"` // блок текста вместо таблицы (конфиг, журнал)
	Img             string                     `json:"img,omitempty"`  // картинка рядом с текстом (QR-код), data: URI
	Note            string                     `json:"note,omitempty"` // пояснение над содержимым блока
	File            string                     `json:"file,omitempty"` // имя файла: у текста появляются кнопки «Скопировать» и «Скачать»
	Top             bool                       `json:"top,omitempty"`  // показать блок над кнопками управления (вход, предупреждения)
}
type Finding struct {
	SkipFix bool     `json:"-"`                // Причина сбоя делает штатное исправление неприменимым.
	Report  []string `json:"report,omitempty"` // Одобренные для выгрузки подробности проверки.
	OK      bool     `json:"ok"`
	Text    string   `json:"text"`
	Hint    string   `json:"hint,omitempty"`
}
type Check struct {
	ID       string
	Title    string
	FixTitle string
	Run      func() Finding
	Fix      func() (string, error)
}
type moduleSettings interface {
	Fields() []Field
	Set(key, val string) error
}
type moduleActions interface {
	Actions() []Action
	Do(id string, args map[string]string) (string, error)
}

// contextualPoller is preferred for long-running checks. Legacy Tick
// remains the synchronous fallback for short, bounded reads.
type contextualPoller interface{ TickContext(context.Context) }
type probeDrainer interface{ drainProbe() }
type listenerOwner interface{ closeListeners() }

type moduleMonitor interface {
	ID() string
	Period() time.Duration
	Tick()
	Status() Status
	Metrics() map[string]float64
}
type Module interface {
	moduleSettings
	moduleActions
	moduleMonitor
	Name() string
	Color() string
	Order() int
	Tables() []Table
	Checks() []Check
	Exit() *Exit
}

// base — общая часть модулей: состояние под блокировкой и ответы по умолчанию.
type base struct {
	tk  sync.Mutex // одна проверка модуля за раз
	mu  sync.Mutex
	st  Status
	met map[string]float64
}

func (b *base) Status() Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.st
	st.KV = slices.Clone(st.KV)
	return st
}
func (b *base) setSt(level int, up bool, state, why string, kv ...[2]string) {
	b.mu.Lock()
	b.st.Level, b.st.Up, b.st.State, b.st.Why, b.st.KV = level, up, state, why, slices.Clone(kv)
	b.mu.Unlock()
}
func (b *base) busy(s string) { b.mu.Lock(); b.st.Busy = s; b.mu.Unlock() }
func (b *base) metric(k string, v float64) {
	b.mu.Lock()
	if b.met == nil {
		b.met = map[string]float64{}
	}
	b.met[k] = v
	b.mu.Unlock()
}
func (b *base) Metrics() map[string]float64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]float64{}
	for k, v := range b.met {
		out[k] = v
	}
	return out
}
func (b *base) Order() int            { return 50 }
func (b *base) Period() time.Duration { return 15 * time.Second }
func (b *base) Fields() []Field       { return nil }
func (b *base) Set(k, v string) error { return setCfg(k, v) }
func (b *base) Actions() []Action     { return nil }
func (b *base) Tables() []Table       { return nil }
func (b *base) Checks() []Check       { return nil }
func (b *base) Exit() *Exit           { return nil }
func (b *base) Do(string, map[string]string) (string, error) {
	return "", errors.New("такого действия у модуля нет")
}

// Необязательные свойства модуля.
type noPager interface{ NoPage() bool }            // своей вкладки нет (состояние показано на главной и в диагностике)
type fieldsFirster interface{ FieldsFirst() bool } // настройки выше таблиц (например, настройки сервера)

func hasPage(m Module) bool {
	if np, ok := m.(noPager); ok && np.NoPage() {
		return false
	}
	return true
}
func fieldsFirst(m Module) bool { f, ok := m.(fieldsFirster); return ok && f.FieldsFirst() }

// служебный модуль (удалённая диагностика): не узел сети — нет плитки на главной и графика в мониторинге
type auxer interface{ Aux() bool }

func isAux(m Module) bool { a, ok := m.(auxer); return ok && a.Aux() }

var Mods []Module
var workers = work.New()

// A scheduler owns both startup requests and the live poll channels.
// Slot registration and pending flags share a lock, so the handoff cannot
// lose a refresh. No module code runs under that lock.
type moduleScheduler struct {
	mu      sync.Mutex
	group   *work.Group
	slots   map[Module]chan struct{}
	pending map[Module]*moduleRefresh
}

func newModuleScheduler(group *work.Group) *moduleScheduler {
	return &moduleScheduler{group: group, slots: make(map[Module]chan struct{}), pending: make(map[Module]*moduleRefresh)}
}

var modulePolls = newModuleScheduler(workers)

func (s *moduleScheduler) attach(m Module) chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot := make(chan struct{}, 1)
	s.slots[m] = slot
	return slot
}
func (s *moduleScheduler) detach(m Module) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.slots, m)
}
func (s *moduleScheduler) signalLocked(m Module) bool {
	ch := s.slots[m]
	if ch == nil {
		return false
	}
	select {
	case ch <- struct{}{}:
	default:
	}
	return true
}
func (s *moduleScheduler) request(m Module, inline bool) {
	ctx := s.group.Context()
	s.mu.Lock()
	if ctx.Err() != nil || s.signalLocked(m) {
		s.mu.Unlock()
		return
	}
	if running := s.pending[m]; running != nil {
		running.again = true
		s.mu.Unlock()
		return
	}
	task := &moduleRefresh{done: make(chan struct{})}
	s.pending[m] = task
	s.mu.Unlock()
	if inline {
		s.drain(ctx, m, task)
		return
	}
	s.group.Go(func() { s.drain(ctx, m, task) })
}

type moduleRefresh struct {
	again bool
	done  chan struct{}
}

func (s *moduleScheduler) drain(ctx context.Context, m Module, task *moduleRefresh) {
	for {
		if ctx.Err() == nil {
			pollModuleOnce(ctx, m)
		}
		s.mu.Lock()
		if !task.again || ctx.Err() != nil || s.signalLocked(m) {
			delete(s.pending, m)
			close(task.done)
			s.mu.Unlock()
			return
		}
		task.again = false
		s.mu.Unlock()
	}
}

// A detached refresh started before attach must finish before the first
// periodic poll. Requests during the handoff are coalesced in the slot.
func (s *moduleScheduler) awaitStartup(ctx context.Context, m Module) bool {
	s.mu.Lock()
	task := s.pending[m]
	s.mu.Unlock()
	if task == nil {
		return ctx.Err() == nil
	}
	select {
	case <-ctx.Done():
		return false
	case <-task.done:
		return ctx.Err() == nil
	}
}

func requestRefresh(m Module) { modulePolls.request(m, false) }

// Registration is startup-only. Publish one immutable order before DNS,
// routing or any other background reader can inspect the registry.
var registryFrozen bool

func Register(m Module) {
	if registryFrozen {
		panic("module registration after startup")
	}
	Mods = append(Mods, m)
}
func freezeModules() error {
	seen := map[string]bool{}
	for _, m := range Mods {
		id := m.ID()
		if id == "" || seen[id] {
			return fmt.Errorf("повторный или пустой ID модуля %q", id)
		}
		seen[id] = true
	}
	// A provider registered first cannot know which dynamic tunnel IDs
	// will be loaded from disk. Validate the final combined namespace.
	for _, p := range registeredEgress {
		id := p.ID()
		if seen[id] || !egressIDPattern.MatchString(id) || id == "zapret.raw" {
			return fmt.Errorf("некорректный или занятый ID выхода %q", id)
		}
		seen[id] = true
	}
	sort.SliceStable(Mods, func(i, j int) bool { return Mods[i].Order() < Mods[j].Order() })
	registryFrozen = true
	return nil
}
func mod(id string) Module {
	for _, m := range Mods {
		if !olcVisible(m) {
			continue
		}
		if m.ID() == id {
			return m
		}
	}
	return nil
}

// startModules starts independent poll loops and reports when all have stopped.
func startModules(ctx context.Context) <-chan struct{} {
	initial := make(chan struct{}, len(Mods))
	var polls sync.WaitGroup
	polls.Add(len(Mods))
	for _, m := range Mods {
		refresh := modulePolls.attach(m)
		go func(m Module) {
			defer polls.Done()
			defer modulePolls.detach(m)
			if modulePolls.awaitStartup(ctx, m) {
				pollModule(ctx, m, initial, refresh)
			}
		}(m)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer polls.Wait()
		for i := 0; i < cap(initial); i++ {
			select {
			case <-ctx.Done():
				return
			case <-initial:
			}
		}
		if ctx.Err() == nil {
			routesStarting.Store(false)
			applySoon("начальные состояния модулей проверены")
		}
	}()
	return done
}

func pollModule(ctx context.Context, m Module, initial chan<- struct{}, refresh <-chan struct{}) {
	prev := m.Status().Up
	for ctx.Err() == nil {
		if pollModuleOnce(ctx, m) && initial != nil {
			initial <- struct{}{}
			initial = nil
		}
		if ctx.Err() != nil {
			return
		}
		if up := m.Status().Up; up != prev {
			prev = up
			Emit("exit.changed", m.ID())
		}
		timer := time.NewTimer(m.Period())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-refresh:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func pollModuleOnce(ctx context.Context, m Module) (success bool) {
	defer func() {
		if r := recover(); r != nil {
			Log("ERROR", "модуль %s: сбой в проверке: %v", m.ID(), r)
		}
	}()
	if moduleOperational(m) {
		if requireNoNetplanChange() != nil && (m.ID() == "wg" || m.Exit() != nil) {
			return true
		}
		if poll, ok := m.(contextualPoller); ok {
			poll.TickContext(ctx)
		} else {
			m.Tick()
		}
	}
	return true
}

// rate — скорость по счётчику байт между двумя вызовами.
type rate struct {
	last float64
	at   time.Time
}

func (r *rate) bps(total float64) float64 {
	now := time.Now()
	defer func() { r.last, r.at = total, now }()
	if r.at.IsZero() || total < r.last {
		return 0
	}
	if dt := now.Sub(r.at).Seconds(); dt > 0 {
		return (total - r.last) * 8 / dt
	}
	return 0
}
func fb(key, title, typ, def, help string, opts ...Opt) Field {
	return Field{Key: key, Title: title, Type: typ, Value: cfg(key, def), Help: help, Options: opts}
}

// A job already on a worker may complete synchronously in standalone mode.
func refreshAfterJob(m Module) { modulePolls.request(m, true) }
