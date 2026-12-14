// Модуль AmneziaWG: туннели awg-quick@<имя> из /etc/amnezia/amneziawg. Загрузка, просмотр, выбор и удаление
// конфигураций через веб, слежение за рукопожатием и трафиком, перезапуск и переход на другую конфигурацию.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	awgconf "vpnguard/internal/provider/amnezia"
	wireguard "vpnguard/internal/provider/wireguard"
)

type awg struct {
	transport atomic.Pointer[string]
	base
	fails           int
	recoveryAfter   time.Time
	recoveryProfile string
	restarted       bool
	recoveryError   string
	lastHandshake   atomic.Int64
	transferIface   string
	transferAt      time.Time
	peerBytes       map[string][2]uint64
	view            string
}

func init()                  { Register(&awg{}) }
func (m *awg) ID() string    { return "awg" }
func (m *awg) Name() string  { return "AmneziaWG" }
func (m *awg) Color() string { return "#9d8cff" }
func (m *awg) Order() int    { return 20 }
func (m *awg) dir() string   { return cfg("awg.dir", "/etc/amnezia/amneziawg") }
func (m *awg) name() string  { return cfg("awg.active", "awg0") }
func (m *awg) unit() string  { return "awg-quick@" + m.name() }
func (m *awg) configs() []string {
	var out []string
	for _, f := range S.List(m.dir()) {
		if strings.HasSuffix(f, ".conf") {
			out = append(out, strings.TrimSuffix(f, ".conf"))
		}
	}
	return out
}
func (m *awg) ok() bool { return probe(m.name(), cfg("vpn.probeUrl", "https://1.1.1.1")) }

// Tick serializes samples. Publish only complete directions from comparable dumps.
func (m *awg) updateTransfer(name, output string, at time.Time) {
	var next map[string][2]uint64
	var totals [2]float64
	complete := [2]bool{true, true}
	elapsed := at.Sub(m.transferAt).Seconds()
	for _, line := range strings.Split(strings.TrimSpace(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			next = nil
			break
		}
		rx, e1 := strconv.ParseUint(fields[1], 10, 64)
		tx, e2 := strconv.ParseUint(fields[2], 10, 64)
		if e1 != nil || e2 != nil {
			next = nil
			break
		}
		if next == nil {
			next = make(map[string][2]uint64)
		}
		if _, duplicate := next[fields[0]]; duplicate {
			next = nil
			break
		}
		counts := [2]uint64{rx, tx}
		next[fields[0]] = counts
		old, found := m.peerBytes[fields[0]]
		for i, n := range counts {
			if !found || n < old[i] {
				complete[i] = false
				continue
			}
			totals[i] += float64(n - old[i])
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i, key := range []string{"rx", "tx"} {
		if next == nil || name != m.transferIface || elapsed <= 0 || !complete[i] {
			delete(m.met, key)
			continue
		}
		if m.met == nil {
			m.met = make(map[string]float64)
		}
		m.met[key] = totals[i] * 8 / elapsed
	}
	m.transferIface, m.transferAt, m.peerBytes = name, at, next
}

func (m *awg) RecoveryStrategyIdentity() string {
	if id := m.transport.Load(); id != nil {
		return *id
	}
	return ""
}
func (m *awg) Tick() {
	m.tk.Lock()
	defer m.tk.Unlock()
	if cfg("awg.enabled", "true") != "true" {
		if active(m.unit()) {
			if err := awgServiceAction("stop", m.unit()); err != nil {
				m.setSt(2, false, "Не остановлена", err.Error())
				return
			}
		}
		m.updateTransfer("", "", time.Time{})
		m.lastHandshake.Store(0)
		m.setSt(-1, false, "Выключен", "модуль отключён в настройках")
		return
	}
	n := m.name()
	conf, err := S.ReadFile(m.dir() + "/" + n + ".conf")
	if err != nil {
		m.updateTransfer("", "", time.Time{})
		m.lastHandshake.Store(0)
		m.setSt(2, false, "Нет конфигурации", "Загрузите конфигурацию AmneziaWG на этой странице")
		return
	}
	if err := wireguard.RejectHooks(conf); err != nil {
		m.setSt(2, false, "Запрещённые команды AmneziaWG", err.Error())
		return
	}
	identity := draftHash(n + "|" + conf)
	m.transport.Store(&identity)
	if m.recoveryProfile != n {
		m.resetRecovery(n)
	}
	if !active(m.unit()) {
		if time.Now().Before(m.recoveryAfter) || !allow("awg.start", 5, 30*time.Minute) {
			m.setSt(2, false, "Ожидание запуска", m.recoveryError)
			return
		}
		if err := m.recoveryAction(n, func() error { return awgServiceAction("start", m.unit()) }); err != nil {
			m.recoveryFailed(err)
			return
		}
		Decide("WARN", "AmneziaWG: запущен туннель %s", n)
	}
	var stamp int64
	now := time.Now().Unix()
	if out, code := run("awg", "show", n, "latest-handshakes"); code == 0 {
		now = time.Now().Unix()
		stamp = awgconf.LatestHandshake(out, now)
	}
	m.lastHandshake.Store(stamp)
	recent, hs := awgconf.HandshakeStatus(stamp, now)
	transfer, code := run("awg", "show", n, "transfer")
	if code != 0 {
		transfer = ""
	}
	m.updateTransfer(n, transfer, time.Now())
	kv := [][2]string{{"Конфигурация", n}, {"Рукопожатие", hs}, {"Служба", m.unit()}}
	if awgProbe(n) {
		if m.fails > 0 {
			Decide("INFO", "AmneziaWG: трафик снова проходит (%s)", n)
		}
		m.resetRecovery(n)
		m.setSt(0, true, "Подключено", "", kv...)
		return
	}
	// A single unavailable endpoint or healthy transport must not trigger a restart.
	if recent || m.Metrics()["rx"] > 0 {
		m.resetRecovery(n)
		m.setSt(1, true, "Деградация проверки", "Обе HTTPS-цели недоступны, но есть свежее рукопожатие или входящий трафик. Туннель сохранён.", kv...)
		return
	}
	if !mod("inet").Status().Up || workers.Context().Err() != nil {
		m.fails = 0
		m.setSt(2, false, "Проверка отложена", "Нет подтверждённого доступа в интернет", kv...)
		return
	}
	m.fails++
	need := max(1, cfgInt("awg.failChecks", 2))
	why := fmt.Sprintf("Нет ответа двух HTTPS-целей и свежего рукопожатия, проверок подряд %d из %d", m.fails, need)
	if m.recoveryError != "" {
		why += " · " + m.recoveryError
	}
	m.setSt(2, false, "Нет трафика", why, kv...)
	if m.fails < need || time.Now().Before(m.recoveryAfter) {
		return
	}
	restart, fallback := cfgBool("awg.autoRestart", true), cfgBool("awg.autoSwitch", true)
	if !restart && !fallback {
		return
	}
	if !allow("awg.recovery", 5, 30*time.Minute) {
		m.setSt(2, false, "Достигнут лимит восстановления", why, kv...)
		return
	}
	m.recoveryAfter = time.Now().Add(time.Minute)
	m.fails = 0
	if restart && (!m.restarted || !fallback) {
		err := m.recoveryAction(n, func() error {
			m.restarted = true
			return awgServiceAction("restart", m.unit())
		})
		if err != nil {
			m.recoveryFailed(err)
			return
		}
		m.recoveryError = ""
		Decide("WARN", "AmneziaWG: подтверждена потеря связи, перезапущен %s", n)
		m.setSt(1, false, "Проверка после перезапуска", n, kv...)
		return
	}
	m.restarted = false
	if err := m.tryFallback(n); err != nil {
		m.recoveryFailed(err)
		return
	}
	m.resetRecovery(m.name())
	m.updateTransfer("", "", time.Time{})
	m.lastHandshake.Store(0)
	m.setSt(0, true, "Подключено", "Резерв проверен", [2]string{"Конфигурация", m.name()})
	Decide("WARN", "AmneziaWG: после проверки резерва выбран %s вместо %s", m.name(), n)
	Emit("routes.changed", "awg")
}

func awgProbe(name string) bool {
	primary := cfg("vpn.probeUrl", "https://1.1.1.1")
	secondary := "https://77.88.8.8"
	if strings.TrimRight(primary, "/") == secondary {
		secondary = "https://1.1.1.1"
	}
	return probe(name, primary) || probe(name, secondary)
}
func (m *awg) resetRecovery(n string) {
	m.fails, m.restarted, m.recoveryProfile, m.recoveryAfter, m.recoveryError = 0, false, n, time.Time{}, ""
}
func (m *awg) recoveryFailed(err error) {
	m.recoveryAfter = time.Now().Add(time.Minute)
	m.recoveryError = err.Error()
	m.setSt(2, false, "Ошибка восстановления", m.recoveryError)
	Decide("ERROR", "AmneziaWG: %v", err)
}

// Module lifecycle takes applyMu before tk. Never wait for applyMu with tk held.
// Probes run outside the network lease. Revalidate at each mutation.
func (m *awg) recoveryAction(previous string, change func() error) error {
	if !applyMu.TryLock() {
		return errors.New("применяются сетевые изменения")
	}
	defer applyMu.Unlock()
	release, err := beginNetworkChange()
	if err != nil {
		return err
	}
	defer release()
	if workers.Context().Err() != nil || !cfgBool("awg.enabled", true) || previous != m.name() {
		return errors.New("выбор туннеля изменился")
	}
	return change()
}

// Only an inactive Table=off profile can be staged alongside the current tunnel.
func (m *awg) tryFallback(previous string) error {
	var failures error
	for _, candidate := range m.configs() {
		if candidate == previous || !reAwgName.MatchString(candidate) {
			continue
		}
		unit := "awg-quick@" + candidate
		path := filepath.Join(m.dir(), candidate+".conf")
		conf, err := S.ReadFile(path)
		_, found, off := awgconf.Table(strings.Split(conf, "\n"), false)
		if err != nil || !found || !off || wireguard.RejectHooks(conf) != nil || active(unit) {
			continue
		}
		if err := m.recoveryAction(previous, func() error {
			latest, e := S.ReadFile(path)
			if e != nil || latest != conf {
				return errors.New("конфигурация резерва изменилась")
			}
			if active(unit) {
				return errors.New("резерв уже запущен")
			}
			return awgServiceAction("start", unit)
		}); err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if !awgProbe(candidate) {
			if err := awgServiceAction("stop", unit); err != nil {
				return err
			}
			failures = errors.Join(failures, fmt.Errorf("резерв %s не прошёл проверку", candidate))
			continue
		}
		committed := false
		err = m.recoveryAction(previous, func() error {
			latest, e := S.ReadFile(path)
			if e != nil || latest != conf || !active(unit) || !cfgBool("awg.autoSwitch", true) {
				return errors.New("состояние резерва изменилось")
			}
			if err := awgServiceAction("stop", "awg-quick@"+previous); err != nil {
				return err
			}
			committed = true // persistence now owns rollback of both units
			return persistAWGSelection(previous, candidate, true)
		})
		if !committed {
			err = errors.Join(err, awgServiceAction("stop", unit))
		} else if err == nil {
			identity := draftHash(candidate + "|" + conf)
			m.transport.Store(&identity)
		}
		return err
	}
	return errors.Join(errors.New("нет проверенного резерва, исходная конфигурация сохранена"), failures)
}

func (m *awg) Exit() *Exit { return &Exit{Iface: m.name(), Table: 102, Mark: 0x12} }
func (m *awg) Fields() []Field {
	var o []Opt
	for _, c := range m.configs() {
		o = append(o, Opt{c, c})
	}
	return []Field{fb("awg.enabled", "Модуль включён", "bool", "true", ""),
		fb("awg.active", "Активная конфигурация", "select", "awg0", "", o...),
		fb("awg.autoRestart", "Перезапускать при подтверждённом отказе", "bool", "true", "При свежем рукопожатии или росте входящего трафика туннель сохраняется."),
		fb("awg.autoSwitch", "Переходить на другую конфигурацию при сбое", "bool", "true", ""),
		fb("awg.failChecks", "Неудачных проверок до восстановления", "number", "2", "")}
}

// Caller holds tk so recovery cannot restart the unit while disabling it.
func (m *awg) disable() error {
	unit := m.unit()
	if err := awgServiceAction("stop", unit); err != nil {
		return err
	}
	if err := setCfg("awg.enabled", "false"); err != nil {
		if cfgBool("awg.enabled", true) {
			return errors.Join(err, awgServiceAction("start", unit))
		}
		return err
	}
	m.resetRecovery("")
	m.updateTransfer("", "", time.Time{})
	m.lastHandshake.Store(0)
	m.setSt(-1, false, "Выключен", "модуль отключён в настройках")
	return nil
}

// The previous selection remains authoritative if saving the new one fails.
func persistAWGSelection(previous, selected string, switched bool) error {
	err := setCfg("awg.active", selected)
	if err == nil || !switched {
		return err
	}
	err = fmt.Errorf("не удалось сохранить конфигурацию %s: %w", selected, err)
	if stopErr := awgServiceAction("stop", "awg-quick@"+selected); stopErr != nil {
		return errors.Join(err, stopErr)
	}
	return errors.Join(err, awgServiceAction("start", "awg-quick@"+previous))
}

func (m *awg) Set(k, v string) error {
	m.tk.Lock()
	defer m.tk.Unlock()
	if k == "awg.failChecks" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			return errors.New("нужно от 1 до 100 проверок")
		}
	}
	if (k == "awg.autoRestart" || k == "awg.autoSwitch") && v != "true" && v != "false" {
		return errors.New("нужно true или false")
	}
	if k == "awg.enabled" && v == "false" {
		if !cfgBool(k, true) {
			return nil
		}
		return m.disable()
	}
	if k == "awg.active" && v != m.name() {
		if v == "" || filepath.Base(v) != v {
			return errors.New("некорректное имя конфигурации")
		}
		if _, err := S.ReadFile(filepath.Join(m.dir(), v+".conf")); err != nil {
			return fmt.Errorf("конфигурация %s недоступна: %w", v, err)
		}
		previous := m.name()
		enabled := cfgBool("awg.enabled", true)
		if enabled {
			old := m.unit()
			if err := awgServiceAction("stop", old); err != nil {
				return err
			}
			if err := awgServiceAction("start", "awg-quick@"+v); err != nil {
				return errors.Join(err, awgServiceAction("start", old))
			}
		}
		if err := persistAWGSelection(previous, v, enabled); err != nil {
			return err
		}
		Emit("routes.changed", "awg")
		requestRefresh(m)
		return nil
	}
	if err := setCfg(k, v); err != nil {
		return err
	}
	requestRefresh(m)
	return nil
}

var awgPreviewKey = regexp.MustCompile(`(?im)^([ \t]*(?:[#;][ \t]*)?(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*)[^\r\n]*`)

var reAwgName = regexp.MustCompile(`^[a-z0-9_-]{1,15}$`)

// Inspect only active Table directives inside [Interface]. In repair mode
// keep comments, spacing and the contents of peer sections intact.
func (m *awg) Actions() []Action {
	return []Action{
		{ID: "add", Title: "Загрузить конфигурацию", Args: []Field{{Key: "name", Title: "Имя (латиница, до 15 знаков)", Type: "text"}, {Key: "text", Title: "Текст файла .conf", Type: "textarea"}}},
		{ID: "restart", Title: "Перезапустить туннель", Confirm: "Клиенты на этом выходе на несколько секунд потеряют связь. Перезапустить?"},
		{ID: "stop", Title: "Остановить", Danger: true, Confirm: "Остановить туннель AmneziaWG и выключить модуль?"},
	}
}
func awgServiceAction(action, unit string) error {
	name := strings.TrimPrefix(unit, "awg-quick@")
	conf, err := S.ReadFile(filepath.Join(cfg("awg.dir", "/etc/amnezia/amneziawg"), name+".conf"))
	if err == nil {
		if err := wireguard.RejectHooks(conf); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, code := run("systemctl", action, unit); code != 0 {
		return fmt.Errorf("systemctl %s %s: код завершения %d", action, unit, code)
	}
	return nil
}
func (m *awg) Do(id string, a map[string]string) (string, error) {
	row := a["row"]
	switch id {
	case "activate", "view", "delete":
		if row == "" || filepath.Base(row) != row {
			return "", errors.New("некорректное имя конфигурации")
		}
	}
	path := func(n string) string { return m.dir() + "/" + n + ".conf" }
	switch id {
	case "add":
		if !reAwgName.MatchString(a["name"]) {
			return "", errors.New("имя: только строчная латиница, цифры, - и _, до 15 знаков")
		}
		t, err := awgconf.Normalize(a["text"])
		if err != nil {
			return "", err
		}
		if err := S.WriteFile(path(a["name"]), t, 0o600); err != nil {
			return "", err
		}
		return "Конфигурация " + a["name"] + " сохранена", nil
	case "restart":
		m.tk.Lock()
		defer m.tk.Unlock()
		if !cfgBool("awg.enabled", true) {
			return "", errors.New("сначала включите модуль AmneziaWG в настройках")
		}
		if err := awgServiceAction("restart", m.unit()); err != nil {
			return "", err
		}
		requestRefresh(m)
		return "Туннель перезапущен", nil
	case "stop":
		m.tk.Lock()
		defer m.tk.Unlock()
		if err := m.disable(); err != nil {
			return "", err
		}
		return "Туннель остановлен, модуль выключен", nil
	case "activate":
		if err := m.Set("awg.active", row); err != nil {
			return "", err
		}
		return "Активна конфигурация " + row, nil
	case "view":
		if _, err := S.ReadFile(path(row)); err != nil {
			return "", err
		}
		m.mu.Lock()
		m.view = row
		m.mu.Unlock()
		return "Конфигурация показана ниже, ключи скрыты", nil
	case "delete":
		m.tk.Lock()
		defer m.tk.Unlock()
		if row == m.name() {
			return "", errors.New("нельзя удалить активную конфигурацию — сначала выберите другую")
		}
		if err := S.Remove(path(row)); err != nil {
			return "", err
		}
		m.mu.Lock()
		if m.view == row {
			m.view = ""
		}
		m.mu.Unlock()
		return "Конфигурация " + row + " удалена", nil
	}
	return "", errors.New("неизвестное действие")
}
func (m *awg) Tables() []Table {
	m.mu.Lock()
	selected := m.view
	m.mu.Unlock()
	var preview string
	var rows [][]string
	activeName := m.name()
	for _, c := range m.configs() {
		t, err := S.ReadFile(m.dir() + "/" + c + ".conf")
		if selected == c && err == nil {
			preview = c + ".conf\n\n" + awgPreviewKey.ReplaceAllString(t, "${1}(скрыто)")
		}
		st := "в запасе"
		if c == activeName {
			st = "активна"
		}
		rows = append(rows, []string{c, confVal(t, "Endpoint"), confVal(t, "Address"), st})
	}
	out := []Table{{Title: "Конфигурации", Cols: []string{"Имя", "Сервер", "Адрес", "Состояние"}, Rows: rows, Empty: "Конфигураций нет — загрузите файл .conf",
		Actions: []Action{{ID: "activate", Title: "Сделать активной"}, {ID: "view", Title: "Показать"}, {ID: "delete", Title: "Удалить", Danger: true, Confirm: "Удалить конфигурацию?"}}}}
	if preview != "" {
		out = append(out, Table{Title: "Просмотр", Text: preview})
	}
	return out
}
func (m *awg) Checks() []Check {
	return []Check{
		{ID: "awg.unit", Title: "Туннель AmneziaWG запущен", FixTitle: "Запустить",
			Run: func() Finding {
				return Finding{OK: active(m.unit()), Text: m.unit(), Hint: "Если не запускается — проверьте модуль ядра amneziawg: он пересобирается при обновлении ядра"}
			},
			Fix: func() (string, error) {
				return m.Do("restart", nil)
			}},
		{ID: "awg.handshake", Title: "Сервер отвечает на рукопожатие",
			Run: func() Finding {
				recent, text := awgconf.HandshakeStatus(m.lastHandshake.Load(), time.Now().Unix())
				return Finding{OK: recent, Text: text, Hint: "Сервер недоступен, сменил ключи или блокируется. Проверьте сервер или загрузите другую конфигурацию"}
			}},
		{ID: "awg.traffic", Title: "Трафик проходит через туннель",
			Run: func() Finding { return Finding{OK: m.ok(), Text: "HTTPS-запрос через " + m.name()} }},
		{ID: "awg.table", Title: "В конфигурации стоит Table = off", FixTitle: "Исправить конфигурацию",
			Run: func() Finding {
				t, _ := S.ReadFile(m.dir() + "/" + m.name() + ".conf")
				_, found, off := awgconf.Table(strings.Split(t, "\n"), false)
				return Finding{OK: found && off, Text: m.name() + ".conf", Hint: "Без этой строки awg-quick заберёт себе весь трафик шлюза в обход правил"}
			},
			Fix: func() (string, error) {
				m.tk.Lock()
				defer m.tk.Unlock()
				p := m.dir() + "/" + m.name() + ".conf"
				t, err := S.ReadFile(p)
				if err != nil {
					return "", err
				}
				n, err := awgconf.Normalize(t)
				if err != nil {
					return "", err
				}
				if err := S.WriteFile(p, n, 0o600); err != nil {
					return "", err
				}
				if !cfgBool("awg.enabled", true) {
					return "Конфигурация исправлена, модуль выключен", nil
				}
				if err := awgServiceAction("restart", m.unit()); err != nil {
					return "", err
				}
				return "строка добавлена, туннель перезапущен", nil
			}},
	}
}
