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
)

type awg struct {
	base
	fails         int
	lastHandshake atomic.Int64
	transferIface string
	transferAt    time.Time
	peerBytes     map[string][2]uint64
	view          string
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
func latestAWGHandshake(output string, now int64) int64 {
	var latest int64
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		stamp, err := strconv.ParseInt(fields[1], 10, 64)
		if err == nil && stamp > latest && stamp <= now {
			latest = stamp
		}
	}
	return latest
}

func awgHandshakeStatus(stamp, now int64) (bool, string) {
	if stamp <= 0 || stamp > now {
		return false, "нет данных о рукопожатии"
	}
	age := now - stamp
	return age < 180, fmt.Sprintf("%d с назад", age)
}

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
	if err := rejectWGHooks(conf); err != nil {
		m.setSt(2, false, "Запрещённые команды AmneziaWG", err.Error())
		return
	}
	if !active(m.unit()) {
		if allow("awg.start", 5, 30*time.Minute) {
			_ = awgServiceAction("start", m.unit())
			Decide("WARN", "AmneziaWG: туннель %s не запущен → запуск", n)
		}
	}
	var stamp int64
	now := time.Now().Unix()
	if out, code := run("awg", "show", n, "latest-handshakes"); code == 0 {
		now = time.Now().Unix()
		stamp = latestAWGHandshake(out, now)
	}
	m.lastHandshake.Store(stamp)
	recent, hs := awgHandshakeStatus(stamp, now)
	transfer, code := run("awg", "show", n, "transfer")
	if code != 0 {
		transfer = ""
	}
	m.updateTransfer(n, transfer, time.Now())
	kv := [][2]string{{"Конфигурация", n}, {"Рукопожатие", hs}, {"Служба", m.unit()}}
	if m.ok() {
		if m.fails > 0 {
			Decide("INFO", "AmneziaWG: трафик снова проходит (%s)", n)
		}
		m.fails = 0
		m.setSt(0, true, "Подключено", "", kv...)
		return
	}
	m.fails++
	why := "проверка через " + n + " не проходит"
	if !recent {
		why = "сервер не отвечает на рукопожатие: недоступен или блокируется провайдером"
	}
	m.setSt(2, false, "Нет трафика", why, kv...)
	need := cfgInt("awg.failChecks", 2)
	if m.fails == need && allow("awg.restart", 5, 30*time.Minute) {
		Decide("WARN", "AmneziaWG: трафик не проходит %d проверки подряд → перезапуск туннеля %s", m.fails, n)
		_ = awgServiceAction("restart", m.unit())
	} else if m.fails == need+1 && cfgBool("awg.autoSwitch", true) {
		selected, err := tryAWGFallback(n, m.configs(), func(action, name string) bool {
			return awgServiceAction(action, "awg-quick@"+name) == nil
		}, func(name string) bool { return probe(name, cfg("vpn.probeUrl", "https://1.1.1.1")) })
		if err != nil {
			Decide("ERROR", "AmneziaWG: %s", err)
			return
		}
		if selected != "" {
			if err := persistAWGSelection(n, selected, true); err != nil {
				Decide("ERROR", "AmneziaWG: %s", err)
				return
			}
			Decide("WARN", "AmneziaWG: %s не отвечает → переключено на конфигурацию %s", n, selected)
			m.fails = 0
			Emit("routes.changed", "awg")
		}
	}
}

func tryAWGFallback(current string, configs []string, service func(string, string) bool, check func(string) bool) (string, error) {
	stopped := false
	for _, candidate := range configs {
		if candidate == current {
			continue
		}
		if !stopped {
			if !service("stop", current) {
				return "", fmt.Errorf("не удалось остановить %s", current)
			}
			stopped = true
		}
		if service("start", candidate) && check(candidate) {
			return candidate, nil
		}
		if !service("stop", candidate) {
			return "", fmt.Errorf("не удалось остановить резервный туннель %s", candidate)
		}
	}
	if !stopped {
		return "", nil
	}
	if !service("start", current) {
		return "", fmt.Errorf("не удалось восстановить туннель %s", current)
	}
	return "", fmt.Errorf("резервные туннели не прошли проверку, запущена исходная конфигурация %s", current)
}

func (m *awg) Exit() *Exit { return &Exit{Iface: m.name(), Table: 102, Mark: 0x12} }
func (m *awg) Fields() []Field {
	var o []Opt
	for _, c := range m.configs() {
		o = append(o, Opt{c, c})
	}
	return []Field{fb("awg.enabled", "Модуль включён", "bool", "true", ""),
		fb("awg.active", "Активная конфигурация", "select", "awg0", "", o...),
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
	m.fails = 0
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
func awgTable(lines []string, repair bool) (header int, found, allOff bool) {
	header = -1
	allOff = true
	inInterface := false
	for i, line := range lines {
		code, _, _ := strings.Cut(line, "#")
		trimmed := strings.TrimSpace(code)
		if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
			inInterface = strings.EqualFold(trimmed, "[Interface]")
			if inInterface && header < 0 {
				header = i
			}
			continue
		}
		key, value, ok := strings.Cut(code, "=")
		if !inInterface || !ok || !strings.EqualFold(strings.TrimSpace(key), "Table") {
			continue
		}
		found = true
		old := strings.TrimSpace(value)
		if old == "off" {
			continue
		}
		allOff = false
		if repair {
			start := len(key) + 1 + len(value) - len(strings.TrimLeft(value, " \t"))
			lines[i] = line[:start] + "off" + line[start+len(old):]
		}
	}
	return
}

// normalizeAwg проверяет конфигурацию и добавляет Table = off: маршрутами управляет VpnGuard, а не awg-quick.
func normalizeAwg(text string) (string, error) {
	if err := rejectWGHooks(text); err != nil {
		return "", err
	}
	text = strings.ReplaceAll(text, "\r\n", "\n")
	for _, need := range []string{"[Interface]", "[Peer]", "PrivateKey", "PublicKey", "Endpoint"} {
		if !strings.Contains(text, need) {
			return "", errors.New("в конфигурации нет «" + need + "»")
		}
	}
	lines := strings.Split(text, "\n")
	header, found, _ := awgTable(lines, true)
	if header < 0 {
		return "", errors.New("в конфигурации нет секции [Interface]")
	}
	if !found {
		lines[header] += "\nTable = off"
	}
	return strings.TrimSpace(strings.Join(lines, "\n")) + "\n", nil
}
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
		if err := rejectWGHooks(conf); err != nil {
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
		t, err := normalizeAwg(a["text"])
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
				recent, text := awgHandshakeStatus(m.lastHandshake.Load(), time.Now().Unix())
				return Finding{OK: recent, Text: text, Hint: "Сервер недоступен, сменил ключи или блокируется. Проверьте сервер или загрузите другую конфигурацию"}
			}},
		{ID: "awg.traffic", Title: "Трафик проходит через туннель",
			Run: func() Finding { return Finding{OK: m.ok(), Text: "HTTPS-запрос через " + m.name()} }},
		{ID: "awg.table", Title: "В конфигурации стоит Table = off", FixTitle: "Исправить конфигурацию",
			Run: func() Finding {
				t, _ := S.ReadFile(m.dir() + "/" + m.name() + ".conf")
				_, found, off := awgTable(strings.Split(t, "\n"), false)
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
				n, err := normalizeAwg(t)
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
