// Простые модули: «Интернет» (провайдер и состояние системы) и два выхода без служб — «Напрямую» и «Заблокировать».
package main

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"vpnguard/internal/work"
)

type wanLookup struct {
	refresh work.Flight[string]
	sync.Mutex
	iface string
	until time.Time
}

var wanCache wanLookup

func wanIface() string {
	if w := cfg("net.wan", ""); w != "" {
		return w
	}
	return wanCache.lookup(S)
}
func (w *wanLookup) lookup(sys Sys) string {
	return w.refresh.Do(func() string {
		w.Lock()
		old := w.iface
		fresh := time.Now().Before(w.until)
		w.Unlock()
		if fresh {
			return old
		}
		iface := ""
		out, code := sys.Run(2*time.Second, "", "ip", "route", "get", "1.1.1.1")
		if code == 0 {
			f := strings.Fields(out)
			for i := 0; i+1 < len(f); i++ {
				if f[i] == "dev" {
					iface = f[i+1]
					break
				}
			}
		}
		w.Lock()
		w.iface = iface
		w.until = time.Now().Add(10 * time.Second)
		if code != 0 {
			w.until = time.Now().Add(time.Second)
		}
		w.Unlock()
		if old != "" && old != iface {
			Emit("routes.changed", "wan")
		}
		return iface
	})
}

type inet struct {
	base
	fails int
}

func init()                           { Register(&inet{}); Register(&direct{}); Register(&block{}) }
func (m *inet) ID() string            { return "inet" }
func (m *inet) Name() string          { return "Интернет" }
func (m *inet) Color() string         { return "#9fb3c8" }
func (m *inet) Order() int            { return 1 }
func (m *inet) Period() time.Duration { return 10 * time.Second }

// Своей вкладки нет: состояние провайдера — на главной, проверки системы и настройки — в диагностике.
func (m *inet) NoPage() bool { return true }
func (m *inet) Tick() {
	m.tk.Lock()
	defer m.tk.Unlock()
	w := wanIface()
	ok := probe(w, "https://1.1.1.1") || probe(w, "https://77.88.8.8")
	if ok {
		if m.fails >= 2 {
			Decide("INFO", "Интернет провайдера восстановлен")
			Emit("inet.restored", "")
		}
		m.fails = 0
		m.setSt(0, true, "Есть связь", "", [2]string{"Интерфейс", w})
		return
	}
	m.fails++
	if m.fails == 2 {
		Decide("ERROR", "Провайдер не отвечает (%s) → туннели не перезапускаются, ждём восстановления связи", w)
		Emit("inet.lost", "")
	}
	m.setSt(2, false, "Нет связи", "провайдер не отвечает: это не сбой VPN", [2]string{"Интерфейс", w})
}
func (m *inet) Fields() []Field {
	fields := []Field{fb("modules.olc", "Включить olcRTC", "bool", "false", "Показывает модуль и сохранённые профили. Службы устройств запускаются отдельно."), fb("net.wan", "Интерфейс провайдера", "text", "", "Пусто — определять автоматически"),
		fb("vpn.extraWireGuard", "Дополнительные выходы WireGuard", "text", "", "Имена настроенных исходящих интерфейсов через запятую. Список вступает в силу после перезапуска VpnGuard."),
		fb(coldWireGuardKey, "Холодные резервы WireGuard", "text", "", "Уже настроенные дополнительные интерфейсы через запятую. Агент запрашивает запуск wg-quick при отказе маршрута. Требуется Table = off."),
		fb("vpn.externalTUN", "Внешние TUN-выходы", "text", "", "Имена уже управляемых внешней службой TUN-интерфейсов. VpnGuard не запускает эту службу. Список применяется после перезапуска агента."),
		fb("vpn.extraAmneziaWG", "Дополнительные выходы AmneziaWG", "text", "", "Имена настроенных AmneziaWG-интерфейсов. Список применяется после перезапуска агента."),
		fb("vpn.externalXFRM", "Интерфейсы IPsec XFRM", "text", "", "Имена XFRM-интерфейсов, уже созданных службой IPsec. Список применяется после перезапуска агента."),
		fb("vpn.externalOpenVPN", "Интерфейсы OpenVPN", "text", "", "Имена уже настроенных TUN-интерфейсов OpenVPN. Список применяется после перезапуска агента."),
		fb("vpn.externalOpenConnect", "Интерфейсы OpenConnect", "text", "", "Имена настроенных TUN-интерфейсов OpenConnect. Список применяется после перезапуска агента."),
		fb("vpn.externalSSTP", "Интерфейсы SSTP", "text", "", "PPP-интерфейсы уже настроенных SSTP-туннелей. Список применяется после перезапуска агента."),
		fb("vpn.externalVTI", "Интерфейсы IPsec VTI", "text", "", "Имена настроенных интерфейсов VTI IPv4. Список применяется после перезапуска агента."),

		fb("vpn.probeUrl", "Адрес для проверки туннелей", "text", "https://1.1.1.1", ""),
		fb("net.qualityEnabled", "Измерять качество соединений", "bool", "true", "Пять ICMP-пакетов примерно раз в 30 секунд через WAN и активные VPN. Автовыбор использует две сопоставимые серии и включается отдельно для каждой политики."),
		fb("net.qualityIP", "IPv4-адрес для измерений", "text", "1.1.1.1", "Один контрольный адрес для RTT, потерь ICMP и изменения RTT. Отсутствие ping не означает недоступность приложений."),
		fb("net.diagnoseHTTPS", "Разбирать причины сбоев HTTPS", "bool", "false", "Сравнивает контрольный URL через разные выходы, включая WAN. Требуются измерения качества."),
		fb("net.autoPrewarmEgress", "Заранее поднимать резерв", "bool", "false", "Готовит управляемый холодный резерв после двух серий с потерями. Смена маршрута по-прежнему определяется политикой."),
		fb("net.selfHealEgress", "Восстанавливать управление выходами", "bool", "false", "Восстанавливает удалённую таблицу VpnGuard и перезапускает неисправный управляемый резерв с ограничением частоты."),
		fb("net.localNetworks", "Локальные сети без VPN", "textarea", "", "IPv4-подсети через запятую. Доступ к этим сетям, SSH и вебу шлюза не отправляется в VPN."),
		fb("net.pinFlows", "Сохранять маршрут соединений", "bool", "false", "Автоподбор по метрикам сохраняет доступный путь активных соединений. Изменение правил вручную может переподключить затронутые соединения. Выключение разрешает смену пути действующих соединений.")}
	if cfgBool("modules.olc", false) {
		fields = append(fields, fb("vpn.olcRTC", "Выходы olcRTC (TCP)", "text", "", "Имена TUN-интерфейсов tun2socks через запятую. Настройте клиент olcRTC и адаптер, сохраните список и перезапустите VpnGuard."))
	}
	return fields
}
func (m *inet) Set(key, value string) error {
	if key == "net.wan" {
		applyMu.Lock()
		defer applyMu.Unlock()
		zones, err := configuredIngress()
		if err != nil {
			return err
		}
		if len(zones) != 0 {
			if !extraIfaceName.MatchString(value) {
				return fmt.Errorf("при настроенном LAN нужен явно назначенный интерфейс WAN")
			}
			for _, zone := range zones {
				if zone.Shared && zone.Interface != value {
					return fmt.Errorf("сначала отключите режим общего порта %s", zone.Interface)
				}
				if !zone.Shared && zone.Interface == value {
					return fmt.Errorf("%s уже назначен доверенным входом", value)
				}
			}
		}
	}
	if key == "modules.olc" {
		olcControl.Lock()
		defer olcControl.Unlock()
		if value != "true" && value != "false" {
			return fmt.Errorf("неверное значение")
		}
		if value == "false" && !Sim {
			if err := stopOlcServices(); err != nil {
				return err
			}
		}
		return setCfg(key, value)
	}
	if key == coldWireGuardKey {
		m.tk.Lock()
		defer m.tk.Unlock()
		names, err := parseColdWireGuard(value, cfg("vpn.extraWireGuard", ""))
		if err != nil {
			return err
		}
		return setCfg(key, strings.Join(names, ","))
	}
	if key == "vpn.extraWireGuard" || key == "vpn.olcRTC" || key == "vpn.externalTUN" || key == "vpn.extraAmneziaWG" || key == "vpn.externalXFRM" || key == "vpn.externalOpenVPN" ||
		key == "vpn.externalOpenConnect" || key == "vpn.externalSSTP" || key == "vpn.externalVTI" {
		m.tk.Lock()
		defer m.tk.Unlock()
		values := map[string]string{
			"vpn.extraWireGuard": cfg("vpn.extraWireGuard", ""),
			"vpn.olcRTC":         cfg("vpn.olcRTC", ""),
			"vpn.externalTUN":    cfg("vpn.externalTUN", ""),
		}
		values[key] = value
		if _, err := parseColdWireGuard(cfg(coldWireGuardKey, ""), values["vpn.extraWireGuard"]); err != nil {
			return err
		}
		extra := extraTransportSettings()
		transport := ""
		for i := range extra {
			if extra[i].key == key {
				extra[i].value, transport = value, extra[i].transport
			}
		}
		exits, err := configuredTunnelExits(values["vpn.extraWireGuard"], values["vpn.olcRTC"], values["vpn.externalTUN"], extra...)
		if err != nil {
			return err
		}
		names := make([]string, 0, len(exits))
		for _, exit := range exits {
			if exit.transport == transport && exit.olcRTC == (key == "vpn.olcRTC") && exit.externalTUN == (key == "vpn.externalTUN") {
				names = append(names, exit.iface)
			}
		}
		return setCfg(key, strings.Join(names, ","))
	}
	if key == "net.qualityIP" {
		value = strings.TrimSpace(value)
		if !validQualityIP(value) {
			return fmt.Errorf("нужен IPv4-адрес одного узла для ICMP-измерений")
		}
		return setCfg(key, value)
	}
	if key == "net.qualityEnabled" || key == "net.diagnoseHTTPS" || key == "net.autoPrewarmEgress" || key == "net.selfHealEgress" {
		if value != "true" && value != "false" {
			return fmt.Errorf("нужно true или false")
		}
		return setCfg(key, value)
	}
	if key == "net.localNetworks" || key == "net.pinFlows" {
		return setNetworkPolicy(key, value)
	}
	return m.base.Set(key, value)
}
func (m *inet) Checks() []Check {
	val := func(cmd string, a ...string) string { o, _ := run(cmd, a...); return strings.TrimSpace(o) }
	return []Check{
		{ID: "sys.inet", Title: "Интернет провайдера доступен",
			Run: func() Finding {
				return Finding{OK: probe(wanIface(), "https://1.1.1.1"), Text: "напрямую через " + wanIface(), Hint: "Проверьте кабель, роутер и баланс у провайдера. Туннели без него не поднимутся"}
			}},
		{ID: "sys.forward", Title: "Пересылка пакетов включена", FixTitle: "Включить",
			Run: func() Finding {
				return Finding{OK: val("sysctl", "-n", "net.ipv4.ip_forward") == "1", Text: "net.ipv4.ip_forward", Hint: "Без неё клиенты WG-Server не получат интернет"}
			},
			Fix: func() (string, error) {
				run("sysctl", "-w", "net.ipv4.ip_forward=1")
				return "пересылка включена", nil
			}},
		{ID: "sys.time", Title: "Часы синхронизированы", FixTitle: "Включить синхронизацию",
			Run: func() Finding {
				return Finding{OK: val("timedatectl", "show", "-p", "NTPSynchronized", "--value") == "yes", Text: "timedatectl", Hint: "При неверном времени не проходят TLS и рукопожатия"}
			},
			Fix: func() (string, error) {
				run("timedatectl", "set-ntp", "true")
				return "синхронизация включена", nil
			}},
		{ID: "sys.disk", Title: "На диске есть место",
			Run: func() Finding {
				out, code := run("df", "--output=pcent", "/")
				if code != 0 {
					return Finding{Text: fmt.Sprintf("не удалось измерить заполнение диска (код df: %d)", code)}
				}
				lines := strings.Split(strings.TrimSpace(out), "\n")
				invalid := Finding{Text: "не удалось измерить заполнение диска: некорректный вывод df"}
				if len(lines) != 2 {
					return invalid
				}
				percent, ok := strings.CutSuffix(strings.TrimSpace(lines[1]), "%")
				if !ok {
					return invalid
				}
				usage, err := strconv.ParseUint(percent, 10, 8)
				if err != nil || usage > 100 {
					return invalid
				}
				return Finding{OK: usage < 90, Text: fmt.Sprintf("занято %d%%", usage), Hint: "Очистите журналы: journalctl --vacuum-size=200M"}
			}},
	}
}

type direct struct{ base }

func (*direct) NoPage() bool    { return true }
func (m *direct) ID() string    { return "direct" }
func (m *direct) Name() string  { return "Напрямую" }
func (m *direct) Color() string { return "#9fb3c8" }
func (m *direct) Order() int    { return 40 }
func (m *direct) Tick()         {}

// Состояние «Напрямую» — это состояние интернета провайдера, читается каждый раз заново.
func (m *direct) Status() Status {
	if mod("inet").Status().Up {
		return Status{Level: 0, Up: true, State: "через провайдера"}
	}
	return Status{Level: 2, State: "провайдер не отвечает"}
}
func (m *direct) Exit() *Exit { return &Exit{Iface: wanIface(), Table: 0, Mark: 0x14} }

type block struct{ base }

func (*block) NoPage() bool    { return true }
func (m *block) ID() string    { return "block" }
func (m *block) Name() string  { return "Заблокировать" }
func (m *block) Color() string { return "#ff4d5e" }
func (m *block) Order() int    { return 45 }
func (m *block) Tick()         { m.setSt(0, true, "трафик отбрасывается", "") }
func (m *block) Exit() *Exit   { return &Exit{Block: true, Mark: 0x1f} }
