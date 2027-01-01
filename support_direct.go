package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"vpnguard/internal/support"
)

func registerDirectAPI(api apiRegistrar, str apiText) {
	api("support/core-trial", true, func(b map[string]json.RawMessage) (any, error) { return startCoreTrial(b, str) })
	api("support/direct", true, func(b map[string]json.RawMessage) (any, error) {
		if Sim || !webTailMode() {
			return nil, errors.New("прямой доступ запрещён в параметрах службы или симуляторе")
		}
		if str(b, "operation") == "addresses" {
			ips := support.DirectAddresses()
			sort.Strings(ips)
			return ips, nil
		}
		var minutes int
		if str(b, "mode") == "combined" {
			raw := str(b, "minutes")
			n, err := strconv.ParseUint(raw, 10, 16)
			if err != nil || n < 1 || n > 1440 || len(raw) > 4 || b["hours"] != nil {
				return nil, errors.New("укажите от 1 до 1440 целых минут")
			}
			minutes = int(n)
		} else if b["minutes"] != nil || b["sessionKey"] != nil {
			return nil, support.ErrConfig
		}
		hours, _ := strconv.Atoi(str(b, "hours"))
		access, err := directDiagnosticsAccess(str(b, "mode"), str(b, "confirm"), hours)
		if str(b, "operation") != "open" || err != nil {
			return nil, errors.New("подтвердите выбранный режим доступа")
		}
		if err := requireNoNetplanChange(); err != nil {
			return nil, err
		}
		port := 0
		if raw, ok := b["port"]; ok {
			var err error
			port, err = parseProbePort(raw)
			if err != nil || str(b, "mode") != "probe" {
				return nil, errors.New("для проверки укажите TCP-порт от 1024 до 65535")
			}
		}
		var via string
		if raw, ok := b["replyVia"]; ok {
			if json.Unmarshal(raw, &via) != nil || via == "" {
				return nil, support.ErrReplyInterface
			}
		}
		var upgrade bool
		if raw, ok := b["sshUpgrade"]; ok {
			if str(b, "mode") != "combined" || json.Unmarshal(raw, &upgrade) != nil {
				return nil, support.ErrConfig
			}
		}
		return remMod.openDirect(support.DirectOptions{SSHUpgrade: upgrade, Access: access, Minutes: minutes, SessionKey: str(b, "sessionKey"), Login: str(b, "login"), Mode: str(b, "mode"), Bind: str(b, "bind"), External: str(b, "external"), Digest: str(b, "digest"), Operator: str(b, "operator"), Hours: hours, Port: port, ReplyVia: via})
	})
}

func parseProbePort(raw json.RawMessage) (int, error) {
	var port string
	if err := json.Unmarshal(raw, &port); err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n < 1024 || len(port) > 5 {
		return 0, support.ErrConfig
	}
	return int(n), nil
}

func (m *remoteMod) openDirect(o support.DirectOptions) (any, error) {
	m.tk.Lock()
	defer m.tk.Unlock()
	if !webTailMode() || supportRunning() || remoteOn() {
		return nil, errors.New("сначала завершите действующий сеанс и проверьте параметры службы")
	}
	if !allow("support.direct", 6, time.Minute) {
		return nil, errors.New("слишком много запусков, повторите через минуту")
	}
	s, info, err := support.StartDirect(o, supportReport, m.supportAudit)
	if err != nil {
		if o.Mode == "probe" && o.Port != 0 && errors.Is(err, support.ErrListen) {
			return nil, fmt.Errorf("не удалось открыть TCP-порт %d. Проверьте, свободен ли он, или выберите другой", o.Port)
		}
		if errors.Is(err, support.ErrConfig) {
			return nil, errors.New("проверьте режим, срок и реквизиты подключения")
		}
		return nil, err
	}
	m.trackSupport(s)
	return info, nil
}

func (m *remoteMod) supportAudit(event string) {
	if strings.HasSuffix(event, "denied") && !allow("support.rejections", 6, time.Minute) {
		return
	}
	if event == "HTTP check" && !allow("support.check", 12, time.Minute) {
		return
	}
	Log("INFO", "Диагностика · %s", event)
	parts := strings.Fields(event)
	if len(parts) != 2 && !(len(parts) == 3 && (parts[0] == "SSH" || parts[0] == "HTTP+AES" || parts[0] == "Agent")) {
		return
	}
	result := map[string]string{"check": "Проверка доступности", "report": "Отчёт запрошен", "denied": "Отказ в доступе", "switching": "Канал передан OpenSSH", "closed": "Соединение закрыто", "connection": "Запрос соединения"}[parts[1]]
	if len(parts) == 3 {
		result = parts[1] + " · " + map[string]string{"started": "запуск", "completed": "проверка завершена", "ok": "выполнено", "failed": "отказ или ошибка"}[parts[2]]
	}
	m.rmu.Lock()
	defer m.rmu.Unlock()
	row := []string{time.Now().Format("02.01 15:04:05 MST"), parts[0], result}
	m.auditRows = append([][]string{row}, m.auditRows...)
	if len(m.auditRows) > 15 {
		m.auditRows = m.auditRows[:15]
	}
}
