package main

import (
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"vpnguard/internal/support"
)

func registerDirectAPI(api apiRegistrar, str apiText) {
	api("support/direct", true, func(b map[string]json.RawMessage) (any, error) {
		if Sim || !webTailMode() {
			return nil, errors.New("прямой доступ запрещён в параметрах службы или симуляторе")
		}
		if str(b, "operation") == "addresses" {
			ips := support.DirectAddresses()
			sort.Strings(ips)
			return ips, nil
		}
		confirm := "read-report"
		if str(b, "mode") == "probe" {
			confirm = "check-only"
		}
		if str(b, "operation") != "open" || str(b, "confirm") != confirm {
			return nil, errors.New("подтвердите выбранный режим доступа")
		}
		if err := requireNoNetplanChange(); err != nil {
			return nil, err
		}
		hours, _ := strconv.Atoi(str(b, "hours"))
		return remMod.openDirect(support.DirectOptions{Mode: str(b, "mode"), Bind: str(b, "bind"), External: str(b, "external"), Digest: str(b, "digest"), Operator: str(b, "operator"), Hours: hours})
	})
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
	if len(parts) != 2 {
		return
	}
	result := map[string]string{"check": "Проверка доступности", "report": "Отчёт запрошен", "denied": "Отказ в доступе"}[parts[1]]
	m.rmu.Lock()
	defer m.rmu.Unlock()
	row := []string{time.Now().Format("02.01 15:04:05 MST"), parts[0], result}
	m.auditRows = append([][]string{row}, m.auditRows...)
	if len(m.auditRows) > 15 {
		m.auditRows = m.auditRows[:15]
	}
}
