package main

import (
	"strconv"
	"time"
)

const dpiHistoryLimit = 16

type dpiSampleCounts struct {
	TargetServices int `json:"targetServices"`
	Packets        int `json:"packets"`
	Recognized     int `json:"recognized"`
	Unknown        int `json:"unknown"`
	Bound          int `json:"bound"`
}

type zapretFlowCounts struct {
	Replied  int  `json:"replied"`
	Pending  int  `json:"pending"`
	Unknown  int  `json:"unknown"`
	Repeated *int `json:"repeated,omitempty"`
}

func zapretObservation(rows []flowRow, repeated map[dpiRowKey]bool) *zapretFlowCounts {
	counts := &zapretFlowCounts{}
	for _, row := range rows {
		if !zapretObservedTransport(row) {
			continue
		}
		switch {
		case row.SeenReply == nil:
			counts.Unknown++
		case *row.SeenReply:
			counts.Replied++
		default:
			counts.Pending++
		}
	}
	if repeated != nil {
		n := len(repeated)
		counts.Repeated = &n
	}
	return counts
}

type dpiSampleResult struct {
	Zapret       *zapretFlowCounts `json:"zapret,omitempty"`
	Source       string            `json:"source,omitempty"`
	Interface    string            `json:"-"`
	SnapshotRows *int              `json:"snapshotRows,omitempty"`
	Truncated    bool              `json:"truncated,omitempty"`
	Description  string            `json:"description"`
	At           int64             `json:"at"`
	Status       string            `json:"status"`
	Counts       *dpiSampleCounts  `json:"counts,omitempty"`
}

// Only these fixed status descriptions and numeric aggregates leave the gateway.
var dpiStatuses = map[string]string{
	"idle": "Ожидание внешнего IPv4-соединения клиента LAN", "simulation": "Имитация", "worker": "Сборщик недоступен", "missing": "ndpiReader отсутствует",
	"version": "Несовместимая версия nDPI", "permission": "Недостаточно прав", "interface": "Ошибка доступа к интерфейсу или памяти",
	"drops": "Потеря пакетов при захвате", "format": "Ошибка формата выборки", "reader": "Ошибка nDPI",
	"empty": "Нет пакетов IPv4 TCP/UDP", "sample": "Обработано",
}

type dpiHistoryPage struct {
	SchemaVersion int               `json:"schemaVersion"`
	Enabled       bool              `json:"enabled"`
	Samples       []dpiSampleResult `json:"samples"`
}

func (m *flowModule) diagnosticDPI() dpiHistoryPage {
	m.mu.Lock()
	defer m.mu.Unlock()
	page := dpiHistoryPage{SchemaVersion: 1, Enabled: cfgBool("flows.enabled", false) && cfgBool("flows.dpiEnabled", false), Samples: []dpiSampleResult{}}
	if page.Enabled {
		page.Samples = append(page.Samples, m.dpiHistory...)
	}
	return page
}

func dpiHistoryTable(samples []dpiSampleResult) Table {
	t := Table{Title: "История выборок nDPI", Cols: []string{"Время", "Результат", "Строк в снимке шлюза", "Пакетов", "Потоков в CSV", "С меткой протокола", "Из них целевых сервисов", "Unknown", "Связано с conntrack"}, Note: "Последние 16 попыток. Снимок IPv4 шлюза сделан после выборки интерфейса. Целевые сервисы: YouTube, Discord, Telegram, Netflix и Steam.", Rows: [][]string{}}
	for i := len(samples) - 1; i >= 0; i-- {
		s := samples[i]
		row := []string{time.Unix(s.At, 0).Format(time.RFC3339), s.Description + " · " + s.Source}
		snapshot := "—"
		if s.SnapshotRows != nil {
			snapshot = strconv.Itoa(*s.SnapshotRows)
			if s.Truncated {
				snapshot += " (неполный)"
			}
		}
		row = append(row, snapshot)
		if c := s.Counts; c != nil {
			row = append(row, strconv.Itoa(c.Packets), strconv.Itoa(c.Recognized+c.Unknown), strconv.Itoa(c.Recognized), strconv.Itoa(c.TargetServices), strconv.Itoa(c.Unknown), strconv.Itoa(c.Bound))
		} else {
			row = append(row, "—", "—", "—", "—", "—", "—")
		}
		t.Rows = append(t.Rows, row)
	}
	return t
}
