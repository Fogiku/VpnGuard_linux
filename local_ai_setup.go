package main

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

//go:embed deploy/local_ai_setup.py
var aiSetupScript string

var localModels = []Opt{{"qwen2.5:1.5b", "Qwen 2.5 1.5B · для N200"}, {"qwen2.5:3b", "Qwen 2.5 3B"}, {"qwen2.5:7b", "Qwen 2.5 7B"}}

var aiSetup struct {
	sync.Mutex
	running bool
	status  string
}

func aiModel() string {
	return cfg("zapret.aiModel", strings.TrimSpace(os.Getenv("VPNGUARD_ZAPRET_MODEL")))
}

func aiSetupTable() Table {
	aiSetup.Lock()
	state := aiSetup.status
	aiSetup.Unlock()
	model := aiModel()
	if model == "" {
		model = "не выбрана"
	}
	if state == "" {
		state = "Установка сейчас не выполняется"
	}
	draftActivity.Lock()
	running, last, at := draftActivity.running, draftActivity.last, draftActivity.at
	draftActivity.Unlock()
	generation := "Сейчас нет запроса"
	if running != "" {
		generation = "Генерация · " + running
	}
	if at.IsZero() {
		last = "После запуска агента завершённых запросов нет"
	} else {
		last = at.UTC().Format(time.RFC3339) + " · " + last
	}
	for _, entry := range aiEntries() {
		if entry.Trigger != "Приоритет очереди" {
			continue
		}
		if entry.Finished == "" {
			generation = "Оценка приоритета очереди · " + entry.Model
			continue
		}
		finished, err := time.Parse(time.RFC3339, entry.Finished)
		if err == nil && (at.IsZero() || finished.After(at)) {
			at = finished
			last = entry.Finished + " · Приоритет очереди · " + entry.State
		}
	}
	return Table{Title: "Локальный ИИ", Cols: []string{"Выбранная модель", "Установка", "Запрос к модели сейчас", "Последний результат (UTC)"}, Rows: [][]string{{model, state, generation, last}}}
}

func setupLocalAI(model string) (string, error) {
	allowed := false
	for _, opt := range localModels {
		if model == opt.V {
			allowed = true
			break
		}
	}
	if !allowed {
		return "", errors.New("выберите модель из списка")
	}
	if Sim {
		return "Симулятор: установка Ollama и загрузка модели доступны на шлюзе Linux.", nil
	}
	aiSetup.Lock()
	if aiSetup.running {
		aiSetup.Unlock()
		return "", errors.New("настройка локального ИИ уже выполняется")
	}
	aiSetup.running, aiSetup.status = true, "Проверка Ollama"
	aiSetup.Unlock()
	workers.Go(func() {
		msg, err := prepareLocalAI(S, model, func(s string) { aiSetup.Lock(); aiSetup.status = s; aiSetup.Unlock() })
		aiSetup.Lock()
		defer aiSetup.Unlock()
		aiSetup.running = false
		aiSetup.status = msg
		if err != nil {
			aiSetup.status = err.Error()
		}
	})
	return "Начата настройка. Состояние отображается в таблице «Локальный ИИ».", nil
}

func prepareLocalAI(sys Sys, model string, progress func(string)) (string, error) {
	last := ""
	code := sys.Stream(90*time.Minute, aiSetupScript, func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && s != last {
			last = s
			progress(s)
		}
	}, "python3", "-I", "-u", "-", model)
	if code != 0 {
		return "", fmt.Errorf("настройка прервана (код %d). %s", code, last)
	}
	if err := setCfg("zapret.aiModel", model); err != nil {
		return "", err
	}
	return "Готово: " + model, nil
}
