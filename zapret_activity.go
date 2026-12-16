package main

import (
	"sync"
	"time"
)

var draftActivity struct {
	sync.Mutex
	running string
	last    string
	at      time.Time
}

func zapretActivity() map[string]any {
	draftActivity.Lock()
	defer draftActivity.Unlock()
	reason := "Гипотезы проверяются в изолированной сети"
	if aiModel() == "" {
		reason = "Локальная модель не выбрана. Автономный поиск доступен без ИИ."
	}
	if draftActivity.running != "" {
		reason = "Генерация варианта · " + draftActivity.running
	}
	return map[string]any{"enabled": automationEnabled(), "state": reason, "last": draftActivity.last}
}
