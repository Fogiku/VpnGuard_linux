package main

import (
	"encoding/json"
	"sync"
	"time"
)

type aiEntry struct {
	ID                                                 uint64
	Started, Finished, Model, Scenario, Trigger, State string
	Request                                            json.RawMessage `json:",omitempty"`
	Response                                           string          `json:",omitempty"`
}

var aiJournal struct {
	sync.Mutex
	next    uint64
	entries []aiEntry
}

func beginAI(model, scenario, trigger string) uint64 {
	aiJournal.Lock()
	defer aiJournal.Unlock()
	aiJournal.next++
	entry := aiEntry{ID: aiJournal.next, Started: time.Now().UTC().Format(time.RFC3339), Model: model, Scenario: scenario, Trigger: trigger, State: "Подготовка"}
	aiJournal.entries = append([]aiEntry{entry}, aiJournal.entries[:min(31, len(aiJournal.entries))]...)
	return entry.ID
}

func updateAI(id uint64, update func(*aiEntry)) {
	aiJournal.Lock()
	defer aiJournal.Unlock()
	for i := range aiJournal.entries {
		if aiJournal.entries[i].ID == id {
			update(&aiJournal.entries[i])
			return
		}
	}
}

func aiEntries() []aiEntry {
	aiJournal.Lock()
	defer aiJournal.Unlock()
	return append([]aiEntry(nil), aiJournal.entries...)
}

func finishAIEvent(id uint64, state string) {
	updateAI(id, func(e *aiEntry) { e.State = state; e.Finished = time.Now().UTC().Format(time.RFC3339) })
}
