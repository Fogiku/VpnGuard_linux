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

const aiHistoryFile = "ai-results.json"

// The archive contains only completion metadata. Prompts and model replies stay in RAM.
func archivedResults(entries []aiEntry, now time.Time) []aiEntry {
	var results []aiEntry
	for _, e := range entries {
		at, err := time.Parse(time.RFC3339, e.Finished)
		if err != nil || now.Sub(at) > 30*24*time.Hour || at.After(now.Add(time.Minute)) {
			continue
		}
		e.Request = nil
		e.Response = ""
		e.State = truncateHistoryField(e.State, 512, "…")
		results = append(results, e)
		if len(results) == 32 {
			break
		}
	}
	return results
}
func loadAIHistory() {
	aiJournal.Lock()
	defer aiJournal.Unlock()
	var saved []aiEntry
	if !loadJSON(aiHistoryFile, &saved) {
		return
	}
	aiJournal.entries = archivedResults(saved, time.Now())
	for _, e := range aiJournal.entries {
		aiJournal.next = max(aiJournal.next, e.ID)
	}
	if len(saved) != len(aiJournal.entries) {
		if err := saveJSON(aiHistoryFile, aiJournal.entries); err != nil {
			Log("WARN", "архив ИИ: %v", err)
		}
	}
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
			wasOpen := aiJournal.entries[i].Finished == ""
			update(&aiJournal.entries[i])
			if wasOpen && aiJournal.entries[i].Finished != "" {
				if err := saveJSON(aiHistoryFile, archivedResults(aiJournal.entries, time.Now())); err != nil {
					Log("WARN", "архив ИИ: %v", err)
				}
			}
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
