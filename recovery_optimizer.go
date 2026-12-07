package main

import (
	"errors"
	"slices"
	"time"
)

const recoveryOptimizerFile = "recovery-optimizer.json"

type recoveryOptimizerState struct {
	Mode       string `json:"mode"`
	Generation uint64 `json:"generation"`
	Changed    int64  `json:"changed"`
	Completed  uint64 `json:"completed"`
}

type recoveryOptimizerView struct {
	recoveryOptimizerState
	Pending int    `json:"pending"`
	Running string `json:"running,omitempty"`
}

func optimizerView() recoveryOptimizerView {
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	state := applicationSearch.optimizer
	if state.Mode == "" {
		state.Mode = "auto"
	}
	return recoveryOptimizerView{state, len(applicationSearch.pending), applicationSearch.running}
}

func setOptimizerMode(action string) (recoveryOptimizerView, error) {
	mode := map[string]string{"start": "running", "resume": "running", "pause": "paused", "stop": "stopped"}[action]
	if mode == "" {
		return recoveryOptimizerView{}, errors.New("выберите запуск, паузу, продолжение или остановку")
	}
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	next := applicationSearch.optimizer
	if next.Mode != mode {
		next.Mode, next.Changed = mode, time.Now().Unix()
		next.Generation++
		if err := saveJSON(recoveryOptimizerFile, next); err != nil {
			return recoveryOptimizerView{}, err
		}
		applicationSearch.optimizer = next
		if applicationSearch.cancelAutomatic != nil {
			applicationSearch.cancelAutomatic()
		}
		applicationSearch.pending = slices.DeleteFunc(applicationSearch.pending, func(job applicationSearchJob) bool {
			if !job.req.AllowLive {
				return false
			}
			delete(applicationSearch.inUse, job.key)
			return true
		})
	}
	return recoveryOptimizerView{next, len(applicationSearch.pending), applicationSearch.running}, nil
}

func currentOptimizerGeneration(generation uint64) bool {
	applicationSearch.Lock()
	defer applicationSearch.Unlock()
	state := applicationSearch.optimizer
	return state.Generation == generation && (state.Mode == "" || state.Mode == "running")
}

func optimizerAllowsAutomatic() bool {
	mode := optimizerView().Mode
	return mode == "auto" || mode == "running"
}
