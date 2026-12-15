package main

import (
	"context"
	"errors"
)

func zapretRecoveryPresets() []zStrategy {
	return append(builtinZapretStrategies(), transportReserve)
}

func (m *zapret2) RecoveryStrategies() []RecoveryStrategy {
	if !strategyEnabled() {
		return nil
	}
	var rows []RecoveryStrategy
	for _, preset := range zapretRecoveryPresets() {
		rows = append(rows, RecoveryStrategy{"nfqueue:" + preset.Name, preset.Name, "isolated"})
	}
	return rows
}

func (m *zapret2) TrialRecovery(ctx context.Context, req RecoveryTrialRequest) (RecoveryTrialResult, error) {
	for _, preset := range zapretRecoveryPresets() {
		if req.Strategy != "nfqueue:"+preset.Name {
			continue
		}
		if err := ctx.Err(); err != nil {
			return RecoveryTrialResult{}, err
		}
		msg, err := trialZapretArgs(preset.Name, preset.Args, "http")
		if err != nil {
			return RecoveryTrialResult{}, err
		}
		return RecoveryTrialResult{Outcome: "passed", Detail: msg}, nil
	}
	return RecoveryTrialResult{}, errors.New("выберите опубликованный профиль nfqws2")
}
