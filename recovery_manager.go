package main

import (
	"context"
	"errors"
	"sync"
)

// Trial and application-search adapters may share an exit but must never
// concurrently measure or change it. Emergency route repair stays independent.
type recoveryManager struct{ busy sync.Map }

var recoveries recoveryManager

func (m *recoveryManager) begin(ctx context.Context, id string) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := requireNetworkIdle(); err != nil {
		return nil, err
	}
	if _, busy := m.busy.LoadOrStore(id, true); busy {
		return nil, errors.New("для выхода уже выполняется проверка восстановления")
	}
	budget := currentResourceBudget()
	finish, ok := beginOptionalWork(budget.HTTPSDiagnostics, budget)
	if !ok {
		m.busy.Delete(id)
		return nil, errors.New("ресурсный лимит диагностики исчерпан")
	}
	return sync.OnceFunc(func() { finish(); m.busy.Delete(id) }), nil
}

// Long observations must not hold the network lease. Discard stale
// measurements instead of delaying emergency changes or recording them
// against the new policy. Maintenance adapters own their live transitions.
func checkObservation(ctx context.Context, revision uint64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := requireNetworkIdle(); err != nil {
		return err
	}
	if routeCounterRevision.Load() != revision {
		return errors.New("маршруты изменились во время проверки, измерение устарело")
	}
	return nil
}
