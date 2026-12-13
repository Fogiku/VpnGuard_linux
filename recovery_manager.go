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
