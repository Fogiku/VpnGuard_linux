package manifest

import (
	"fmt"
	"slices"
)

// Order validates the complete set before returning a deterministic startup
// order. Reverse the result to stop dependents before their dependencies.
// The empty set is valid. An error never exposes a partial startup plan.
func Order(modules []Manifest) ([]string, error) {
	deps := make(map[string][]string, len(modules))
	ids := make([]string, 0, len(modules))
	for _, m := range modules {
		if err := m.CompatibleV1(); err != nil {
			return nil, err
		}
		if _, exists := deps[m.ModuleID]; exists {
			return nil, fmt.Errorf("%w: duplicate %s", ErrDependency, m.ModuleID)
		}
		ids = append(ids, m.ModuleID)
		deps[m.ModuleID] = slices.Sorted(slices.Values(m.Dependencies))
	}
	slices.Sort(ids)
	visiting := make(map[string]bool)
	done := make(map[string]bool)
	var order []string
	var visit func(string) error
	visit = func(id string) error {
		if done[id] {
			return nil
		}
		if visiting[id] {
			return fmt.Errorf("%w: cycle at %s", ErrDependency, id)
		}
		children, ok := deps[id]
		if !ok {
			return fmt.Errorf("%w: missing %s", ErrDependency, id)
		}
		visiting[id] = true
		for _, dep := range children {
			if err := visit(dep); err != nil {
				return err
			}
		}
		delete(visiting, id)
		done[id] = true
		order = append(order, id)
		return nil
	}
	for _, id := range ids {
		if err := visit(id); err != nil {
			return nil, err
		}
	}
	return order, nil
}
