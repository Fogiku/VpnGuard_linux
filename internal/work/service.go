package work

import "fmt"

// Service defines the ordered startup contract. Each hook registers its
// listeners or tasks and returns without waiting for network readiness.
type Service struct {
	ID       string
	Requires []string
	Start    func()
}

// Start validates the entire ordering before invoking the first hook.
// Forward dependencies (including cycles) are invalid.
func Start(plan []Service) error {
	seen := make(map[string]bool, len(plan))
	for _, svc := range plan {
		if svc.ID == "" || seen[svc.ID] || svc.Start == nil {
			return fmt.Errorf("некорректная служба %q", svc.ID)
		}
		for _, dep := range svc.Requires {
			if !seen[dep] {
				return fmt.Errorf("служба %q требует запуска %q", svc.ID, dep)
			}
		}
		seen[svc.ID] = true
	}
	for _, svc := range plan {
		svc.Start()
	}
	return nil
}
