package routing

// Profiles is a single immutable snapshot for dry-run across profiles.
// The caller supplies authoritative client and ingress IDs, never a
// client-selected policy. The same binding must not have two owners.
type Profiles struct {
	plans  map[string]*Plan
	owners map[Member]*Plan
}

// CompileProfiles validates the entire snapshot before exposing any of it.
// Compile alone remains useful for an isolated edit of one profile.
func CompileProfiles(candidates []Candidate) (Profiles, error) {
	if len(candidates) == 0 || len(candidates) > 64 {
		return Profiles{}, ErrInvalid
	}
	set := Profiles{plans: make(map[string]*Plan, len(candidates)), owners: make(map[Member]*Plan)}
	for _, c := range candidates {
		if _, ok := set.plans[c.Fence.Scope]; ok {
			return Profiles{}, ErrConflict
		}
		p, err := Compile(c)
		if err != nil {
			return Profiles{}, err
		}
		for _, m := range p.policy.Members {
			if _, exists := set.owners[m]; exists {
				return Profiles{}, ErrConflict
			}
			set.owners[m] = &p
		}
		set.plans[c.Fence.Scope] = &p
	}
	return set, nil
}

// Preview resolves the owner first. Never try another profile on failure.
// Exit health must be the current snapshot for the supplied scope.
func (s Profiles) Preview(current Fence, f Flow, up map[string]bool) (Decision, error) {
	return s.PreviewAt(current, f, up, 0)
}

func (s Profiles) PreviewAt(current Fence, f Flow, up map[string]bool, now int64) (Decision, error) {
	p, ok := s.owners[f.Member]
	if !ok || p != s.plans[current.Scope] {
		return Decision{Action: Block}, ErrScope
	}
	return p.PreviewAt(current, f, up, now)
}
