package store

import "context"

// CheckScopes verifies the complete, sorted inventory of a dedicated store.
// Call under the same WithActive lock as recovery. A missing executor must
// never silently remove a profile from the readiness check.
func (s *Store) CheckScopes(ctx context.Context, scopes []string) error {
	rows, err := s.db.QueryContext(ctx, `SELECT scope, min(revision) FROM revisions
 GROUP BY scope ORDER BY scope LIMIT ?`, len(scopes)+1)
	if err != nil {
		return err
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var scope string
		var first int64
		if err := rows.Scan(&scope, &first); err != nil {
			return err
		}
		if n >= len(scopes) || scopes[n] != scope || first != 0 {
			return ErrIntegrity
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if n == 0 || n != len(scopes) {
		return ErrIntegrity
	}
	return nil
}
