//go:build !linux

package safecopy

import "errors"

func (s Snapshot) Restore(string) error {
	return errors.New("восстановление поддерживается только в Linux")
}
