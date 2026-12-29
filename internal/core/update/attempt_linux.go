package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"vpnguard/internal/core/store"
)

const attemptFile = "attempt.v1"

// The host must place this directory outside all rollback domains under
// trusted parents. The checksum detects damage, not malicious replacement.
type attemptMark struct {
	Installation string
	Highest      uint64
}

func (m attemptMark) encode() []byte {
	b, _ := json.Marshal(m)
	sum := sha256.Sum256(b)
	return append(sum[:], b...)
}

func (i Installer) attemptLock(ctx context.Context) (*os.File, error) {
	path := i.AttemptDirectory
	if path == "" || i.Backups.Receiver.Installation == "" {
		return nil, store.ErrIntegrity
	}
	// Reject aliases through a parent symlink as well as symlink leaves.
	// The host is still responsible for excluding bind-mounted aliases.
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || resolved != path {
		return nil, store.ErrIntegrity
	}
	for _, domain := range []string{i.Directory, i.Backups.Archive, i.Backups.Catalog, i.Backups.Receiver.Directory} {
		real, err := filepath.EvalSymlinks(domain)
		if err != nil || real != domain {
			return nil, store.ErrIntegrity
		}
		if !filepath.IsAbs(domain) || filepath.Clean(domain) != domain || domain == "/" || path == "/" ||
			strings.HasPrefix(path+"/", domain+"/") || strings.HasPrefix(domain+"/", path+"/") {
			return nil, store.ErrIntegrity
		}
	}
	return lockDirectory(ctx, path)
}

// Lock both for the entire transaction so a second recovery root for this
// installation cannot race the selected root, even during a trial probe.
func (i Installer) lock(ctx context.Context) (*os.File, *os.File, error) {
	root, err := lockDirectory(ctx, i.Directory)
	if err != nil || i.AttemptDirectory == "" {
		return root, nil, err
	}
	d, err := i.attemptLock(ctx)
	if err != nil {
		root.Close()
		return nil, nil, err
	}
	return root, d, nil
}

// InitializeAttemptFloor is an explicit host provisioning operation. Never
// reconstruct a missing external mark automatically from a restored journal.
func (i Installer) InitializeAttemptFloor(ctx context.Context) error {
	if i.AttemptFloor == 0 {
		return store.ErrIntegrity
	}
	d, err := i.attemptLock(ctx)
	if err != nil {
		return err
	}
	defer d.Close()
	if names, e := d.Readdirnames(1); len(names) != 0 || !errors.Is(e, io.EOF) {
		return store.ErrDiverged
	}
	return i.publishAttempt(ctx, d, i.AttemptFloor)
}

func (i Installer) checkAttempt(highest uint64) error {
	if highest < i.AttemptFloor {
		return store.ErrDiverged
	}
	if i.AttemptDirectory == "" {
		return nil
	}
	b, err := read(filepath.Join(i.AttemptDirectory, attemptFile), 4096)
	if err != nil {
		return errors.Join(store.ErrDiverged, err)
	}
	if !bytes.Equal(b, (attemptMark{i.Backups.Receiver.Installation, highest}).encode()) {
		return store.ErrDiverged
	}
	return nil
}

// Publish before the trial. A crash between the two publications requires
// reconciliation with the host's independent pin, never a second trial.
func (i Installer) publishAttempt(ctx context.Context, d *os.File, highest uint64) error {
	if d == nil {
		return nil
	}
	raw := (attemptMark{i.Backups.Receiver.Installation, highest}).encode()
	if len(raw) > 4096 {
		return store.ErrIntegrity
	}
	tmp, err := os.CreateTemp(d.Name(), ".attempt-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err = errors.Join(write(tmp, raw), ctx.Err()); err != nil {
		return err
	}
	if err = os.Rename(tmp.Name(), filepath.Join(d.Name(), attemptFile)); err != nil {
		return err
	}
	return d.Sync()
}
