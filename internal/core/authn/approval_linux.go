package authn

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
)

const approvalName = "approval.v1"

// The host keeps this receipt outside both restore domains. It pins the
// complete registry (including revoked UID reservations) and the precise
// predecessor permitted during recovery after interrupted activation.
type approval struct {
	Revision uint64
	Source   [sha256.Size]byte
	Previous [sha256.Size]byte
	Registry [sha256.Size]byte
}

// ApproveInstallation is the trusted host publisher's operation. Pass the
// independently authorized document, never a copy read back from install.v1.
// The host protects anchor against rollback and deletion, stops requests
// before publication and resumes only after successful activation or reopen.
// First approval requires an empty registry. Later approvals require the
// exact previous registry and cannot skip a pending activation.
func ApproveInstallation(path, anchor string, approved Installation) error {
	source, err := json.Marshal(approved)
	if err != nil || len(source) > maxRegistryBytes {
		return ErrPolicy
	}
	doc, err := decodeInstallation(source)
	if err != nil {
		return err
	}
	dir, err := lockPrivateDir(anchor)
	if err != nil {
		return err
	}
	defer dir.Close()
	reg, err := privateDir(path)
	if err != nil {
		return err
	}
	defer reg.Close()
	if err := distinctDirs(dir, reg); err != nil {
		return err
	}
	next := approval{Revision: doc.Revision, Source: sha256.Sum256(source)}
	old, err := readRegistry(int(reg.Fd()))
	first := doc.Revision == 1
	if first {
		if err == nil {
			return ErrRevision
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else {
		if err != nil {
			return err
		}
		prev, err := readApproval(dir)
		if err != nil {
			return err
		}
		if prev.Revision != doc.Revision-1 || old.revision != prev.Revision {
			return ErrRevision
		}
		if err = verifyRegistry(old, prev.Registry); err != nil {
			return err
		}
		next.Previous = prev.Registry
	}
	_, data, err := nextRegistry(old, doc.Revision-1, doc.Accounts)
	if err != nil {
		return err
	}
	next.Registry = sha256.Sum256(data)
	receipt, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err = replacePrivateFile(dir, approvalName, receipt, first); err != nil {
		return err
	}
	return dir.Sync()
}

func readApproval(dir *os.File) (approval, error) {
	data, err := readPrivateFile(int(dir.Fd()), approvalName)
	if err != nil {
		return approval{}, err
	}
	var approved approval
	if json.Unmarshal(data, &approved) != nil || approved.Revision == 0 {
		return approval{}, ErrPolicy
	}
	canonical, err := json.Marshal(approved)
	if err != nil || !bytes.Equal(data, canonical) {
		return approval{}, ErrPolicy
	}
	return approved, nil
}

func verifyRegistry(p *policy, digest [sha256.Size]byte) error {
	data, err := encodeRegistry(p)
	if err != nil || sha256.Sum256(data) != digest {
		return ErrPolicy
	}
	return nil
}

func distinctDirs(dirs ...*os.File) error {
	seen := make([]os.FileInfo, 0, len(dirs))
	for _, dir := range dirs {
		st, err := dir.Stat()
		if err != nil {
			return err
		}
		for _, other := range seen {
			if os.SameFile(st, other) {
				return ErrPolicy
			}
		}
		seen = append(seen, st)
	}
	return nil
}
