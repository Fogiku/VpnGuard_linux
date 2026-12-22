package modulehost

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"vpnguard/contracts/rpc"
)

const credentialFile = "probe.key"

// Credential contains only public metadata. The trusted installer must
// retain this profile-specific pin outside the package and its backups.
type Credential struct {
	Dir    string
	SHA256 [sha256.Size]byte
}

func fingerprint(profile string, key []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte("vpnguard.probe.v1\x00" + profile + "\x00"))
	h.Write(key)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum
}

func credentialPath(dir string) bool {
	if !filepath.IsAbs(dir) || dir == "/" || filepath.Clean(dir) != dir {
		return false
	}
	resolved, err := filepath.EvalSymlinks(dir)
	return err == nil && resolved == dir
}

// InstallCredential writes a new random service credential once. For rotation,
// provision a fresh private directory and switch the external pin. Never
// overwrite, adopt or log an existing key. Parent directories must be trusted.
func InstallCredential(dir, profile string) (Credential, error) {
	if !rpc.ValidID(profile) || !credentialPath(dir) {
		return Credential{}, rpc.Validation
	}
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_DIRECTORY, 0)
	if err != nil {
		return Credential{}, rpc.Denied
	}
	d := os.NewFile(uintptr(fd), dir)
	defer d.Close()
	if privateFile(d, syscall.S_IFDIR|0700) != nil {
		return Credential{}, rpc.Denied
	}
	n, err := syscall.Openat(fd, credentialFile, syscall.O_WRONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_CREAT|syscall.O_EXCL, 0600)
	if err != nil {
		return Credential{}, rpc.Denied
	}
	f := os.NewFile(uintptr(n), credentialFile)
	var key [32]byte
	defer clear(key[:])
	rand.Read(key[:])
	_, err = f.Write(key[:])
	if errors.Join(err, privateFile(f, syscall.S_IFREG|0600), f.Sync(), f.Close(), d.Sync()) != nil {
		// The file was exclusively created above. A crash may also leave
		// an unpinned file. It must never grant access on a later retry.
		_ = syscall.Unlinkat(fd, credentialFile)
		return Credential{}, rpc.Unavailable
	}
	return Credential{Dir: dir, SHA256: fingerprint(profile, key[:])}, nil
}

func (c Credential) check(dir, profile string) error {
	if !credentialPath(dir) || !credentialPath(c.Dir) ||
		strings.HasPrefix(c.Dir+"/", dir+"/") || strings.HasPrefix(dir+"/", c.Dir+"/") {
		return rpc.Denied
	}
	key, source, err := readTrustFile(c.Dir, credentialFile, 32)
	defer clear(key)
	if err != nil || len(key) != 32 {
		return rpc.Denied
	}
	slot, err := os.Stat(dir)
	if err != nil || os.SameFile(slot, source) {
		return rpc.Denied
	}
	got := fingerprint(profile, key)
	if subtle.ConstantTimeCompare(got[:], c.SHA256[:]) != 1 {
		return rpc.Denied
	}
	return nil
}
