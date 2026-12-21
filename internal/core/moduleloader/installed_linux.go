package moduleloader

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"runtime"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/manifest"
)

// The pilot ships one self-contained executable. Never dispatch scripts or
// follow a package-specified ELF interpreter outside the signed bytes.
func staticELF(artifact []byte) bool {
	f, err := elf.NewFile(bytes.NewReader(artifact))
	if err != nil {
		return false
	}
	defer f.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if want == 0 || f.Machine != want || f.Type != elf.ET_EXEC || f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return false
	}
	entry := false
	for _, p := range f.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return false
		}
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && f.Entry >= p.Vaddr && f.Entry-p.Vaddr < p.Filesz {
			entry = true
		}
	}
	return entry
}

// Installed pins verified bytes. No pathname in the store is executable.
type Installed struct {
	file      *os.File
	verified  manifest.Verified
	signature [ed25519.SignatureSize]byte
}

func seal(v manifest.Verified, artifact []byte) (*Installed, error) {
	fd, err := unix.MemfdCreate("vpnguard-module", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "module")
	if _, err = f.Write(artifact); err == nil {
		err = f.Chmod(0500)
	}
	if err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	// Measure the actual sealed image, including any unexpected trailing
	// bytes, before making its descriptor available to the process adapter.
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, maxArtifact+1))
	if err != nil || n != int64(len(artifact)) || hex.EncodeToString(h.Sum(nil)) != v.Manifest().ArtifactDigest {
		f.Close()
		return nil, manifest.ErrIntegrity
	}
	return &Installed{file: f, verified: v}, nil
}

func (i *Installed) Verified() manifest.Verified { return i.verified }
func (i *Installed) Close() error                { return i.file.Close() }

// CheckTrust authenticates the original signature over the manifest pinned
// to this sealed descriptor. A newly signed replacement on disk cannot confer
// trust on a running image. The artifact digest was checked after sealing.
func (i *Installed) CheckTrust(trust map[string]manifest.Key) error {
	m := i.verified.Manifest()
	key, ok := trust[m.SignatureID]
	if !ok || key.Revoked || len(key.Public) != ed25519.PublicKeySize {
		return manifest.ErrUntrusted
	}
	data, err := m.Canonical()
	if err != nil || !ed25519.Verify(key.Public, data, i.signature[:]) {
		return manifest.ErrUntrusted
	}
	return nil
}

// Command passes only the sealed descriptor at fd 3, with no inherited
// environment. The trusted caller may configure stdio before Start. Keep
// Installed open through Start and leave Path and ExtraFiles unchanged.
func (i *Installed) Command(ctx context.Context, args ...string) (*exec.Cmd, error) {
	if i.file == nil || i.file.Fd() == ^uintptr(0) {
		return nil, os.ErrClosed
	}
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.ExtraFiles = []*os.File{i.file}
	cmd.Env = []string{}
	return cmd, nil
}
