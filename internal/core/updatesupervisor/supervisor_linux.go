// Package updatesupervisor executes a signed Core pilot from the independent
// updater. Production services remain quiescent throughout this bounded trial.
// Only a trusted release key may authorize code under the updater's local UID.
package updatesupervisor

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/internal/core/update"
)

var ErrHealth = errors.New("Core pilot did not complete the readiness protocol")

// Apply runs outside the Core process. Installer controls the exclusive
// durable trial, snapshot, postflight and fallback selection. A parent crash
// requires Installer.Recover on the next boot, never a repeated candidate.
func Apply(ctx context.Context, i update.Installer, release update.Bundle, timeout time.Duration) (update.Slot, error) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return update.Slot{}, os.ErrPermission
	}
	return i.Apply(ctx, release, timeout, func(trial context.Context, slot update.Slot) error {
		payload, err := i.TrialCore(trial, slot)
		if err != nil {
			return err
		}
		image, err := boot(trial, i.Directory, payload, slot.Manifest)
		if err != nil {
			return err
		}
		defer image.Close()
		return i.RehearseTrial(trial, slot, func(path, expected string) error {
			return verifyCopy(trial, image, path, expected)
		})
	})
}

// Recover validates the previous release with a real, independent process
// before completing a rollback interrupted by a supervisor crash.
func Recover(ctx context.Context, i update.Installer, timeout time.Duration) (update.Slot, error) {
	if os.Geteuid() == 0 || os.Getegid() == 0 {
		return update.Slot{}, os.ErrPermission
	}
	if timeout <= 0 {
		return update.Slot{}, ErrHealth
	}
	return i.RecoverChecked(ctx, func(ctx context.Context, slot update.Slot, payload []byte) error {
		trial, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		// A previous released pilot can predate the optional copy command.
		// Its sealed fallback data is verified by the installer itself.
		image, err := boot(trial, i.Directory, payload, slot.Manifest)
		if err != nil {
			return err
		}
		return image.Close()
	})
}

func boot(ctx context.Context, dir string, payload []byte, manifest update.Manifest) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	image, err := pin(payload, manifest)
	if err != nil {
		return nil, err
	}
	if err = exercise(ctx, image, dir); err != nil {
		return nil, errors.Join(err, image.Close())
	}
	return image, nil
}

func command(ctx context.Context, image *os.File, work string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/proc/self/fd/3", args...)
	cmd.Dir = work
	cmd.Env = []string{}
	cmd.ExtraFiles = []*os.File{image}
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	return cmd
}

var ErrData = errors.New("Core pilot did not verify the staged database")

func verifyCopy(ctx context.Context, image *os.File, path, expected string) error {
	cmd := command(ctx, image, filepath.Dir(path), "--pilot-check-copy", path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return errors.Join(ErrData, err)
	}
	detach := context.AfterFunc(ctx, func() { out.Close() })
	defer detach()
	// One extra byte proves that the result is not the expected record.
	got, readErr := io.ReadAll(io.LimitReader(out, int64(len(expected)+1)))
	if readErr != nil || string(got) != expected {
		_ = cmd.Process.Kill()
	}
	exit := cmd.Wait()
	if readErr != nil || string(got) != expected || exit != nil || ctx.Err() != nil {
		return errors.Join(ErrData, readErr, exit, ctx.Err())
	}
	return nil
}

// Require a self-contained executable. A path-based exec of the staged
// file could run replacement bytes after verification.
func pin(data []byte, manifest update.Manifest) (*os.File, error) {
	if int64(len(data)) != manifest.Bytes || sha256.Sum256(data) != manifest.Core {
		return nil, update.ErrRelease
	}
	image, err := elf.NewFile(bytes.NewReader(data))
	if err != nil {
		return nil, update.ErrRelease
	}
	defer image.Close()
	want := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if want == 0 || image.Machine != want || image.Class != elf.ELFCLASS64 || image.Data != elf.ELFDATA2LSB || image.Type != elf.ET_EXEC {
		return nil, update.ErrRelease
	}
	entry := false
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return nil, update.ErrRelease
		}
		if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 && image.Entry >= p.Vaddr && image.Entry-p.Vaddr < p.Filesz {
			entry = true
		}
	}
	if !entry {
		return nil, update.ErrRelease
	}
	fd, err := unix.MemfdCreate("vpnguard-core-trial", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "candidate")
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(0500)
	}
	if err == nil {
		_, err = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_WRITE|unix.F_SEAL_SHRINK|unix.F_SEAL_GROW|unix.F_SEAL_SEAL)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, manifest.Bytes+1))
	if err != nil || n != manifest.Bytes || !bytes.Equal(h.Sum(nil), manifest.Core[:]) {
		f.Close()
		return nil, update.ErrRelease
	}
	return f, nil
}

// Exercise SQLite and re-open a committed synthetic edit. The actual slot DB
// is frozen, never passed to a trial worker, and separately checked by Apply.
func exercise(ctx context.Context, image *os.File, directory string) (err error) {
	work, err := os.MkdirTemp(directory, ".pilot-")
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(work)) }()
	root := filepath.Join(work, "test")
	for _, args := range [][]string{{"--pilot-init", root}, {"--pilot-set", root, "0", "4", "120", "trial"}} {
		if err := command(ctx, image, work, args...).Run(); err != nil {
			return fmt.Errorf("%s: %w", args[0], errors.Join(ErrHealth, ctx.Err(), err))
		}
	}
	return observe(ctx, command(ctx, image, work, "--pilot", root))
}

// Each record has fixed, canonical v1 fields. Refuse extra bytes, unbounded
// diagnostics, missing shutdown confirmation and an unsuccessful process exit.
func observe(ctx context.Context, cmd *exec.Cmd) error {
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return errors.Join(ErrHealth, ctx.Err(), err)
	}
	// The deadline covers both reading and waiting, even if a process
	// erroneously keeps a duplicate of the pipe open.
	detach := context.AfterFunc(ctx, func() { out.Close() })
	defer detach()
	err = handshake(bufio.NewReaderSize(out, 256), cmd.Process)
	if err != nil {
		_ = cmd.Process.Kill()
	}
	exit := cmd.Wait()
	if err != nil || exit != nil || ctx.Err() != nil {
		return errors.Join(ErrHealth, ctx.Err(), err, exit)
	}
	return nil
}

func handshake(r *bufio.Reader, process *os.Process) error {
	for _, state := range []string{"ready", "stopped"} {
		want := `{"schema":"vpnguard.core-pilot.v1","state":"` + state + `","revision":1,"generation":2}` + "\n"
		line, err := r.ReadSlice('\n')
		if err != nil || string(line) != want {
			return fmt.Errorf("%s: %w", state, ErrHealth)
		}
		if state == "ready" {
			if r.Buffered() != 0 {
				return ErrHealth
			}
			if err := process.Signal(syscall.SIGTERM); err != nil {
				return err
			}
		}
	}
	if _, err := r.ReadByte(); err != io.EOF {
		return ErrHealth
	}
	return nil
}
