// Package spool owns a bounded one-writer journal of sanitized status samples.
package spool

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
	"vpnguard/contracts/remote"
)

const (
	Capacity = 64
	maxImage = 16 << 10
	image    = "telemetry.v1"
	pending  = "telemetry.pending"
)

var ErrSpool = errors.New("telemetry spool unavailable")

type journal struct {
	Version                      uint8
	Stream                       string
	Binding                      [32]byte
	Last                         remote.Sample
	LostSamples, LostTransitions uint64
	Entries                      []remote.Sample
}
type fileImage struct {
	Body     journal
	Checksum [32]byte
}

// Queue is driven serially by a single gateway worker. The lock is held
// on the directory so atomic replacement cannot open a second writer.
type Queue struct {
	fd     int
	suffix string
	state  journal
	failed bool
}

func directory(path string) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, ErrSpool
	}
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return -1, ErrSpool
	}
	for _, name := range strings.Split(path[1:], "/") {
		next, e := unix.Openat(fd, name, flags, 0)
		unix.Close(fd)
		if e != nil {
			return -1, ErrSpool
		}
		fd = next
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != uint32(os.Geteuid()) || st.Mode&07777 != 0700 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		unix.Close(fd)
		return -1, ErrSpool
	}
	return fd, nil
}

// Open requires a dedicated, existing 0700 directory and an identity bound
// to the profile, local socket and controller. A corrupt image is never reset.
func Open(path string, binding [32]byte) (*Queue, error) {
	if binding == [32]byte{} {
		return nil, ErrSpool
	}
	fd, err := directory(path)
	if err != nil {
		return nil, err
	}
	q := &Queue{fd: fd}
	if err = q.load(binding); err != nil {
		q.Close()
		return nil, err
	}
	return q, nil
}
func (q *Queue) Close() error {
	if q.fd < 0 {
		return nil
	}
	fd := q.fd
	q.fd = -1
	return unix.Close(fd)
}
func encode(j journal) []byte {
	data, _ := json.Marshal(j)
	raw, _ := json.Marshal(fileImage{j, sha256.Sum256(data)})
	return raw
}
func (q *Queue) load(binding [32]byte) error {
	b, err := readPrivate(q.fd, image+q.suffix)
	if err == unix.ENOENT {
		return q.save(journal{Version: 1, Stream: rand.Text(), Binding: binding})
	}
	var v fileImage
	if err != nil || len(b) > maxImage || json.Unmarshal(b, &v) != nil || !bytes.Equal(b, encode(v.Body)) {
		return ErrSpool
	}
	j := v.Body
	if j.Version != 1 || j.Binding != binding || len(j.Stream) != 26 || len(j.Entries) > Capacity || j.LostSamples > j.Last.Number || j.LostTransitions > j.Last.Number-j.LostSamples {
		return ErrSpool
	}
	var prev uint64
	for _, s := range j.Entries {
		if s.Number <= prev || s.Number > j.Last.Number || s.AtMS <= 0 {
			return ErrSpool
		}
		prev = s.Number
	}
	q.state = j
	return nil
}

// No pending image is ever promoted after a crash. A record is considered
// accepted only after fsync(file), rename and fsync(directory) succeed.
func (q *Queue) save(next journal) error {
	if q.failed || q.fd < 0 {
		return ErrSpool
	}
	q.failed = true
	b := encode(next)
	if len(b) > maxImage {
		return ErrSpool
	}
	if err := replacePrivate(q.fd, image+q.suffix, pending+q.suffix, b); err != nil {
		return err
	}
	q.state = next
	q.failed = false
	return nil
}

// Record prioritizes changes in readiness and profile versions over periodic
// snapshots. Retained entries always replay in original order.
func (q *Queue) Record(now time.Time, ready bool, revision, generation uint64) error {
	j := q.state
	p := j.Last
	if now.UnixMilli() <= 0 || p.Number == ^uint64(0) {
		return ErrSpool
	}
	s := remote.Sample{Number: p.Number + 1, AtMS: now.UnixMilli(), Revision: revision, Generation: generation, Ready: ready,
		Transition: p.Number == 0 || p.Ready != ready || p.Revision != revision || p.Generation != generation}
	j.Last = s
	j.Entries = append([]remote.Sample(nil), j.Entries...)
	if len(j.Entries) == Capacity {
		i := 0
		for i < len(j.Entries) && j.Entries[i].Transition {
			i++
		}
		if i == Capacity {
			if !s.Transition {
				j.LostSamples++
				return q.save(j)
			}
			i = 0
			j.LostTransitions++
		} else {
			j.LostSamples++
		}
		j.Entries = append(j.Entries[:i], j.Entries[i+1:]...)
	}
	j.Entries = append(j.Entries, s)
	return q.save(j)
}
func (q *Queue) Head(now time.Time, session string, seq uint64) (remote.Delivery, error) {
	if q.failed || q.fd < 0 {
		return remote.Delivery{}, ErrSpool
	}
	j := q.state
	d := remote.Delivery{Session: session, Stream: j.Stream, Sequence: seq, Watermark: j.Last.Number, LostSamples: j.LostSamples, LostTransitions: j.LostTransitions}
	if len(j.Entries) > 0 {
		d.Sample = j.Entries[0]
		age := now.Sub(time.UnixMilli(d.Sample.AtMS))
		d.Stale = age < 0 || age >= time.Minute || d.Sample.Number != d.Watermark
	}
	return d, nil
}
func (q *Queue) Confirm(number uint64) error {
	j := q.state
	if len(j.Entries) == 0 || j.Entries[0].Number != number {
		return ErrSpool
	}
	j.Entries = j.Entries[1:]
	return q.save(j)
}

// All names are internal constants with optional numeric suffixes.
func readPrivate(dir int, name string) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&07777 != 0600 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) || st.Size > maxImage {
		return nil, ErrSpool
	}
	return io.ReadAll(io.LimitReader(f, maxImage+1))
}

func replacePrivate(dir int, image, pending string, b []byte) error {
	if len(b) > maxImage {
		return ErrSpool
	}
	var old unix.Stat_t
	if err := unix.Fstatat(dir, pending, &old, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if old.Mode&unix.S_IFMT != unix.S_IFREG || old.Mode&07777 != 0600 || old.Uid != uint32(os.Geteuid()) || old.Nlink != 1 || old.Size > maxImage || unix.Unlinkat(dir, pending, 0) != nil {
			return ErrSpool
		}
	} else if err != unix.ENOENT {
		return ErrSpool
	}
	fd, err := unix.Openat(dir, pending, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrSpool
	}
	f := os.NewFile(uintptr(fd), pending)
	n, err := f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if f.Close() != nil || err != nil || n != len(b) || unix.Renameat(dir, pending, dir, image) != nil || unix.Fsync(dir) != nil {
		return ErrSpool
	}
	return nil
}
