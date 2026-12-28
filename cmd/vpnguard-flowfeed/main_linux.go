// Command vpnguard-flowfeed is a lab-only, read-only source for routepilot.
// It must be started in a disposable network namespace before the first
// connection. No route, rule, conntrack entry or tunnel is changed here.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"time"

	lf "vpnguard/adapters/linuxflow"
)

const maxDump = 2 << 20

type bounded struct{ data bytes.Buffer }

func (b *bounded) Write(raw []byte) (int, error) {
	if b.data.Len()+len(raw) > maxDump {
		return 0, lf.ErrSnapshot
	}
	return b.data.Write(raw)
}

type query func(context.Context, string, ...string) (string, error)

func run(ctx context.Context, program string, args ...string) (string, error) {
	var out bounded
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.Env = []string{"LC_ALL=C"}
	cmd.WaitDelay = 200 * time.Millisecond
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", lf.ErrSnapshot
	}
	return out.data.String(), nil
}

func snapshot(ctx context.Context, c lf.FeedConfig, query query) (string, error) {
	var raw string
	for _, family := range []string{"ipv4", "ipv6"} {
		for _, proto := range []string{"tcp", "udp"} {
			args := []string{"-L", "-f", family, "--zone", strconv.Itoa(int(c.Zone)), "-o", "extended,id", "-p", proto, "--status", "ASSURED"}
			if proto == "tcp" {
				args = append(args, "--state", "ESTABLISHED")
			}
			rows, err := query(ctx, "/usr/sbin/conntrack", args...)
			if err != nil || len(rows)+len(raw) > maxDump {
				return "", lf.ErrSnapshot
			}
			raw += rows
		}
	}
	entries, err := lf.Conntrack(raw, c.Zone)
	if err != nil {
		return "", err
	}
	clients := allowed(c)
	for _, r := range entries {
		if !clients[r.Tuple.Source.Addr()] {
			return "", lf.ErrSnapshot
		}
	}
	return raw, nil
}

type source struct {
	cfg               lf.FeedConfig
	receive           receive
	query             query
	echo              echo
	now               func() time.Time
	sequence, through uint64
	last              int64
}

func (s *source) collect(ctx context.Context) (lf.Feed, error) {
	var bad lf.Feed
	start := s.now()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	probes, handshakes, err := health(ctx, s.cfg, s.query, s.echo)
	if err != nil {
		return bad, err
	}
	j := lf.Journal{Stream: s.cfg.Stream, Through: s.through, UntilMS: s.now().UnixMilli()}
	if j.UntilMS <= s.last {
		return bad, lf.ErrSnapshot
	}
	if err = drain(s.cfg, s.receive, &j, s.last); err != nil {
		return bad, err
	}
	raw, err := snapshot(ctx, s.cfg, s.query)
	if err != nil {
		return bad, err
	}
	// A changing dump cannot prove a consistent cut. Do not mix events
	// from the dump interval with a partially older table.
	tail := j.Through
	if err = drain(s.cfg, s.receive, &j, s.last); err != nil || j.Through != tail {
		return bad, lf.ErrSnapshot
	}
	now := s.now()
	if ctx.Err() != nil || s.sequence == ^uint64(0) || now.UnixMilli() < j.UntilMS || now.Sub(start) > 4*time.Second || j.UntilMS < start.UnixMilli() {
		return bad, lf.ErrSnapshot
	}
	if _, err = lf.Handshakes(handshakes, j.UntilMS/1000); err != nil {
		return bad, err
	}
	s.sequence++
	s.through, s.last = j.Through, j.UntilMS
	return lf.Feed{Config: s.cfg, Sequence: s.sequence, Conntrack: raw, LatestHandshakes: handshakes, Journal: j, Probes: probes}, nil
}

func namespace() (uint64, error) {
	var own, init syscall.Stat_t
	if syscall.Stat("/proc/thread-self/ns/net", &own) != nil || syscall.Stat("/proc/1/ns/net", &init) != nil || own.Ino == init.Ino || init.Dev != own.Dev {
		return 0, lf.ErrSnapshot
	}
	return own.Ino, nil
}

func serve(in io.Reader, out io.Writer) error {
	r := bufio.NewReaderSize(in, 256<<10)
	line, err := r.ReadSlice('\n')
	var c lf.FeedConfig
	if err != nil || json.Unmarshal(line, &c) != nil || !c.Valid() {
		return lf.ErrSnapshot
	}
	check, err := json.Marshal(c)
	if err != nil || !bytes.Equal(line[:len(line)-1], check) {
		return lf.ErrSnapshot
	}
	ns, err := namespace()
	if err != nil || ns != c.NetNS {
		return lf.ErrSnapshot
	}
	link, err := net.InterfaceByName(c.Interface)
	if err != nil || link.Flags&net.FlagUp == 0 {
		return lf.ErrSnapshot
	}
	fd, err := subscribe()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	s := source{cfg: c, receive: receiver(fd), query: run, echo: checkEcho, now: time.Now}
	for {
		line, err = r.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 && s.sequence > 0 {
			return nil
		}
		if err != nil || string(line) != "sample\n" {
			return lf.ErrSnapshot
		}
		f, err := s.collect(context.Background())
		if err != nil {
			return err
		}
		current, e := net.InterfaceByName(c.Interface)
		ns, err = namespace()
		if err != nil || ns != c.NetNS || e != nil || current.Index != link.Index || current.Flags&net.FlagUp == 0 {
			return lf.ErrSnapshot
		}
		if err = lf.WriteFeed(out, f); err != nil {
			return err
		}
	}
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "--lab" && serve(os.Stdin, os.Stdout) == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "flowfeed stopped: unverified lab snapshot")
	os.Exit(1)
}
