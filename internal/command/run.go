// Package command runs local helpers with bounded output and cancellation.
package command

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"strings"
	"time"
)

const (
	maxLine   = 1 << 20
	maxOutput = 16 << 20
	maxJSON   = 64 << 20 // Includes two-way NAT tuples and staged policy snapshots.
)

var errLimit = errors.New("превышен лимит вывода команды")

type capture struct {
	bytes.Buffer
	limit    int
	exceeded bool
	cancel   context.CancelFunc
}

// Do not embed io.ReaderFrom in the writer passed to os/exec: io.Copy could
// otherwise bypass the byte budget.
type writer struct{ dst *capture }

func (w writer) Write(p []byte) (int, error) {
	b := w.dst
	n := min(len(p), b.limit-b.Len())
	b.Buffer.Write(p[:n])
	if n < len(p) {
		b.exceeded = true
		if b.cancel != nil {
			b.cancel()
			return n, errLimit
		}
	}
	return len(p), nil
}

type lines struct {
	pending  []byte
	emit     func(string)
	cancel   context.CancelFunc
	exceeded bool
}

func (l *lines) flush() {
	l.emit(string(bytes.TrimSuffix(l.pending, []byte{'\r'})))
	l.pending = l.pending[:0]
}
func (l *lines) Write(p []byte) (int, error) {
	total := len(p)
	for len(p) > 0 {
		part, rest, end := bytes.Cut(p, []byte{'\n'})
		if len(l.pending)+len(part) > maxLine {
			l.exceeded = true
			l.cancel()
			return total - len(p), errLimit
		}
		l.pending = append(l.pending, part...)
		if end {
			l.flush()
		}
		p = rest
	}
	return total, nil
}

func Run(parent context.Context, timeout time.Duration, stdin, name string, args []string, jsonOutput bool, line func(string)) (string, string, int) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second
	configure(cmd)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out := capture{limit: maxOutput, cancel: cancel}
	warnings := capture{limit: 4096}
	stream := lines{emit: line, cancel: cancel}
	var stdout io.Writer = writer{&out}
	if line != nil {
		stdout = &stream
	}
	cmd.Stdout, cmd.Stderr = stdout, stdout
	if jsonOutput {
		out.limit = maxJSON
		cmd.Stderr = writer{&warnings}
	}
	err := cmd.Run()
	if stream.exceeded || out.exceeded {
		err = errLimit
	} else if line != nil && len(stream.pending) > 0 {
		stream.flush()
	}
	if err == nil {
		return out.String(), warnings.String(), 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return out.String(), warnings.String(), ee.ExitCode()
	}
	if line != nil {
		line(err.Error())
		return "", "", -1
	}
	if jsonOutput {
		return "", err.Error(), -1
	}
	if out.exceeded {
		return err.Error(), "", -1
	}
	return out.String() + err.Error(), "", -1
}

// Output runs a preconfigured helper without losing its custom stop signal,
// WaitDelay or stdin. Reject partial JSON even when the child exits normally.
func Output(cmd *exec.Cmd, limit int, cancel context.CancelFunc, combined bool) ([]byte, error) {
	out := capture{limit: limit, cancel: cancel}
	cmd.Stdout = writer{&out}
	if combined {
		cmd.Stderr = cmd.Stdout
	}
	err := cmd.Run()
	if out.exceeded {
		return nil, errLimit
	}
	return out.Bytes(), err
}
