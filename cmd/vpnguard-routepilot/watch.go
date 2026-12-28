package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"vpnguard/adapters/linuxflow"
	"vpnguard/adapters/ndpi42"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
)

// Each envelope on the private metadata pipe describes exactly one CSV on
// stdin. The digest binds the two streams. It does not authenticate the host.
type envelope struct {
	Snapshot    request
	CSVBytes    int
	CSVSHA256   [32]byte
	HealthSeen  int64
	Observed19  bool
	TunnelExits []string                           `json:",omitempty"`
	Probes      map[string]routebridge.TunnelProbe `json:",omitempty"`
	Linux       *linuxInput                        `json:",omitempty"`
	Collector   *linuxflow.FeedConfig              `json:",omitempty"`
}

func (reader *linuxReader) readFrame(meta, csv io.Reader) (request, routebridge.ShadowFrame, error) {
	var env envelope
	var frame routebridge.ShadowFrame
	var prefix [4]byte
	if _, err := io.ReadFull(meta, prefix[:]); err != nil {
		return request{}, frame, err
	}
	n := binary.BigEndian.Uint32(prefix[:])
	if n == 0 || n > 4<<20 {
		return request{}, frame, routing.ErrInvalid
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(meta, raw); err != nil || json.Unmarshal(raw, &env) != nil || env.CSVBytes < 1 || env.CSVBytes > 1<<20 {
		return request{}, frame, routing.ErrInvalid
	}
	canonical, err := json.Marshal(env)
	if err != nil || !bytes.Equal(raw, canonical) {
		return request{}, frame, routing.ErrInvalid
	}
	data := make([]byte, env.CSVBytes)
	if _, err := io.ReadFull(csv, data); err != nil || sha256.Sum256(data) != env.CSVSHA256 {
		return request{}, frame, ndpi42.ErrExport
	}
	if err := reader.sensor(&env); err != nil {
		return request{}, frame, err
	}
	if err := reader.normalize(&env); err != nil {
		return request{}, frame, err
	}
	req := env.Snapshot
	b, err := ndpi42.Read(bytes.NewReader(data), req.Capture)
	if err != nil {
		return request{}, frame, err
	}
	policies, err := routing.CompileProfiles([]routing.Candidate{req.Policy})
	if err != nil {
		return request{}, frame, err
	}
	frame = routebridge.ShadowFrame{
		Classified: routebridge.Classified{
			Frame: routing.Frame{Policies: policies, Sequence: req.Sequence, Active: req.Active, Samples: req.Samples},
			Fence: req.CaptureFence, Sequence: req.CaptureSequence, Batch: b, Witnesses: req.Witnesses,
		},
		HealthSeen: env.HealthSeen, Observed19: env.Observed19,
		TunnelExits: env.TunnelExits, Probes: env.Probes,
	}
	return req, frame, nil
}

// watch takes ownership of pollable file descriptors. A stalled producer
// must not prevent expiry reviews. Only an EOF between envelopes is clean.
func watch(parent context.Context, meta, csv io.ReadCloser, out io.Writer) error {
	return watchFeed(parent, meta, csv, nil, out)
}
func watchFeed(parent context.Context, meta, csv, feed io.ReadCloser, out io.Writer) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	closeInputs := func() {
		if feed != nil {
			feed.Close()
		}
		meta.Close()
		csv.Close()
	}
	stop := context.AfterFunc(ctx, closeInputs)
	defer func() {
		if stop() {
			closeInputs()
		}
	}()
	reader := linuxReader{feed: feed}
	init, first, err := reader.readFrame(meta, csv)
	if err != nil {
		return err
	}
	in := make(chan routebridge.ShadowFrame)
	done := make(chan error, 1)
	go func() {
		defer close(in)
		frame := first
		for {
			select {
			case <-ctx.Done():
				return
			case in <- frame:
			}
			req, next, err := reader.readFrame(meta, csv)
			if err == io.EOF {
				done <- nil
				return
			}
			if err != nil {
				done <- err
				return
			}
			if req.Producer != init.Producer || req.Ingress != init.Ingress || !slices.Equal(req.Bindings, init.Bindings) || !slices.Equal(req.Mapping, init.Mapping) {
				done <- routing.ErrScope
				return
			}
			frame = next
		}
	}()
	enc := json.NewEncoder(out)
	err = routebridge.RunShadow(ctx, init.Policy.Fence, init.Producer, init.Ingress, init.Bindings, init.Mapping, in, func(ctx context.Context, r routebridge.ShadowReport) error {
		return enc.Encode(r)
	})
	if err != nil {
		return err
	}
	select {
	case err = <-done:
		return errors.Join(ctx.Err(), err)
	case <-ctx.Done():
		return ctx.Err()
	}
}
