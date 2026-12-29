// Command vpnguard-routepilot reviews one snapshot or a stream. It accepts a
// canonical trusted JSON document on fd 3 and an independent 4.2 CSV on stdin.
// No kernel objects or route-changing operations are exposed.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"vpnguard/adapters/ndpi42"
	"vpnguard/internal/core/routebridge"
	"vpnguard/internal/core/routing"
)

type request struct {
	Policy            routing.Candidate
	Active            routing.ActivePolicy
	Sequence          uint64
	Bindings          []routebridge.Binding
	Samples           []routing.Sample
	Witnesses         []routebridge.Witness
	Mapping           []routebridge.Mapping
	Producer, Ingress string
	Capture           ndpi42.Capture
	CaptureFence      routing.Fence
	CaptureSequence   uint64
}
type decision struct {
	ID             string
	Classification routebridge.Finding
	Change         routing.Change
	Target         routing.Decision
	Cause          string `json:",omitempty"`
}
type report struct {
	Shadow    bool
	DenyAll   bool
	Sequence  uint64
	Next      int64
	Decisions []decision
}

func review(ctx context.Context, meta, csv io.Reader, out io.Writer) error {
	const limit = 4 << 20
	var req request
	raw, err := io.ReadAll(io.LimitReader(meta, limit+1))
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &req) != nil {
		return routing.ErrInvalid
	}
	canonical, err := json.Marshal(req)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return routing.ErrInvalid
	}
	policies, err := routing.CompileProfiles([]routing.Candidate{req.Policy})
	if err != nil {
		return err
	}
	b, err := ndpi42.Read(csv, req.Capture)
	if err != nil {
		return err
	}
	input := make(chan routebridge.Classified, 1)
	input <- routebridge.Classified{Frame: routing.Frame{Policies: policies, Sequence: req.Sequence, Active: req.Active, Samples: req.Samples}, Fence: req.CaptureFence, Sequence: req.CaptureSequence, Batch: b, Witnesses: req.Witnesses}
	close(input)
	var result report
	err = routebridge.RunClassified(ctx, req.Policy.Fence, req.Producer, req.Ingress, req.Bindings, req.Mapping, input, func(_ context.Context, u routebridge.Update) error {
		if u.Review.Reset {
			return nil
		}
		result = report{Shadow: true, DenyAll: u.DenyAll, Sequence: u.Review.Sequence, Next: u.Review.Next}
		for _, tr := range u.Review.Changes {
			d := decision{ID: tr.ID, Classification: u.Findings[tr.ID], Change: tr.Change, Target: tr.Target}
			if tr.Cause != nil {
				d.Cause = tr.Cause.Error()
			}
			result.Decisions = append(result.Decisions, d)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if !result.Shadow || result.Next > 0 && result.Next <= time.Now().Unix() {
		return routing.ErrStale
	}
	return json.NewEncoder(out).Encode(result)
}
func main() {
	if len(os.Args) == 2 && os.Args[1] == "--watch-live" {
		meta, feed := os.NewFile(3, "snapshot"), os.NewFile(4, "collector")
		if meta != nil && feed != nil && watchFeed(context.Background(), meta, os.Stdin, feed, os.Stdout) == nil {
			return
		}
	}
	if len(os.Args) == 2 && (os.Args[1] == "--review" || os.Args[1] == "--watch") {
		meta := os.NewFile(3, "snapshot")
		if meta != nil {
			if os.Args[1] == "--watch" {
				if watch(context.Background(), meta, os.Stdin, os.Stdout) == nil {
					return
				}
			} else if review(context.Background(), meta, os.Stdin, os.Stdout) == nil {
				return
			}
		}
	}
	fmt.Fprintln(os.Stderr, "route pilot rejected snapshot")
	os.Exit(1)
}
