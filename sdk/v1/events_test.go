package v1

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"vpnguard/contracts/events"
	"vpnguard/contracts/rpc"
)

func TestProjectionBoundToLiveSession(t *testing.T) {
	r := request()
	future := time.Now().Add(time.Minute).UnixNano()
	s := rpc.Snapshot{Position: events.Position{ProfileID: r.ProfileID, Sequence: 3, EventID: "cut"}, Generation: 33, TargetDigest: strings.Repeat("a", 64)}
	cut, err := (rpc.Delivery{Snapshot: &s}).Bind(r)
	if err != nil {
		t.Fatal(err)
	}
	cut.DeadlineUnixNano = future
	stale, foreign, expired, malformed := cut, cut, cut, cut
	stale.Request.Generation++
	foreign.Request.ProfileID = "office"
	foreign.Snapshot.Position.ProfileID = "office"
	expired.DeadlineUnixNano = 1
	malformed.Method = rpc.Start
	cases := []struct {
		call    rpc.Invocation
		want    rpc.Code
		applied bool
	}{
		{cut, rpc.Unavailable, false},
		{malformed, rpc.Validation, false},
		{rpc.Invocation{Method: rpc.Start, Request: r, DeadlineUnixNano: future}, "", false},
		{stale, rpc.Conflict, false},
		{foreign, rpc.Denied, false},
		{expired, rpc.Timeout, false},
		{cut, "", true},
		{cut, "", false},
		{rpc.Invocation{Method: rpc.Stop, Request: r, DeadlineUnixNano: future}, "", false},
	}
	var input, output bytes.Buffer
	for _, tc := range cases {
		if err := rpc.WriteFrame(&input, tc.call); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewSession(r.ModuleID).ServePipe(&input, &output, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	for i, tc := range cases {
		reply, err := rpc.ReadFrame[rpc.Receipt](&output)
		if err != nil || reply.Validate(tc.call, "1.0.0") != nil || reply.Error != tc.want || reply.Ack.Applied != tc.applied {
			t.Fatal(i, reply, err)
		}
	}
}
