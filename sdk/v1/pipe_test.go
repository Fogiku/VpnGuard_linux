package v1

import (
	"bytes"
	"testing"
	"time"

	"vpnguard/contracts/rpc"
)

func TestSessionPipeDeadlinesAndRejections(t *testing.T) {
	var input, output bytes.Buffer
	r := request()
	future := time.Now().Add(time.Minute).UnixNano()
	cases := []struct {
		call rpc.Invocation
		want rpc.Code
	}{
		{rpc.Invocation{Method: rpc.Start, Request: r, DeadlineUnixNano: 1}, rpc.Timeout},
		{rpc.Invocation{Method: rpc.Health, Request: r, DeadlineUnixNano: future}, rpc.Unavailable},
		{rpc.Invocation{Method: "other", Request: r, DeadlineUnixNano: future}, rpc.Incompatible},
		{rpc.Invocation{Method: rpc.Start, Request: r, DeadlineUnixNano: future}, ""},
		{rpc.Invocation{Method: rpc.Stop, Request: r, DeadlineUnixNano: future}, ""},
	}
	for _, tc := range cases {
		if err := rpc.WriteFrame(&input, tc.call); err != nil {
			t.Fatal(err)
		}
	}
	if err := NewSession(r.ModuleID).ServePipe(&input, &output, "1.0.0"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range cases {
		reply, err := rpc.ReadFrame[rpc.Receipt](&output)
		if err != nil || reply.Validate(tc.call, "1.0.0") != nil || reply.Error != tc.want {
			t.Fatal(reply, err)
		}
	}
	if input.Len() != 0 || output.Len() != 0 {
		t.Fatal("unexpected trailing data")
	}
}
