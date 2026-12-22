package rpc

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestStrictFraming(t *testing.T) {
	call := Invocation{Method: Health, Request: request(), DeadlineUnixNano: 1}
	var buf bytes.Buffer
	if err := WriteFrame(&buf, call); err != nil {
		t.Fatal(err)
	}
	valid := buf.Bytes()
	data := append([]byte(`{"Method":"module.health",`), valid[5:]...)
	duplicate := append(binary.BigEndian.AppendUint32(nil, uint32(len(data))), data...)
	for _, bad := range [][]byte{valid[:len(valid)-1], duplicate, {0, 0, 0, 0}, {0xff, 0xff, 0xff, 0xff}} {
		if _, err := ReadFrame[Invocation](bytes.NewReader(bad)); err == nil {
			t.Fatal("malformed frame accepted")
		}
	}
	if decoded, err := ReadFrame[Invocation](&buf); err != nil || decoded != call {
		t.Fatal(decoded, err)
	}
	reply := Receipt{Call: call, Version: "1.0.0", Ready: Ready{Generation: call.Request.Generation}}
	if reply.Validate(call, "2.0.0") != Incompatible {
		t.Fatal("wrong version accepted")
	}
	for _, edit := range []func(*Receipt){
		func(r *Receipt) { r.Call.Request.CorrelationID = "other" },
		func(r *Receipt) { r.Call.DeadlineUnixNano++ },
		func(r *Receipt) { r.Ready.Generation++ },
		func(r *Receipt) { r.Error = Denied },
		func(r *Receipt) { r.Ready = Ready{}; r.Error = Code("unknown") },
	} {
		changed := reply
		edit(&changed)
		if changed.Validate(call, "1.0.0") == nil {
			t.Fatal("wrong receipt accepted", changed)
		}
	}
}
