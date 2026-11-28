package main

import "testing"

func TestZapretSnapshotObservation(t *testing.T) {
	reply, pending := true, false
	id := uint32(7)
	rows := []flowRow{
		{Protocol: "tcp", Mark: 19 << 16, SeenReply: &reply},
		{Protocol: "udp", DestinationPort: 443, Mark: 19 << 16, SeenReply: &pending, ConntrackID: &id},
		{Protocol: "tcp", Mark: 19 << 16},
		{Protocol: "udp", DestinationPort: 53, Mark: 19 << 16, SeenReply: &pending},
		{Protocol: "tcp", SeenReply: &reply},
	}
	for _, comparable := range []bool{false, true} {
		c := zapretObservation(rows, repeatedUnanswered(rows, rows, comparable))
		if c.Replied != 1 || c.Pending != 1 || c.Unknown != 1 || (c.Repeated != nil) != comparable || comparable && *c.Repeated != 1 {
			t.Fatalf("comparable %v, counts %+v", comparable, c)
		}
	}
}
