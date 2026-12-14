package dnsmodel

import (
	"golang.org/x/net/dns/dnsmessage"
	"testing"
	"time"
)

func TestDecodePolicyBindings(t *testing.T) {
	called := 0
	check := func(id, addr string) error {
		called++
		if id != "direct" || addr != "192.0.2.1:853" {
			t.Fatal(id, addr)
		}
		return nil
	}
	good := `{"clients":{"192.168.201.2":{"transport":"dot","address":"192.0.2.1:853","egress":"direct","serverName":"resolver.test"}}}`
	if _, err := Decode(good, nil); err == nil {
		t.Error("accepted a resolver without egress validation")
	}
	if s, err := Decode(good, check); err != nil || len(s.Clients) != 1 || called != 1 {
		t.Fatal(s, err)
	}
	for _, raw := range []string{good + "{}", `{"clients":{"203.0.113.1":{}}}`, `{"invalid":false}`} {
		if _, err := Decode(raw, check); err == nil {
			t.Fatal(raw)
		}
	}
}
func TestNamesAndTTL(t *testing.T) {
	now := time.Unix(100, 0)
	name, _ := dnsmessage.NewName("CDN.example.test.")
	msg := dnsmessage.Message{Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET, TTL: 10}, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}}
	ips, until := Addresses(msg, now)
	if len(ips) != 1 || !until.Equal(now.Add(10*time.Second)) || !Matches(Name(name.String()), "example.test") || Matches("notexample.test", "example.test") {
		t.Fatal(ips)
	}
	msg.RCode = dnsmessage.RCodeNameError
	if ips, _ := Addresses(msg, now); len(ips) > 0 {
		t.Fatal(ips)
	}
}
