package support

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os/user"
	"strings"
	"testing"
)

func TestRememberedBrowserScope(t *testing.T) {
	acct, err := user.Current()
	if err != nil || !validLogin(acct.Username) {
		acct, err = user.Lookup("nobody")
	}
	if err != nil || !validLogin(acct.Username) {
		t.Skip("no unprivileged fixture")
	}
	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	binding := [32]byte{2}
	o := DirectOptions{Mode: "combined", Login: acct.Username, Minutes: 60, Bind: "192.168.1.7", External: "203.0.113.15", ReplyVia: "3:eth0", Operator: "http-fixture", Digest: "digest-fixture", SessionKey: "ssh-fixture"}
	if _, err := o.Approval(binding, public); err == nil {
		t.Fatal("missing Linux confirmation")
	}
	o.ownerUID = acct.Uid
	a, err := o.Approval(binding, public)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(a)
	if strings.Contains(string(raw), "fixture") {
		t.Fatal("saved operator data")
	}
	o.ownerUID = ""
	msg := strings.Join([]string{"vpnguard-owner-v1", "nonce", o.SessionKey, o.Operator, o.Digest}, "\n")
	sig := ed25519.Sign(key, []byte(msg))
	allowed, err := a.Resume(o, binding, "nonce", sig)
	if err != nil || allowed.ownerUID != acct.Uid {
		t.Fatal("expected matching device")
	}
	for _, f := range []func(*DirectOptions){
		func(x *DirectOptions) { x.Bind = "192.168.5.7" },
		func(x *DirectOptions) { x.ReplyVia = "" },
		func(x *DirectOptions) { x.External = "" },
		func(x *DirectOptions) { x.Minutes++ },
		func(x *DirectOptions) { x.SSHUpgrade = true },
		func(x *DirectOptions) { x.Login = "root" },
		func(x *DirectOptions) { x.Operator = "other" },
		func(x *DirectOptions) { x.Digest = "other" },
		func(x *DirectOptions) { x.SessionKey = "other" },
	} {
		x := o
		f(&x)
		if _, e := a.Resume(x, binding, "nonce", sig); e == nil {
			t.Fatal("changed options accepted")
		}
	}
	if _, e := a.Resume(o, [32]byte{}, "nonce", sig); e == nil {
		t.Fatal("wrong session")
	}
	if _, e := a.Resume(o, binding, "different", sig); e == nil {
		t.Fatal("replay")
	}
	sig[0] ^= 1
	if _, e := a.Resume(o, binding, "nonce", sig); e == nil {
		t.Fatal("wrong device")
	}
}
