package support

import (
	"crypto/ed25519"
	"errors"
	"strings"
)

// BrowserApproval has no SSH credential, password or operator secret. It
// authorizes one device to request fresh keys for an unchanged policy only.
// Binding is a hash of the authentic panel session and the page origin.
type BrowserApproval struct {
	SSHUpgrade                           bool
	Binding                              [32]byte
	Public                               []byte
	UID, Login, Bind, ReplyVia, External string
	Minutes                              int
}

func (o DirectOptions) Approval(binding [32]byte, public []byte) (BrowserApproval, error) {
	if o.Mode != "combined" || o.ownerUID == "" || o.ownerUID == "0" || len(public) != ed25519.PublicKeySize {
		return BrowserApproval{}, ErrConfig
	}
	return BrowserApproval{o.SSHUpgrade, binding, public, o.ownerUID, o.Login, o.Bind, o.ReplyVia, o.External, o.Minutes}, nil
}

func (a BrowserApproval) Resume(o DirectOptions, binding [32]byte, challenge string, signature []byte) (DirectOptions, error) {
	denied := errors.New("разрешение этого браузера истекло или параметры изменились. Нажмите «Настроить» и подтвердите вход")
	if o.Mode != "combined" || a.SSHUpgrade != o.SSHUpgrade || a.Binding != binding || len(a.Public) != ed25519.PublicKeySize || a.UID == "" ||
		a.Login != o.Login || a.Minutes != o.Minutes || a.Bind != o.Bind || a.ReplyVia != o.ReplyVia || a.External != o.External || challenge == "" {
		return DirectOptions{}, denied
	}
	account := systemLogin{login: a.Login, ownerUID: a.UID}
	if !account.permitted() || !validLogin(a.Login) {
		return DirectOptions{}, denied
	}
	msg := strings.Join([]string{"vpnguard-owner-v1", challenge, o.SessionKey, o.Operator, o.Digest}, "\n")
	if !ed25519.Verify(a.Public, []byte(msg), signature) {
		return DirectOptions{}, denied
	}
	o.ownerUID = a.UID
	return o, nil
}
