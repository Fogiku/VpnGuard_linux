package support

import (
	"context"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"os/user"
	"strings"
)

// WithVerifiedOwner binds just these options to the local account. The caller
// dials the pinned localhost sshd and closes the SSH client before publishing.
// Nothing in the panel's JSON schema can set ownerUID.
func WithVerifiedOwner(ctx context.Context, o DirectOptions, client *ssh.Client) (DirectOptions, error) {
	denied := errors.New("не удалось подтвердить учётную запись Linux")
	if client == nil || o.Mode != "combined" || !validLogin(o.Login) || ctx.Err() != nil {
		return DirectOptions{}, denied
	}
	u, err := user.Lookup(o.Login)
	if err != nil || u.Uid == "0" || u.Gid == "0" || u.Username != o.Login {
		return DirectOptions{}, denied
	}
	session, err := client.NewSession()
	if err != nil {
		return DirectOptions{}, denied
	}
	defer session.Close()
	// A successful handshake alone may still be restricted to a forced command
	// or to SFTP. Require an actual command with the selected numeric identity.
	out, err := session.StdoutPipe()
	if err != nil {
		return DirectOptions{}, denied
	}
	if session.Start("/usr/bin/id -u") != nil {
		return DirectOptions{}, denied
	}
	raw, err := io.ReadAll(io.LimitReader(out, 32))
	if err != nil || len(raw) >= 32 || strings.TrimSpace(string(raw)) != u.Uid || session.Wait() != nil || ctx.Err() != nil {
		return DirectOptions{}, denied
	}
	o.ownerUID = u.Uid
	return o, nil
}
