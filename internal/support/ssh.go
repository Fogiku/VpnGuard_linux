package support

import (
	"bytes"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

func configureSSH(host, operator []byte) (*ssh.ServerConfig, error) {
	signer, e := ssh.ParsePrivateKey(host)
	if e != nil || signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, ErrConfig
	}
	key, _, opts, rest, e := ssh.ParseAuthorizedKey(operator)
	if e != nil || key.Type() != ssh.KeyAlgoED25519 || len(opts) != 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Equal(key.Marshal(), signer.PublicKey().Marshal()) {
		return nil, ErrConfig
	}
	cfg := &ssh.ServerConfig{MaxAuthTries: 2, PublicKeyAuthAlgorithms: []string{ssh.KeyAlgoED25519},
		PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() != "diagnostics" || !bytes.Equal(k.Marshal(), key.Marshal()) {
				return nil, ErrConfig
			}
			return &ssh.Permissions{}, nil
		}}
	cfg.AddHostKey(signer)
	return cfg, nil
}

func (s *Session) serveSSH(cfg *ssh.ServerConfig) {
	defer s.Close()
	l := limited{s.sshListener, s}
	for {
		c, e := l.Accept()
		if e != nil {
			return
		}
		go s.handleSSH(c, cfg)
	}
}

func (s *Session) handleSSH(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	if c.SetDeadline(time.Now().Add(10*time.Second)) != nil {
		return
	}
	server, channels, global, e := ssh.NewServerConn(c, cfg)
	if e != nil {
		s.audit("SSH denied")
		return
	}
	defer server.Close()
	go ssh.DiscardRequests(global)
	for req := range channels {
		if req.ChannelType() != "session" {
			req.Reject(ssh.Prohibited, "disabled")
			continue
		}
		channel, requests, e := req.Accept()
		if e != nil {
			return
		}
		defer channel.Close()
		for r := range requests {
			var args struct{ Command string }
			if r.Type != "exec" || ssh.Unmarshal(r.Payload, &args) != nil || args.Command != "report" {
				r.Reply(false, nil)
				continue
			}
			b, ok := s.snapshot()
			if !ok {
				r.Reply(false, nil)
				return
			}
			s.audit("SSH report")
			if r.Reply(true, nil) != nil {
				return
			}
			if _, e = channel.Write(b); e != nil {
				return
			}
			if _, e = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0})); e != nil {
				return
			}
			// Finish the channel, but let the client send its final DISCONNECT.
			// Closing TCP first can make OpenSSH return 255 after a valid report.
			// The original deadline and session revocation still bound this wait.
			if channel.CloseWrite() != nil || channel.Close() != nil {
				return
			}
			for extra := range channels {
				extra.Reject(ssh.Prohibited, "one report per connection")
			}
			return
		}
		return
	}
}
