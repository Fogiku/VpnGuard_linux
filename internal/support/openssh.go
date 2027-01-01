package support

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// OpenSSH is a separate local admin choice. No API parameter can specify
// executables, key material, a command to run, or a Linux account to create.
var loginName = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$")
var errSystemSSH = errors.New("для OpenSSH нужны openssh-server, systemd, серверный ключ Ed25519 и доступ по ключам")

type systemLogin struct {
	login, config, keys, ownerUID string
	permit                        os.FileInfo
}

func loginConfig(name string) string {
	return "HostKeyAlgorithms ssh-ed25519\nLoginGraceTime 25\nMaxAuthTries 3\nPermitRootLogin no\nPermitEmptyPasswords no\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nHostbasedAuthentication no\nGSSAPIAuthentication no\nInclude /etc/ssh/sshd_config\nMatch User *,!" + name + "\n    DenyUsers *\n"
}

func validLogin(name string) bool {
	if !loginName.MatchString(name) || name == "root" {
		return false
	}
	account, err := user.Lookup(name)
	return err == nil && account.Username == name && account.Uid != "" && account.Uid != "0" && account.Gid != "0"
}

func prepareLogin(name string) (*systemLogin, string, error) {
	return prepareSessionLogin(name, "", "")
}
func prepareSessionLogin(name, sessionKey, ownerUID string) (*systemLogin, string, error) {
	if !validLogin(name) {
		return nil, "", errors.New("укажите существующего пользователя Linux без UID или GID 0")
	}
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return nil, "", errSystemSSH
	}
	for _, path := range []string{"/usr/bin/systemd-run", "/run/systemd/system", "/etc/ssh/ssh_host_ed25519_key"} {
		if _, err := os.Stat(path); err != nil {
			return nil, "", errSystemSSH
		}
	}
	b, err := os.ReadFile("/etc/ssh/ssh_host_ed25519_key.pub")
	if err != nil {
		return nil, "", errSystemSSH
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 {
		return nil, "", errSystemSSH
	}
	d, err := os.MkdirTemp("/run", "vpnguard-openssh-")
	if err != nil {
		return nil, "", errSystemSSH
	}
	a := &systemLogin{login: name, config: filepath.Join(d, "sshd_config")}
	config := loginConfig(name)
	if sessionKey != "" {
		a.ownerUID = ownerUID
		if ownerUID == "" {
			a.permit = loginPermit(name)
		}
		if (ownerUID == "" && a.permit == nil) || !a.permitted() {
			a.remove()
			return nil, "", errors.New("Выберите вход по паролю Linux или проверьте ранее выданное разрешение владельца.")
		}
		pub, _, opts, rest, err := ssh.ParseAuthorizedKey([]byte(sessionKey))
		if err != nil || pub.Type() != ssh.KeyAlgoED25519 || len(opts) != 0 || len(rest) != 0 || strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))) != sessionKey {
			a.remove()
			return nil, "", ErrConfig
		}
		a.keys = filepath.Join(d, "session.pub")
		if os.WriteFile(a.keys, ssh.MarshalAuthorizedKey(pub), 0600) != nil || os.Chmod(a.keys, 0644) != nil || os.Chmod(d, 0711) != nil {
			a.remove()
			return nil, "", errSystemSSH
		}
		config = "AuthorizedKeysFile " + a.keys + "\n" + config
	}
	if err = os.WriteFile(a.config, []byte(config), 0600); err != nil {
		a.remove()
		return nil, "", errSystemSSH
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, "/usr/sbin/sshd", "-t", "-f", a.config).Run() != nil {
		a.remove()
		return nil, "", errSystemSSH
	}
	return a, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), nil
}

func (a *systemLogin) remove() {
	if a.keys != "" {
		os.Remove(a.keys)
	}
	os.Remove(a.config)
	os.Remove(filepath.Dir(a.config))
}

// A Match block in the host configuration may turn passwords back on.
// Reject it rather than silently weakening an existing authentication policy.
func keyOnly(raw string) bool {
	settings := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		k, v, _ := strings.Cut(line, " ")
		settings[k] = v
	}
	for _, k := range []string{"passwordauthentication", "kbdinteractiveauthentication", "hostbasedauthentication", "gssapiauthentication", "permitemptypasswords", "permitrootlogin"} {
		if settings[k] != "no" {
			return false
		}
	}
	return settings["pubkeyauthentication"] == "yes" && settings["authorizedkeysfile"] != "" && settings["authorizedkeysfile"] != "none" && settings["authorizedkeyscommand"] == "none" && settings["trustedusercakeys"] == "none" && settings["hostkeyalgorithms"] == "ssh-ed25519" && settings["usedns"] == "no"
}

func (a *systemLogin) allowed(ctx context.Context, tcp *net.TCPConn) bool {
	if !validLogin(a.login) {
		return false
	}
	src := tcp.RemoteAddr().(*net.TCPAddr).IP.String()
	dst := tcp.LocalAddr().(*net.TCPAddr)
	spec := fmt.Sprintf("user=%s,addr=%s,host=%s,laddr=%s,lport=%d", a.login, src, src, dst.IP, dst.Port)
	check, stop := context.WithTimeout(ctx, 3*time.Second)
	defer stop()
	out, err := exec.CommandContext(check, "/usr/sbin/sshd", "-T", "-C", spec, "-f", a.config).Output()
	return err == nil && keyOnly(string(out)) && a.matchesKeys(string(out)) && a.permitted()
}

func (s *Session) serveLogin(a *systemLogin) {
	defer a.remove()
	defer s.Close()
	l := limited{s.sshListener, s}
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.handleLogin(a, c.(*tracked), false)
	}
}

func (s *Session) handleLogin(a *systemLogin, c *tracked, upgrade bool) {
	defer c.Close()
	tcp, ok := c.Conn.(*net.TCPConn)
	if !ok || !s.allowed() || !a.allowed(s.ctx, tcp) {
		s.audit("OpenSSH denied")
		return
	}
	fd, err := tcp.File()
	if err != nil {
		return
	}
	defer fd.Close()
	// Inetd mode preserves the peer and local IP for OpenSSH's normal Match,
	// PAM and authorized_keys checks. No localhost proxy and no second listener.
	seconds := int(time.Until(s.until) / time.Second)
	if seconds < 1 || s.ctx.Err() != nil {
		return
	}
	cmd := exec.CommandContext(s.ctx, "/usr/bin/systemd-run", "--quiet", "--pipe", "--wait", "--collect",
		"-p", "RuntimeMaxSec="+strconv.Itoa(seconds)+"s", "-p", "TimeoutStopSec=3s", "-p", "KillMode=control-group",
		"--", "/usr/sbin/sshd", "-i", "-f", a.config)
	cmd.Stdin, cmd.Stdout = fd, fd
	cmd.Stderr = os.Stderr
	if upgrade {
		if !s.allowed() || !sendSSHUpgrade(tcp) {
			return
		}
		s.audit("SSH/HTTP switching")
		defer s.audit("SSH/HTTP closed")
	} else {
		s.audit("OpenSSH connection")
	}
	if err := cmd.Start(); err != nil {
		s.audit("OpenSSH start failed")
		return
	}
	// The exit status of the inetd process does not indicate whether a user
	// logged in. Only sshd's own journal can confirm authentication.
	if err := cmd.Wait(); err != nil && s.ctx.Err() == nil {
		s.audit("OpenSSH disconnected (see sshd journal)")
	} else {
		s.audit("OpenSSH connection closed")
	}
}
