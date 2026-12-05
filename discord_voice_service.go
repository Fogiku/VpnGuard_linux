package main

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

//go:embed deploy/vpnguard-discord-voice.service
var discordVoiceUnit []byte

// The binary-only updater and the fresh installer use the same service.
// Install without replacing an administrator's file or adopting a foreign queue.
func ensureDiscordVoiceQueue() error {
	const name = "vpnguard-discord-voice.service"
	const path = "/etc/systemd/system/" + name
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		tmp, err := os.CreateTemp("/etc/systemd/system", ".vpnguard-voice-*")
		if err != nil {
			return err
		}
		defer os.Remove(tmp.Name())
		if _, err = tmp.Write(discordVoiceUnit); err == nil {
			err = tmp.Chmod(0644)
		}
		if err == nil {
			err = tmp.Sync()
		}
		if closeErr := tmp.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return err
		}
		if err = os.Link(tmp.Name(), path); err != nil {
			return err
		}
		if out, code := run("systemctl", "daemon-reload"); code != 0 {
			return fmt.Errorf("Discord Voice: %s", out)
		}
	} else if err != nil {
		return err
	} else if !bytes.Equal(data, discordVoiceUnit) {
		return errors.New("Discord Voice: файл systemd отличается от версии VpnGuard")
	}
	owner := func() (string, error) {
		data, err := os.ReadFile("/proc/net/netfilter/nfnetlink_queue")
		if err != nil {
			return "", err
		}
		for _, line := range strings.Split(string(data), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 1 && fields[0] == "210" {
				return fields[1], nil
			}
		}
		return "", nil
	}
	pid := func() string {
		out, _ := run("systemctl", "show", name, "-p", "MainPID", "--value")
		return strings.TrimSpace(out)
	}
	q, err := owner()
	if err != nil {
		return err
	}
	if q != "" {
		if q == pid() {
			return nil
		}
		return errors.New("Discord Voice: очередь 210 занята другой службой")
	}
	if out, code := run("systemctl", "start", name); code != 0 {
		return fmt.Errorf("Discord Voice: %s", out)
	}
	wanted := pid()
	for i := 0; i < 35; i++ {
		if q, err := owner(); err == nil && q != "" && q == wanted {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("Discord Voice: служба не заняла очередь 210")
}
