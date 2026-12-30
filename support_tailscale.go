package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"vpnguard/internal/support"
)

const tailModuleKey = "modules.tailscale"

func tailscaleEnabled() bool { return cfgBool(tailModuleKey, false) }

func (m *remoteMod) lifecycleControls() []lifecycleControl {
	return []lifecycleControl{{"tailscale", "Tailscale · защищённая диагностика", m.ID(), tailModuleKey, "", false, false}}
}

// Use the same lock as start/stop, including during network changes. Enabling
// the transport never starts a session or changes the host's tailscaled.
func (m *remoteMod) setTailscale(on bool) error {
	m.tk.Lock()
	defer m.tk.Unlock()
	if on {
		if !webTailMode() && !filepath.IsAbs(supportMode()) {
			return errors.New("доступ запрещён в параметрах службы")
		}
		if s := activeSupport.Load(); s != nil && !s.Tailscale() {
			return errors.New("сначала отключите текущий сеанс HTTPS и SSH")
		}
	} else if s := activeSupport.Load(); s != nil && s.Tailscale() {
		if _, err := m.protectedAction("disable"); err != nil {
			return err
		}
	}
	values := map[string]string{tailModuleKey: strconv.FormatBool(on)}
	if on && webTailMode() {
		values["remote.enabled"] = "false"
		values["remote.token"] = ""
		values["remote.until"] = ""
		values["remote.allowActions"] = "false"
	}
	if err := setConfigValues(values); err != nil {
		return err
	}
	m.tickLocked()
	return nil
}

func webTailMode() bool { return os.Getenv("VPNGUARD_SUPPORT_DIR") == "" }

func (m *remoteMod) openWebTail(digest, operator string, httpsPort, sshPort int, quick bool) (any, error) {
	m.tk.Lock()
	defer m.tk.Unlock()
	if quick {
		// A one-shot session never changes persistent module settings or opens SSH.
		if remoteOn() {
			return nil, errors.New("сначала отключите прежний доступ по X-Token")
		}
		operator, httpsPort, sshPort = "", 38473, 0
	}
	if !webTailMode() || (!quick && !tailscaleEnabled()) || supportRunning() {
		return nil, errors.New("включите модуль Tailscale и убедитесь, что другого сеанса нет")
	}
	dir, info, err := support.WebFiles(digest, strings.TrimSpace(operator), httpsPort, sshPort)
	if err != nil {
		return nil, err
	}
	if _, err = m.startProtectedLocked(dir, true); err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	s := activeSupport.Load()
	info.HTTPS, info.SSH = s.Endpoints()
	info.ExpiresAt = s.End().UTC()
	go func() { <-s.Done(); os.RemoveAll(dir) }()
	return info, nil
}

func registerTailAPI(api apiRegistrar, str apiText) {
	api("tailscale", true, func(b map[string]json.RawMessage) (any, error) {
		if Sim || (!webTailMode() && !filepath.IsAbs(supportMode())) {
			return nil, errors.New("управление Tailscale запрещено в параметрах службы или симуляторе")
		}
		op := str(b, "operation")
		if op == "status" {
			return webTail.snapshot(S), nil
		}
		if err := requireNoNetplanChange(); err != nil {
			return nil, err
		}
		if op == "quick" || op == "open" {
			https, _ := strconv.Atoi(str(b, "https"))
			ssh, _ := strconv.Atoi(str(b, "ssh"))
			return remMod.openWebTail(str(b, "digest"), str(b, "operator"), https, ssh, op == "quick")
		}
		if err := webTail.start(S, op); err != nil {
			return nil, err
		}
		return true, nil
	})
}
