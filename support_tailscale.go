package main

import (
	"errors"
	"path/filepath"
	"strconv"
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
		if !filepath.IsAbs(supportMode()) {
			return errors.New("подготовьте каталог --tailscale и задайте VPNGUARD_SUPPORT_DIR в параметрах службы")
		}
		if s := activeSupport.Load(); s != nil && !s.Tailscale() {
			return errors.New("сначала отключите текущий сеанс HTTPS и SSH")
		}
	} else if s := activeSupport.Load(); s != nil && s.Tailscale() {
		if _, err := m.protectedAction("disable"); err != nil {
			return err
		}
	}
	if err := setCfg(tailModuleKey, strconv.FormatBool(on)); err != nil {
		return err
	}
	m.tickLocked()
	return nil
}
