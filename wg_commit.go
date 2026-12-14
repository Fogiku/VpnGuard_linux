package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
	"vpnguard/internal/storage"
)

// Take a private copy for editing. Readers keep seeing committed peers until
// the files and the running service have accepted the candidate.
func (d wgData) clone() wgData {
	d.Extra = slices.Clone(d.Extra)
	d.Clients = slices.Clone(d.Clients)
	for i, c := range d.Clients {
		copy := *c
		d.Clients[i] = &copy
	}
	return d
}

func rejectWGHooks(text string) error {
	for _, line := range strings.Split(text, "\n") {
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "preup", "postup", "predown", "postdown":
			return errors.New("WG-Server: PreUp, PostUp, PreDown и PostDown запрещены; перенесите команды в отдельную службу администратора")
		}
	}
	return nil
}

func (d wgData) validate() error {
	if !validKey(d.Priv) || !validKey(d.Pub) {
		return errors.New("повреждены ключи WG-Server")
	}
	if err := rejectWGHooks(strings.Join(d.Extra, "\n")); err != nil {
		return err
	}
	ips, pubs := map[string]bool{}, map[string]bool{}
	for _, c := range d.Clients {
		if c == nil || !validKey(c.Pub) {
			return errors.New("повреждена запись клиента WG-Server")
		}
		if err := rejectWGHooks(c.Extra); err != nil {
			return err
		}
		if ips[c.IP] || pubs[c.Pub] {
			return fmt.Errorf("повтор адреса или открытого ключа клиента WG-Server (%s)", c.IP)
		}
		ips[c.IP], pubs[c.Pub] = true, true
	}
	return nil
}

// Preserve assignments for surviving identities, including simultaneous IP
// swaps. New identities must not pick up an earlier occupant's assignments.
func wgPeerRoutes(r Routes, previous, next wgData) (Routes, bool) {
	oldIP := map[string]string{}
	affected := map[string]bool{}
	for _, c := range previous.Clients {
		oldIP[c.Pub] = c.IP
		affected[c.IP] = true
	}
	for _, c := range next.Clients {
		affected[c.IP] = true
	}
	clients, overrides := maps.Clone(r.Clients), maps.Clone(r.Overrides)
	for ip := range affected {
		delete(clients, ip)
		delete(overrides, ip)
	}
	for _, c := range next.Clients {
		ip, ok := oldIP[c.Pub]
		if !ok {
			continue
		}
		if v, ok := r.Clients[ip]; ok {
			clients[c.IP] = v
		}
		if v, ok := r.Overrides[ip]; ok {
			overrides[c.IP] = v
		}
	}
	changed := !maps.Equal(clients, r.Clients) || !reflect.DeepEqual(overrides, r.Overrides)
	r.Clients, r.Overrides = clients, overrides
	return r, changed
}

func wgService(action, unit string) error {
	conf, err := S.ReadFile("/etc/wireguard/" + strings.TrimPrefix(unit, "wg-quick@") + ".conf")
	if err == nil {
		if err := rejectWGHooks(conf); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, code := run("systemctl", action, unit); code != 0 {
		return fmt.Errorf("systemctl %s %s: код %d", action, unit, code)
	}
	return nil
}

func (m *wgServer) syncPeers() error {
	conf, code := run("wg-quick", "strip", m.iface())
	if code != 0 {
		return fmt.Errorf("wg-quick strip: код %d", code)
	}
	if strings.TrimSpace(conf) == "" {
		return errors.New("wg-quick strip вернул пустую конфигурацию")
	}
	return m.syncConfig(conf)
}

func (m *wgServer) syncConfig(conf string) error {
	if _, code := S.Run(20*time.Second, conf, "wg", "syncconf", m.iface(), "/dev/stdin"); code != 0 {
		return fmt.Errorf("wg syncconf: код %d", code)
	}
	return nil
}

// Backups use the NUL marker for absent settings. Only update the WG keys
// supplied by this operation, including when restoring a failed change.
func writeWGSettings(settings map[string]string, save func(string, any) error, removeEmpty bool) error {
	if len(settings) == 0 {
		return nil
	}
	return gatewayConfig.update(func(next map[string]string) error {
		for k, v := range settings {
			if !slices.Contains(wgKeys, k) {
				return fmt.Errorf("неизвестная настройка %s", k)
			}
			if v == "\x00" {
				delete(next, k)
			} else {
				next[k] = v
			}
		}
		if removeEmpty && len(next) == 0 {
			err := os.Remove(filepath.Join(DataDir, "config.json"))
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if err := syncRouteDirectory(); err != nil {
				return &storage.DurabilityError{Err: err}
			}
			return nil
		}
		return save("config.json", next)
	})
}

// Caller serializes WG mutations with tk. applyMu also excludes a concurrent
// route commit while assignments and their corresponding peers are changed.
func (m *wgServer) commit(next wgData, settings map[string]string, restart bool) error {
	return m.commitWithIO(next, settings, restart, wgDisk())
}
func (m *wgServer) commitWithIO(next wgData, settings map[string]string, restart bool, io wgCommitIO) (err error) {
	if err = next.validate(); err != nil {
		return err
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	unlock, err := beginNetworkChange()
	if err != nil {
		return err
	}
	defer unlock()
	rtMu.Lock()
	oldRoutes := rt
	nextRoutes, changeRoutes := wgPeerRoutes(rt, m.d, next)
	rtMu.Unlock()
	before := wgBefore{Version: 1, Interface: m.iface(), Restart: restart, Settings: map[string]string{}}
	if changeRoutes {
		before.Routes = &oldRoutes
	}
	if len(settings) > 0 {
		_, statErr := os.Stat(filepath.Join(DataDir, "config.json"))
		if statErr != nil && !os.IsNotExist(statErr) {
			return statErr
		}
		before.ConfigAbsent = os.IsNotExist(statErr)
	}
	for k := range settings {
		before.Settings[k] = cfg(k, "\x00")
	}
	before.State, err = os.ReadFile(filepath.Join(DataDir, "wg.json"))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	oldConf, readErr := S.ReadFile(m.confPath())
	if readErr == nil {
		if err := rejectWGHooks(oldConf); err != nil {
			return err
		}
		before.Conf = &oldConf
	} else if !os.IsNotExist(readErr) {
		return readErr
	}
	status, code := run("systemctl", "is-active", m.unit())
	before.Active = code == 0
	if !before.Active && code != 3 && code != 4 {
		return fmt.Errorf("проверка службы WG-Server: %s (код %d)", status, code)
	}
	if before.Active && before.Conf == nil {
		live, code := run("wg", "showconf", m.iface())
		if code != 0 || strings.TrimSpace(live) == "" {
			return errors.New("не удалось сохранить конфигурацию активного интерфейса WG")
		}
		before.LiveConfig = &live
	}
	if err = saveJSON(wgPendingFile, &before); err != nil {
		return err
	}
	var wrote wgWrites
	committed := false
	defer func() {
		if committed {
			return
		}
		if undo := before.restore(m, wrote); undo != nil {
			err = errors.Join(err, fmt.Errorf("откат WG-Server: %w", undo))
			return
		}
		if e := requireNoWGJournal(); e != nil {
			err = errors.Join(err, clearWGJournal())
		}
	}()
	err = writeWGSettings(settings, io.save, false)
	wrote.settings = len(settings) > 0 && publishedWGFile(err)
	if err != nil {
		return err
	}
	if changeRoutes {
		err = io.save("routes.json", nextRoutes)
		wrote.routes = publishedWGFile(err)
		if err != nil {
			return err
		}
	}
	wrote.conf = true
	if err = writeWGConf(m.confPath(), m.confData(next, false)); err != nil {
		return fmt.Errorf("запись %s: %w", m.confPath(), err)
	}
	if restart || before.Active {
		wrote.service = true
		if restart {
			err = wgService("restart", m.unit())
		} else {
			err = m.syncPeers()
		}
		if err != nil {
			return err
		}
	}
	err = io.save("wg.json", next)
	wrote.state = publishedWGFile(err)
	if err != nil {
		return fmt.Errorf("сохранение wg.json: %w", err)
	}
	if err = syncRouteDirectory(); err != nil {
		return err
	}
	if err = io.finish(&committed); !committed {
		return err
	}
	rtMu.Lock()
	if changeRoutes {
		rt = nextRoutes
	}
	m.mu.Lock()
	m.d = next
	m.mu.Unlock()
	rtMu.Unlock()
	Emit("routes.changed", "wg")
	return err
}

func (m *wgServer) ensure() error {
	if m.d.Priv != "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(DataDir, "wg.json"))
	if err == nil {
		var d wgData
		if err = json.Unmarshal(data, &d); err == nil {
			err = d.validate()
		}
		if err != nil {
			return fmt.Errorf("wg.json: %w", err)
		}
		m.mu.Lock()
		m.d = d
		m.mu.Unlock()
		return nil
	}
	if !os.IsNotExist(err) {
		return err
	}
	if _, err = S.ReadFile(m.confPath()); err == nil {
		return fmt.Errorf("отсутствует wg.json при существующем %s: восстановите сохранённые данные", m.confPath())
	} else if !os.IsNotExist(err) {
		return err
	}
	priv := key("genkey", "")
	return m.commit(wgData{Priv: priv, Pub: key("pubkey", priv)}, nil, false)
}
