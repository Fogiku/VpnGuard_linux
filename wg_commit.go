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

func (d wgData) validate() error {
	if !validKey(d.Priv) || !validKey(d.Pub) {
		return errors.New("повреждены ключи WG-Server")
	}
	for _, c := range d.Clients {
		if c == nil || !validKey(c.Pub) {
			return errors.New("повреждена запись клиента WG-Server")
		}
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
	if _, code = S.Run(20*time.Second, conf, "wg", "syncconf", m.iface(), "/dev/stdin"); code != 0 {
		return fmt.Errorf("wg syncconf: код %d", code)
	}
	return nil
}

// Backups use the NUL marker for absent settings. Only update the WG keys
// supplied by this operation, including when restoring a failed change.
func writeWGSettings(settings map[string]string) error {
	if len(settings) == 0 {
		return nil
	}
	cfgMu.Lock()
	defer cfgMu.Unlock()
	next := maps.Clone(cfgMap)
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
	if err := saveJSON("config.json", next); err != nil {
		return err
	}
	cfgMap = next
	return nil
}

// Caller serializes WG mutations with tk. applyMu also excludes a concurrent
// route commit while assignments and their corresponding peers are changed.
func (m *wgServer) commit(next wgData, settings map[string]string, restart bool) (err error) {
	if err = next.validate(); err != nil {
		return err
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	rtMu.Lock()
	oldRoutes := rt
	nextRoutes, changeRoutes := wgPeerRoutes(rt, m.d, next)
	rtMu.Unlock()
	if changeRoutes && hasRoutePending() {
		return errRoutePending
	}
	path := m.confPath()
	oldConf, readErr := S.ReadFile(path)
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr
	}
	oldSettings := map[string]string{}
	for k := range settings {
		oldSettings[k] = cfg(k, "\x00")
	}
	if err = writeWGSettings(settings); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, writeWGSettings(oldSettings))
		}
	}()
	if changeRoutes {
		if err = saveJSON("routes.json", nextRoutes); err != nil {
			return err
		}
		defer func() {
			if err != nil {
				err = errors.Join(err, saveJSON("routes.json", oldRoutes))
			}
		}()
	}
	status, code := run("systemctl", "is-active", m.unit())
	wasActive := code == 0
	if !wasActive && code != 3 && code != 4 {
		return fmt.Errorf("проверка службы WG-Server: %s (код %d)", status, code)
	}
	attempted := false
	defer func() {
		if err == nil {
			return
		}
		var undo error
		if readErr == nil {
			undo = S.WriteFile(path, oldConf, 0600)
		} else {
			undo = S.Remove(path)
			if os.IsNotExist(undo) {
				undo = nil
			}
		}
		if undo == nil && attempted {
			switch {
			case restart && !wasActive:
				undo = wgService("stop", m.unit())
			case restart:
				undo = wgService("restart", m.unit())
			case readErr == nil:
				undo = m.syncPeers()
			}
		}
		if undo != nil {
			err = errors.Join(err, fmt.Errorf("откат WG-Server: %w", undo))
		}
	}()
	if err = S.WriteFile(path, m.confData(next, false), 0600); err != nil {
		return fmt.Errorf("запись %s: %w", path, err)
	}
	if restart || wasActive {
		attempted = true
		if restart {
			err = wgService("restart", m.unit())
		} else {
			err = m.syncPeers()
		}
		if err != nil {
			return err
		}
	}
	if err = saveJSON("wg.json", next); err != nil {
		return fmt.Errorf("сохранение wg.json: %w", err)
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
	return nil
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
