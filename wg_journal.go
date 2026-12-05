package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const wgPendingFile = "wg-pending.json"

// The before-image is durable before the first change. A restart replays
// restoration until the old files and service agree, then removes the marker.
type wgBefore struct {
	Version    int
	Interface  string
	Settings   map[string]string
	Routes     *Routes
	State      []byte
	Conf       *string
	Active     bool
	Restart    bool
	LiveConfig *string
}

func requireNoWGJournal() error {
	_, err := os.Stat(filepath.Join(DataDir, wgPendingFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return errors.New("незавершённое изменение WG-Server: требуется восстановление при запуске")
}

// The WG configuration lives on a potentially different filesystem from DataDir.
func writeWGConf(path, text string) error {
	if _, ok := S.(realSys); !ok {
		return S.WriteFile(path, text, 0600)
	}
	if err := savePrivateFile(path, []byte(text)); err != nil {
		return err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func clearWGJournal() error {
	if err := os.Remove(filepath.Join(DataDir, wgPendingFile)); err != nil {
		return err
	}
	return syncRouteDirectory()
}

type wgWrites struct{ settings, routes, conf, service, state bool }

func (b *wgBefore) restore(m *wgServer, w wgWrites) error {
	var err error
	if w.settings {
		err = writeWGSettings(b.Settings)
	}
	if w.routes && b.Routes != nil {
		err = errors.Join(err, saveJSON("routes.json", b.Routes))
	}
	if w.state {
		var e error
		if b.State != nil {
			e = saveFile("wg.json", b.State)
		} else {
			e = os.Remove(filepath.Join(DataDir, "wg.json"))
			if os.IsNotExist(e) {
				e = nil
			}
		}
		err = errors.Join(err, e)
	}
	if w.conf {
		var e error
		if b.Conf != nil {
			e = writeWGConf(m.confPath(), *b.Conf)
		} else {
			e = S.Remove(m.confPath())
			if os.IsNotExist(e) {
				e = nil
			}
		}
		if e != nil {
			return errors.Join(err, e)
		}
	}
	if w.service {
		switch {
		case !b.Active && b.Restart:
			err = errors.Join(err, wgService("stop", m.unit()))
		case b.Active && b.Conf == nil && b.LiveConfig != nil:
			err = errors.Join(err, m.syncConfig(*b.LiveConfig))
		case b.Active && (b.Restart || !active(m.unit())):
			err = errors.Join(err, wgService("restart", m.unit()))
		case b.Active:
			err = errors.Join(err, m.syncPeers())
		}
	}
	return err
}

func recoverWGOnStartup() error {
	unlock, err := lockRouteFiles()
	if err != nil {
		return err
	}
	defer unlock()
	raw, err := os.ReadFile(filepath.Join(DataDir, wgPendingFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var b wgBefore
	if err = json.Unmarshal(raw, &b); err != nil {
		return fmt.Errorf("%s: %w", wgPendingFile, err)
	}
	if b.Version != 1 || b.Interface != wgMod.iface() {
		return fmt.Errorf("%s: неверная версия или интерфейс", wgPendingFile)
	}
	if err = b.restore(wgMod, wgWrites{settings: true, routes: true, conf: true, service: true, state: true}); err != nil {
		return fmt.Errorf("восстановление WG-Server: %w", err)
	}
	return clearWGJournal()
}
