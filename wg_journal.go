package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"vpnguard/internal/storage"
)

const wgPendingFile = "wg-pending.json"

// Keep import journals distinct so older agents reject them instead of
// interpreting them as a live WG change and touching the service.
const wgImportJournalVersion = 2

type wgImportBefore struct {
	Config    []byte
	WriteConf bool
}

// The before-image is durable before the first change. A restart replays
// restoration until the old files and service agree, then removes the marker.
type wgBefore struct {
	Version      int
	Interface    string
	Settings     map[string]string
	ConfigAbsent bool `json:",omitempty"`
	Routes       *Routes
	State        []byte
	Conf         *string
	Active       bool
	Restart      bool
	LiveConfig   *string
	Import       *wgImportBefore `json:",omitempty"`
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
	return savePrivateFile(path, []byte(text))
}

func syncWGConfDirectory(path string) error { return storage.SyncDir(filepath.Dir(path)) }

// Only rollback while the journal is still present. Once unlinked, a
// failed directory sync means uncertain durability, not an aborted commit.
type wgCommitIO struct {
	save    func(string, any) error
	syncDir func() error
}

func wgDisk() wgCommitIO { return wgCommitIO{saveJSON, syncRouteDirectory} }
func publishedWGFile(err error) bool {
	var committed *storage.DurabilityError
	return err == nil || errors.As(err, &committed)
}
func (io wgCommitIO) finish(committed *bool) error {
	if err := os.Remove(filepath.Join(DataDir, wgPendingFile)); err != nil {
		return err
	}
	*committed = true
	if err := io.syncDir(); err != nil {
		return &storage.DurabilityError{Err: err}
	}
	return nil
}
func clearWGJournal() error {
	if err := syncRouteDirectory(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(DataDir, wgPendingFile)); err != nil {
		return err
	}
	return syncRouteDirectory()
}

type wgWrites struct{ settings, routes, conf, service, state bool }

func (b *wgBefore) restore(m *wgServer, w wgWrites) error {
	var err error
	if w.settings {
		err = writeWGSettings(b.Settings, saveJSON, b.ConfigAbsent)
	}
	if w.routes && b.Routes != nil {
		// The previous in-memory model is authoritative even before the
		// first routes.json checkpoint.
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
			path := m.confPath()
			e = S.Remove(path)
			if e == nil || os.IsNotExist(e) {
				e = nil
				if _, real := S.(realSys); real {
					e = syncWGConfDirectory(path)
					if os.IsNotExist(e) {
						e = nil
					}
				}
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

func (b *wgBefore) restoreImport(m *wgServer, w wgWrites) error {
	var err error
	if w.settings {
		if b.Import.Config != nil {
			err = saveFile("config.json", b.Import.Config)
		} else {
			err = os.Remove(filepath.Join(DataDir, "config.json"))
			if os.IsNotExist(err) {
				err = nil
			}
		}
	}
	w.settings = false
	err = errors.Join(err, b.restore(m, w))
	if err != nil {
		return err
	}
	return syncRouteDirectory()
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
	if b.Interface != wgMod.iface() {
		return fmt.Errorf("%s: неверная версия или интерфейс", wgPendingFile)
	}
	switch {
	case b.Version == 1 && b.Import == nil:
		err = b.restore(wgMod, wgWrites{settings: true, routes: true, conf: true, service: true, state: true})
	case b.Version == wgImportJournalVersion && b.Import != nil:
		unlockConfig, lockErr := lockGatewayFile("config.lock")
		if lockErr != nil {
			return lockErr
		}
		defer unlockConfig()
		err = b.restoreImport(wgMod, wgWrites{settings: true, conf: b.Import.WriteConf, state: true})
	default:
		return fmt.Errorf("%s: неверная версия или интерфейс", wgPendingFile)
	}
	if err != nil {
		return fmt.Errorf("восстановление WG-Server: %w", err)
	}
	return clearWGJournal()
}
