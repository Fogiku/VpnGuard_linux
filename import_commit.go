package main

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
)

func readImportBackup(name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(DataDir, name))
	if os.IsNotExist(err) {
		return nil, nil
	}
	return b, err
}

// The import CLI holds the agent's data-directory lease. The other locks
// coordinate with route transactions and the release installer.
func (m *wgServer) commitWindowsImport(next wgData, settings map[string]string, writeConf bool) (err error) {
	if err = next.validate(); err != nil {
		return err
	}
	m.tk.Lock()
	defer m.tk.Unlock()
	applyMu.Lock()
	defer applyMu.Unlock()
	unlockRoutes, err := lockRouteFiles()
	if err != nil {
		return err
	}
	defer unlockRoutes()
	unlockConfig, err := lockConfigWrite()
	if err != nil {
		return err
	}
	defer unlockConfig()
	if hasRoutePending() {
		return errRoutePending
	}
	if err = requireNoWGJournal(); err != nil {
		return err
	}

	before := wgBefore{
		Version:   wgImportJournalVersion,
		Interface: m.iface(),
		Import:    &wgImportBefore{WriteConf: writeConf},
	}
	before.Import.Config, err = readImportBackup("config.json")
	if err != nil {
		return err
	}
	before.State, err = readImportBackup("wg.json")
	if err != nil {
		return err
	}
	path := m.confPath()
	if writeConf {
		previous, readErr := S.ReadFile(path)
		if readErr == nil {
			before.Conf = &previous
		} else if !os.IsNotExist(readErr) {
			return readErr
		}
		if _, real := S.(realSys); real {
			dir := filepath.Dir(path)
			if err = os.Mkdir(dir, 0o700); err == nil {
				err = syncWGConfDirectory(dir)
			} else if os.IsExist(err) {
				err = nil
			}
			if err != nil {
				return err
			}
		}
	}
	cfgMu.Lock()
	nextConfig := maps.Clone(cfgMap)
	cfgMu.Unlock()
	maps.Copy(nextConfig, settings)

	if err = saveJSON(wgPendingFile, &before); err != nil {
		return err
	}
	if err = syncRouteDirectory(); err != nil {
		return err
	}

	var wrote wgWrites
	committed := false
	defer func() {
		if committed {
			return
		}
		if undo := before.restoreImport(m, wrote); undo != nil {
			err = errors.Join(err, fmt.Errorf("откат импорта WG-Server: %w", undo))
			return
		}
		err = errors.Join(err, clearWGJournal())
	}()
	if err = saveJSON("config.json", nextConfig); err != nil {
		return fmt.Errorf("сохранение config.json: %w", err)
	}
	wrote.settings = true
	if err = saveJSON("wg.json", next); err != nil {
		return fmt.Errorf("сохранение wg.json: %w", err)
	}
	wrote.state = true
	if writeConf {
		mtu, ok := nextConfig["wg.mtu"]
		if !ok {
			mtu = "1420"
		}
		wrote.conf = true
		if err = writeWGConf(path, renderWGConf(next, false, nextConfig["wg.subnet"], nextConfig["wg.port"], mtu)); err != nil {
			return fmt.Errorf("запись %s: %w", path, err)
		}
	}
	if err = syncRouteDirectory(); err != nil {
		return err
	}
	if err = os.Remove(filepath.Join(DataDir, wgPendingFile)); err != nil {
		return err
	}
	// Once the marker is unlinked, both files are already durable. A sync
	// failure here can leave the marker after reboot, but cannot leave a
	// partial generation. Do not start an unjournaled rollback.
	committed = true
	cfgMu.Lock()
	cfgMap = nextConfig
	cfgMu.Unlock()
	m.mu.Lock()
	m.d = next
	m.mu.Unlock()
	if err = syncRouteDirectory(); err != nil {
		return fmt.Errorf("файлы импорта записаны, подтверждение журнала не сохранено: %w", err)
	}
	return nil
}
