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
func (m *wgServer) commitWindowsImport(next wgData, settings map[string]string, writeConf bool) error {
	return m.importWithIO(next, settings, writeConf, wgDisk())
}
func (m *wgServer) importWithIO(next wgData, settings map[string]string, writeConf bool, io wgCommitIO) (err error) {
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
	gatewayConfig.writer.Lock()
	defer gatewayConfig.writer.Unlock()
	nextConfig := gatewayConfig.snapshot()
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
	err = io.save("config.json", nextConfig)
	wrote.settings = publishedWGFile(err)
	if err != nil {
		return fmt.Errorf("сохранение config.json: %w", err)
	}
	err = io.save("wg.json", next)
	wrote.state = publishedWGFile(err)
	if err != nil {
		return fmt.Errorf("сохранение wg.json: %w", err)
	}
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
	if err = io.finish(&committed); !committed {
		return err
	}
	gatewayConfig.publish(nextConfig)
	m.mu.Lock()
	m.d = next
	m.mu.Unlock()
	return err
}
