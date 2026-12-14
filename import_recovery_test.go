package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type importTestSys struct {
	Sys
	failWrite bool
	commands  int
}

func (s *importTestSys) Run(time.Duration, string, string, ...string) (string, int) {
	s.commands++
	return "", 1
}

func (s *importTestSys) WriteFile(path, contents string, mode os.FileMode) error {
	if err := s.Sys.WriteFile(path, contents, mode); err != nil {
		return err
	}
	if s.failWrite {
		s.failWrite = false
		return errors.New("ошибка после записи файла сервера")
	}
	return nil
}

func setupImportFiles(t *testing.T) *importTestSys {
	t.Helper()
	oldDir, oldSys, oldCfg, oldState := DataDir, S, gatewayConfig.values, wgMod.d
	t.Cleanup(func() { DataDir, S, gatewayConfig.values, wgMod.d = oldDir, oldSys, oldCfg, oldState })
	DataDir = t.TempDir()
	sys := &importTestSys{Sys: newSim()}
	S = sys
	gatewayConfig.values = map[string]string{}
	wgMod.d = wgData{}
	return sys
}

func mustImportTest(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func checkImportFile(t *testing.T, name string, want []byte) {
	t.Helper()
	got, err := readImportBackup(name)
	mustImportTest(t, err)
	if !bytes.Equal(got, want) || (got == nil) != (want == nil) {
		t.Fatalf("%s: предыдущее содержимое не восстановлено", name)
	}
}

func TestWindowsImportRecoversEveryWriteBoundary(t *testing.T) {
	for step, name := range []string{"журнал", "config.json", "wg.json", "wg.conf"} {
		t.Run(name, func(t *testing.T) {
			sys := setupImportFiles(t)
			oldCfg := []byte("{\"wg.iface\":\"wg-import\", \"wg.subnet\":\"10.1.1\"}\n")
			oldState := []byte("{\"Priv\":\"old\"}\n")
			oldConf := "previous server config"
			mustImportTest(t, saveFile("config.json", oldCfg))
			mustImportTest(t, saveFile("wg.json", oldState))
			mustImportTest(t, loadCfg())
			mustImportTest(t, S.WriteFile(wgMod.confPath(), oldConf, 0600))
			before := wgBefore{
				Version: wgImportJournalVersion, Interface: wgMod.iface(), State: oldState, Conf: &oldConf,
				Import: &wgImportBefore{Config: oldCfg, WriteConf: true},
			}
			mustImportTest(t, saveJSON(wgPendingFile, before))
			if step >= 1 {
				mustImportTest(t, saveFile("config.json", []byte(`{"wg.iface":"wg-import","wg.subnet":"10.2.2"}`)))
			}
			if step >= 2 {
				mustImportTest(t, saveFile("wg.json", []byte(`{"Priv":"candidate"}`)))
			}
			if step >= 3 {
				mustImportTest(t, S.WriteFile(wgMod.confPath(), "candidate server config", 0600))
			}

			for i := 0; i < 2; i++ {
				mustImportTest(t, loadCfg())
				mustImportTest(t, recoverWGOnStartup())
			}
			checkImportFile(t, "config.json", oldCfg)
			checkImportFile(t, "wg.json", oldState)
			conf, err := S.ReadFile(wgMod.confPath())
			mustImportTest(t, err)
			if conf != oldConf || sys.commands != 0 {
				t.Fatal("восстановление должно восстанавливать файл без команд WireGuard")
			}
			mustImportTest(t, requireNoWGJournal())
		})
	}
}

func TestWindowsImportRollsBackConfWriteFailure(t *testing.T) {
	sys := setupImportFiles(t)
	priv, pub := testKey(t)
	next := wgData{Priv: priv, Pub: pub}
	settings := map[string]string{"wg.subnet": "10.77.8", "wg.port": "51821"}
	sys.failWrite = true
	if err := wgMod.commitWindowsImport(next, settings, true); err == nil {
		t.Fatal("ожидалась ошибка записи конфигурации сервера")
	}
	checkImportFile(t, "config.json", nil)
	checkImportFile(t, "wg.json", nil)
	if _, err := S.ReadFile(wgMod.confPath()); !os.IsNotExist(err) {
		t.Fatalf("файл сервера остался после отката: %v", err)
	}
	if wgMod.d.Priv != "" || cfg("wg.subnet", "") != "" {
		t.Fatal("после отката кандидат остался в памяти")
	}
	mustImportTest(t, requireNoWGJournal())
	mustImportTest(t, wgMod.commitWindowsImport(next, settings, true))
	conf, err := S.ReadFile(wgMod.confPath())
	mustImportTest(t, err)
	if conf != wgMod.conf(false) || wgMod.d.Pub != pub || sys.commands != 0 {
		t.Fatal("повторный импорт должен сохранить файлы без команд WireGuard")
	}
	if _, err := os.Stat(filepath.Join(DataDir, wgPendingFile)); !os.IsNotExist(err) {
		t.Fatalf("журнал остался после повторного импорта: %v", err)
	}
}
