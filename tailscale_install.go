package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Official stable APT signing key (2596 A99E AAB3 3821 893C 0A79 458C A832 957F 5868).
const tailKeySHA = "3e03dacf222698c60b8e2f990b809ca1b3e104de127767864284e6c228f1fb39"
const tailCLI = "/usr/bin/tailscale"
const tailKeyFile = "/usr/share/keyrings/tailscale-archive-keyring.gpg"
const tailList = "/etc/apt/sources.list.d/tailscale.list"

func tailDistribution(release string) (string, string, error) {
	var osID, code string
	for _, line := range strings.Split(release, "\n") {
		k, v, _ := strings.Cut(line, "=")
		v = strings.Trim(v, "\"'")
		switch k {
		case "ID":
			osID = v
		case "VERSION_CODENAME":
			code = v
		}
	}
	switch osID + "/" + code {
	case "ubuntu/jammy", "ubuntu/noble", "ubuntu/resolute", "debian/bookworm", "debian/trixie":
		return osID, code, nil
	}
	return "", "", errors.New("для установки из панели требуется Ubuntu 22.04, 24.04, 26.04 или Debian 12, 13")
}

// Never replace an administrator's file or follow an existing symlink.
func tailCreate(path, data string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.WriteString(data); err == nil {
		err = f.Chmod(0644)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func tailRepo(sys Sys, write func(string, string) error) error {
	release, _ := sys.ReadFile("/etc/os-release")
	dist, code, err := tailDistribution(release)
	if err != nil {
		return err
	}
	base := "https://pkgs.tailscale.com/stable/" + dist
	src := "deb [signed-by=" + tailKeyFile + "] " + base + " " + code + " main"
	old, err := sys.ReadFile(tailList)
	exists := err == nil
	if exists {
		var lines []string
		for _, l := range strings.Split(old, "\n") {
			if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
				lines = append(lines, t)
			}
		}
		if len(lines) != 1 || lines[0] != src {
			return errors.New("найден другой источник tailscale.list. Настройки APT сохранены")
		}
	} else if !os.IsNotExist(err) {
		return errors.New("не удалось проверить источники APT")
	}
	key, err := sys.ReadFile(tailKeyFile)
	if err != nil {
		if !os.IsNotExist(err) {
			return errors.New("не удалось проверить ключ APT")
		}
		var rc int
		key, rc = sys.Run(35*time.Second, "", "/usr/bin/curl", "-q", "--fail", "--silent", "--proto", "=https", "--max-time", "30", "--max-filesize", "65536", base+"/"+code+".noarmor.gpg")
		if rc != 0 {
			return errors.New("не удалось получить ключ с pkgs.tailscale.com. Проверьте сеть, curl и корневые сертификаты")
		}
	}
	if fmt.Sprintf("%x", sha256.Sum256([]byte(key))) != tailKeySHA {
		return errors.New("контрольная сумма ключа Tailscale не совпала. Установка отменена")
	}
	if err != nil && write(tailKeyFile, key) != nil {
		return errors.New("не удалось сохранить ключ Tailscale")
	}
	if !exists && write(tailList, src+"\n") != nil {
		return errors.New("не удалось добавить источник Tailscale")
	}
	return nil
}

func installTail(sys Sys, write func(string, string) error, step func(string)) error {
	dependencyScanMu.Lock()
	defer dependencyScanMu.Unlock()
	if _, code := sys.Run(5*time.Second, "", tailCLI, "version"); code != 0 {
		step("Проверка ключа репозитория Tailscale")
		if err := tailRepo(sys, write); err != nil {
			return err
		}
		apt := func(args ...string) bool {
			fixed := []string{"LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "/usr/bin/apt-get", "-o", "DPkg::Lock::Timeout=30", "-o", "Acquire::Retries=1", "-o", "Dir::Etc::sourcelist=" + tailList, "-o", "Dir::Etc::sourceparts=-", "-o", "APT::Get::List-Cleanup=0"}
			_, rc := sys.Run(5*time.Minute, "", "/usr/bin/env", append(fixed, args...)...)
			return rc == 0
		}
		step("Проверка подписанного индекса APT")
		if !apt("-o", "APT::Update::Error-Mode=any", "update") {
			return errors.New("APT не смог проверить индекс Tailscale. Проверьте доступ к pkgs.tailscale.com и блокировку APT")
		}
		step("Установка пакета Tailscale")
		if !apt("install", "-y", "--no-remove", "--no-install-recommends", "--no-upgrade", "tailscale") {
			return errors.New("APT не смог установить Tailscale. Проверьте зависимости iptables и состояние пакетов")
		}
		if _, rc := sys.Run(5*time.Second, "", tailCLI, "version"); rc != 0 {
			return errors.New("после установки не найден /usr/bin/tailscale")
		}
	}
	step("Запуск tailscaled")
	if _, code := sys.Run(time.Minute, "", "systemctl", "enable", "--now", "tailscaled.service"); code != 0 {
		return errors.New("не удалось запустить службу tailscaled")
	}
	return nil
}

type tailProgress struct {
	Busy    bool   `json:"busy"`
	Step    string `json:"step"`
	Problem string `json:"problem,omitempty"`
	URL     string `json:"url,omitempty"`
}
type tailManager struct {
	mu       sync.Mutex
	progress tailProgress
}

var webTail tailManager
var tailLoginURL = regexp.MustCompile(`^https://login\.tailscale\.com/a/[A-Za-z0-9_-]{4,128}$`)

type tailView struct {
	tailProgress
	State string `json:"state"`
	IP    string `json:"ip,omitempty"`
}

func tailState(sys Sys) (string, string) {
	var out string
	var code int
	if _, real := sys.(realSys); real {
		out, _, code = runSystemCommand(4*time.Second, "", tailCLI, []string{"status", "--json", "--peers=false"}, true)
	} else {
		out, code = sys.Run(4*time.Second, "", tailCLI, "status", "--json", "--peers=false")
	}
	if code == -1 {
		return "missing", ""
	}
	var st struct {
		BackendState string
		TailscaleIPs []string
	}
	if json.Unmarshal([]byte(out), &st) != nil {
		return "service", ""
	}
	switch st.BackendState {
	case "NeedsLogin", "NeedsMachineAuth", "Stopped", "Starting":
		return st.BackendState, ""
	case "Running":
		for _, raw := range st.TailscaleIPs {
			ip, err := netip.ParseAddr(raw)
			if err == nil && netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
				return "Running", ip.String()
			}
		}
		return "noIP", ""
	}
	return "service", ""
}

func (m *tailManager) snapshot(sys Sys) tailView {
	m.mu.Lock()
	p := m.progress
	m.mu.Unlock()
	if p.Busy {
		return tailView{tailProgress: p, State: "busy"}
	}
	state, ip := tailState(sys)
	return tailView{tailProgress: p, State: state, IP: ip}
}

func (m *tailManager) start(sys Sys, op string) error {
	if op != "install" && op != "login" && op != "disconnect" {
		return errors.New("неизвестное действие Tailscale")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.progress.Busy {
		return errors.New("операция Tailscale уже выполняется")
	}
	m.progress = tailProgress{Busy: true, Step: "Проверка Tailscale"}
	if !workers.Go(func() {
		step := func(text string) { m.mu.Lock(); m.progress.Step = text; m.mu.Unlock() }
		err := m.run(sys, op, step)
		m.mu.Lock()
		defer m.mu.Unlock()
		m.progress = tailProgress{}
		if err != nil {
			m.progress.Problem = err.Error()
		}
	}) {
		m.progress = tailProgress{}
		return errors.New("агент завершает работу")
	}
	return nil
}

func (m *tailManager) run(sys Sys, op string, step func(string)) error {
	state, _ := tailState(sys)
	if op == "install" {
		if state != "missing" && state != "service" {
			return nil
		}
		return installTail(sys, tailCreate, step)
	}
	if op == "disconnect" {
		if supportRunning() {
			return errors.New("сначала завершите сеанс диагностики")
		}
		if state != "Running" && state != "NeedsMachineAuth" {
			return errors.New("нет активного подключения")
		}
		step("Отключение шлюза от Tailscale")
		if _, rc := sys.Run(15*time.Second, "", tailCLI, "down"); rc != 0 {
			return errors.New("не удалось отключить Tailscale")
		}
		return nil
	}
	if state == "Running" || state == "NeedsMachineAuth" {
		return nil
	}
	if state != "NeedsLogin" && state != "Stopped" {
		return errors.New("сначала установите и запустите службу Tailscale")
	}
	args := []string{"up", "--timeout=3m"}
	if state == "NeedsLogin" {
		args = append(args, "--accept-dns=false", "--accept-routes=false")
	}
	step("Ожидание входа в Tailscale")
	rc := sys.Stream(190*time.Second, "", func(line string) {
		u := strings.TrimSpace(line)
		if tailLoginURL.MatchString(u) {
			m.mu.Lock()
			m.progress.URL = u
			m.mu.Unlock()
		}
	}, tailCLI, args...)
	state, _ = tailState(sys)
	if state == "Running" || state == "NeedsMachineAuth" {
		return nil
	}
	if rc != 0 {
		return errors.New("вход не завершён. Повторите вход, проверьте сеть и настройки существующего профиля")
	}
	return errors.New("Tailscale ещё не сообщил адрес. Обновите состояние")
}
