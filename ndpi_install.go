package main

import (
	"errors"
	"fmt"
	"regexp"
	"time"
)

const (
	ndpiInstallAction = "install-ndpi"
	ndpiUpdateAction  = "update-ndpi"
)

func (m *flowModule) Actions() []Action {
	return []Action{
		{ID: "clear-behavior", Title: "Очистить поведенческую модель", Danger: true, Confirm: "Удалить все примеры поведенческой модели? История приложений и правила останутся. При включённом обучении сбор начнётся заново."},
		{ID: ndpiInstallAction, Title: "Установить libndpi-bin", Danger: true,
			Confirm: "Установить libndpi-bin из настроенных APT-репозиториев шлюза и проверить ndpiReader 4.2.0?"},
		{ID: ndpiUpdateAction, Title: "Обновить libndpi-bin", Danger: true,
			Confirm: "Установить совместимое обновление libndpi-bin, если APT сможет сохранить предыдущий пакет для отката?"},
	}
}

func (m *flowModule) Do(id string, _ map[string]string) (string, error) {
	if id == "clear-behavior" {
		return m.clearBehavior()
	}
	if id != ndpiInstallAction && id != ndpiUpdateAction {
		return "", errors.New("неизвестное действие модуля потоков")
	}
	if !m.installMu.TryLock() {
		return "", errors.New("установка libndpi-bin уже выполняется")
	}
	defer m.installMu.Unlock()
	m.busy("проверка и установка libndpi-bin")
	defer m.busy("")
	msg := "Имитация: установка пакета доступна на шлюзе Linux."
	var err error
	if !Sim {
		dependencyScanMu.Lock()
		if id == ndpiUpdateAction {
			msg, err = updateNDPI(S)
		} else {
			msg, err = installNDPI(S)
		}
		dependencyScanMu.Unlock()
	}
	m.mu.Lock()
	if err != nil {
		m.installStatus = err.Error()
	} else {
		m.installStatus = msg
	}
	m.mu.Unlock()
	return msg, err
}

// The Ubuntu 4.2 reader prints its extcap version and help, then exits with status 1.
func hasNDPI42(sys Sys) bool { return probeNDPIVersion(sys) == "4.2.0" }

var ndpiPackageVersion = regexp.MustCompile(`^([0-9]+:)?4\.2(\.0)?-[0-9A-Za-z.+~]+$`)

const ndpiPackage = "libndpi-bin"

func runNDPIPackage(sys Sys, version string, options ...string) int {
	args := []string{"LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o", "DPkg::Lock::Timeout=30",
		"install", "-y", "--no-install-recommends", "--no-remove"}
	args = append(args, options...)
	args = append(args, ndpiPackage+"="+version)
	_, code := sys.Run(5*time.Minute, "", "env", args...)
	return code
}

func installNDPI(sys Sys) (string, error) {
	if hasNDPI42(sys) {
		return "ndpiReader 4.2.0 уже установлен и готов к работе.", nil
	}
	return changeNDPI(sys, false)
}

func updateNDPI(sys Sys) (string, error) { return changeNDPI(sys, true) }

func changeNDPI(sys Sys, update bool) (string, error) {
	policy, _ := readAPTPolicy(sys, ndpiPackage)
	if policy.Candidate == "" {
		_, code := sys.Run(3*time.Minute, "", "env", "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "apt-get", "-o", "Acquire::Retries=1", "update")
		if code != 0 {
			return "", errors.New("APT не обновил список пакетов. Проверьте доступность репозиториев и занятость APT")
		}
		policy, _ = readAPTPolicy(sys, ndpiPackage)
	}
	candidate := policy.Candidate
	if candidate == "" {
		return "", errors.New("APT не нашёл libndpi-bin. На Ubuntu 24.04 проверьте репозиторий Universe")
	}
	if !ndpiPackageVersion.MatchString(candidate) {
		return "", fmt.Errorf("версия libndpi-bin в APT (%s) несовместима. Требуется ndpiReader 4.2.0", candidate)
	}
	previous := policy.Installed
	if update {
		if previous == "" {
			return "", errors.New("libndpi-bin не установлен")
		}
		if _, code := sys.Run(5*time.Second, "", "dpkg", "--compare-versions", candidate, "gt", previous); code != 0 {
			return "", fmt.Errorf("совместимого обновления libndpi-bin нет (%s)", previous)
		}
	}
	if previous != "" && previous != candidate {
		// APT verifies and caches the exact previous package before any
		// change. An unavailable rollback package cancels the update.
		if runNDPIPackage(sys, previous, "--download-only", "--reinstall") != 0 {
			return "", fmt.Errorf("APT не смог подготовить пакет %s для отката", previous)
		}
	}
	code := runNDPIPackage(sys, candidate)
	verified := code == 0 && hasNDPI42(sys)
	if verified && previous != "" && previous != candidate {
		current, ok := readAPTPolicy(sys, ndpiPackage)
		verified = ok && current.Installed == candidate
	}
	if !verified {
		problem := errors.New("APT завершил установку, но команда ndpiReader не подтвердила версию 4.2.0")
		if code != 0 {
			problem = errors.New("APT не установил libndpi-bin. Проверьте журнал APT и занятость менеджера пакетов")
		}
		if previous == "" || previous == candidate {
			return "", problem
		}
		if runNDPIPackage(sys, previous, "--no-download", "--allow-downgrades") == 0 {
			if restored, ok := readAPTPolicy(sys, ndpiPackage); ok && restored.Installed == previous {
				return "", fmt.Errorf("%w. Восстановлен пакет %s", problem, previous)
			}
		}
		return "", fmt.Errorf("%w. Не удалось подтвердить откат до %s", problem, previous)
	}
	return "Установлен libndpi-bin. Проверена версия ndpiReader 4.2.0.", nil
}
