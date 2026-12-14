package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"vpnguard/internal/storage"
)

const (
	netplanPendingFile = "netplan-pending.json"
	netplanLastFile    = "netplan-last.json"
	netplanWindow      = 120 * time.Second
	netplanOwnedHeader = "# Managed by VpnGuard\n"
)

var (
	errNetplanPending = errors.New("ожидается подтверждение или откат настроек Netplan")
	netplanJobID      = regexp.MustCompile(`^[a-f0-9]{32}$`)
)

type netplanChange struct {
	ID          string   `json:"id"`
	Interface   string   `json:"interface"`
	Phase       string   `json:"phase"`
	Reason      string   `json:"reason,omitempty"`
	Starts      int64    `json:"starts"`
	Deadline    int64    `json:"deadline"`
	Requester   string   `json:"requester"`
	Boot        string   `json:"boot"`
	Plan        []byte   `json:"plan"`
	Source      string   `json:"source"`
	OldIPv4     []string `json:"oldIPv4,omitempty"`
	NewIPv4     []string `json:"newIPv4,omitempty"`
	Expected    string   `json:"expected,omitempty"`
	NeedsRouter bool     `json:"needsRouter,omitempty"`
}

type netplanChangeView struct {
	ID        string   `json:"id"`
	Interface string   `json:"interface"`
	State     string   `json:"state"`
	Reason    string   `json:"reason,omitempty"`
	Starts    int64    `json:"starts"`
	Deadline  int64    `json:"deadline"`
	OldIPv4   []string `json:"oldIPv4,omitempty"`
	NewIPv4   []string `json:"newIPv4,omitempty"`
	CanSettle bool     `json:"canSettle"`
}

func netplanChangesEnabled() bool {
	return !Sim && os.Getenv("VPNGUARD_MANAGE_NETPLAN") == "1"
}

func requireNoNetplanChange() error {
	_, err := os.Stat(filepath.Join(DataDir, netplanPendingFile))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return errNetplanPending
}

func readNetplanChange(name string) (netplanChange, error) {
	var job netplanChange
	data, err := os.ReadFile(filepath.Join(DataDir, name))
	if err != nil {
		return job, err
	}
	if err = json.Unmarshal(data, &job); err != nil {
		return job, err
	}
	if !netplanJobID.MatchString(job.ID) || !extraIfaceName.MatchString(job.Interface) ||
		!bytes.HasPrefix(job.Plan, []byte(netplanOwnedHeader)) || !json.Valid(bytes.TrimPrefix(job.Plan, []byte(netplanOwnedHeader))) ||
		job.Boot == "" || job.Source == "" || job.Deadline <= job.Starts {
		return job, errors.New("повреждён журнал Netplan")
	}
	return job, nil
}

func gatewayBootID() (string, error) {
	value, err := S.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", err
	}
	value = strings.TrimSpace(value)
	if len(value) != 36 {
		return "", errors.New("не удалось определить текущее поколение загрузки")
	}
	return value, nil
}

func (j netplanChange) view(requester string) netplanChangeView {
	return netplanChangeView{j.ID, j.Interface, j.Phase, j.Reason, j.Starts, j.Deadline,
		j.OldIPv4, j.NewIPv4, j.Requester == requester && requester != "" && j.Phase == "trial"}
}

func netplanState(requester string) *netplanChangeView {
	for _, name := range []string{netplanPendingFile, netplanLastFile} {
		if job, err := readNetplanChange(name); err == nil {
			view := job.view(requester)
			return &view
		}
	}
	return nil
}

type netplanBackend struct {
	etc, runtime, lib string
	addresses         func(string) ([]string, error)
}

var systemNetplan = netplanBackend{"/etc/netplan", "/run/netplan", "/lib/netplan", ipv4InterfaceAddresses}

func netplanFilename(iface string) string { return "99-vpnguard-" + iface + ".yaml" }

func (b netplanBackend) persistent(j netplanChange) string {
	return filepath.Join(b.etc, netplanFilename(j.Interface))
}

func (b netplanBackend) trial(j netplanChange) string {
	return filepath.Join(b.runtime, netplanFilename(j.Interface))
}

func readNetplanSource(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 256<<10 {
		return nil, fmt.Errorf("недопустимый файл Netplan %s", filepath.Base(path))
	}
	return os.ReadFile(path)
}

func digestNetplan(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

func syncNetplanDir(path string) error { return storage.SyncDir(path) }

func saveNetplanSource(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return savePrivateFile(path, data)
}

func (b netplanBackend) removeTrial(j netplanChange) error {
	name := b.trial(j)
	data, err := readNetplanSource(name)
	if err != nil || data == nil {
		return err
	}
	if !bytes.Equal(data, j.Plan) {
		return errors.New("файл пробы Netplan изменён другим владельцем")
	}
	if err = os.Remove(name); err != nil {
		return err
	}
	return syncNetplanDir(filepath.Dir(name))
}

func persistNetplanChange(j netplanChange) error {
	return saveJSON(netplanPendingFile, j)
}

func finishNetplanChange(j netplanChange, phase string) error {
	j.Phase = phase
	if err := saveJSON(netplanLastFile, j); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(DataDir, netplanPendingFile)); err != nil {
		return err
	}
	if err := syncRouteDirectory(); err != nil {
		return err
	}
	Log("INFO", "Netplan %s — %s (%s)", j.Interface, phase, j.Reason)
	return nil
}

func netplanRun(timeout time.Duration, args ...string) error {
	out, code := S.Run(timeout, "", "netplan", args...)
	if code == 0 {
		return nil
	}
	return fmt.Errorf("ошибка Netplan %s: %s", args[0], strings.TrimSpace(out))
}

func ipv4InterfaceAddresses(name string) ([]string, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, fmt.Errorf("интерфейс %s: %w", name, err)
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("адреса %s: %w", name, err)
	}
	var result []string
	for _, a := range addresses {
		if ip, _, err := net.ParseCIDR(a.String()); err == nil && ip.To4() != nil {
			result = append(result, a.String())
		}
	}
	return result, nil
}

// A persistent file matching the candidate is the point of commit. A
// worker interrupted after that point can finish removing the temporary copy.
func (b netplanBackend) recover(j netplanChange, boot string) error {
	persisted, err := readNetplanSource(b.persistent(j))
	if err != nil {
		return err
	}
	if j.Phase == "committing" && bytes.Equal(persisted, j.Plan) {
		if err = b.removeTrial(j); err != nil {
			return err
		}
		j.Reason = "подтверждено администратором"
		return finishNetplanChange(j, "confirmed")
	}
	if err = b.removeTrial(j); err != nil {
		return err
	}
	if j.Boot == boot && j.Phase != "prepared" {
		if err = netplanRun(35*time.Second, "apply"); err != nil {
			return err
		}
	}
	return finishNetplanChange(j, "rolled_back")
}

func runNetplanRecovery(id string, bootOnly bool) error {
	if !bootOnly && !netplanJobID.MatchString(id) {
		return errors.New("неверный ID сетевой операции")
	}
	unlock, err := lockRouteFiles()
	if err != nil {
		return err
	}
	defer unlock()
	j, err := readNetplanChange(netplanPendingFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	boot, err := gatewayBootID()
	if err != nil {
		return err
	}
	if bootOnly && j.Boot == boot || !bootOnly && j.ID != id {
		return nil
	}
	if boot != j.Boot {
		j.Reason = "перезагрузка во время пробы"
	} else {
		j.Reason = "истёк срок подтверждения"
	}
	return systemNetplan.recover(j, boot)
}

func armNetplanRecovery(j netplanChange) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	absolute, err := filepath.Abs(DataDir)
	if err != nil {
		return err
	}
	out, code := S.Run(10*time.Second, "", "systemd-run", "--quiet", "--collect",
		"--unit=vpnguard-netplan-"+j.ID, "--on-active="+netplanWindow.String(), "--timer-property=AccuracySec=1s",
		"--property=Restart=on-failure", "--property=RestartSec=10s",
		exe, "--data", absolute, "--netplan-rollback", j.ID)
	if code != 0 {
		return fmt.Errorf("не удалось запустить независимый таймер Netplan: %s", strings.TrimSpace(out))
	}
	return nil
}

func validNetplanRoles(p InterfacePlan) error {
	if p.Role != "wan" && (p.Gateway != "" || p.IPv6 == "auto") {
		return errors.New("шлюз по умолчанию и автоматический IPv6 разрешены только на WAN")
	}
	if p.Role == "wan" && p.Mode == "static" && p.Gateway == "" {
		return errors.New("для статического WAN нужен шлюз по умолчанию")
	}
	zones, err := configuredIngress()
	if err != nil {
		return err
	}
	for _, iface := range []string{p.Interface, p.Parent} {
		if iface == "" {
			continue
		}
		if iface == activeWGInterface() {
			return errors.New("изменение интерфейса управляемого WireGuard через Netplan запрещено")
		}
		for _, provider := range egressProviders() {
			exit := provider.Exit()
			if exit != nil && exit.Iface == iface && exit.Iface != wanIface() {
				return fmt.Errorf("%s принадлежит выходу %s", iface, provider.ID())
			}
		}
	}
	for _, z := range zones {
		if z.Interface == p.Interface && z.Role != p.Role {
			return fmt.Errorf("роль %s закреплена за %s в конфигурации входов", z.Role, p.Interface)
		}
		if z.Interface == p.Parent && (z.Role == "wireguard-server" || z.Role == "amneziawg-server") {
			return errors.New("туннельный вход нельзя использовать как родитель VLAN")
		}
	}
	if wan := wanIface(); (p.Interface == wan) != (p.Role == "wan") {
		return fmt.Errorf("роль WAN должна совпадать с настроенным интерфейсом %s", wan)
	}
	return nil
}

func startNetplanChange(p InterfacePlan, requester string) (netplanChangeView, error) {
	var zero netplanChangeView
	if !netplanChangesEnabled() || net.ParseIP(requester) == nil {
		return zero, errors.New("применение Netplan доступно после включения управления в службе Linux")
	}
	plan, err := p.preview()
	if err != nil {
		return zero, err
	}
	applyMu.Lock()
	defer applyMu.Unlock()
	unlock, err := beginNetworkChange()
	if err != nil {
		return zero, err
	}
	defer unlock()
	configUnlock, err := lockConfigWrite()
	if err != nil {
		return zero, err
	}
	defer configUnlock()
	if routesStarting.Load() {
		return zero, errRoutePending
	}
	if err = validNetplanRoles(p); err != nil {
		return zero, err
	}
	if !active("systemd-networkd.service") {
		return zero, errors.New("требуется действующий systemd-networkd")
	}
	return systemNetplan.startLocked(p, plan, requester)
}

func (b netplanBackend) startLocked(p InterfacePlan, plan []byte, requester string) (netplanChangeView, error) {
	var zero netplanChangeView
	plan = append([]byte(netplanOwnedHeader), plan...)
	j := netplanChange{Interface: p.Interface, Phase: "prepared", Requester: requester,
		Plan: plan, Expected: p.Address, NeedsRouter: p.Role == "wan"}
	var err error
	if j.OldIPv4, err = b.addresses(p.Interface); err != nil {
		return zero, err
	}
	if j.Boot, err = gatewayBootID(); err != nil {
		return zero, err
	}
	base, err := readNetplanSource(b.persistent(j))
	if err != nil {
		return zero, err
	}
	if base != nil && !bytes.HasPrefix(base, []byte(netplanOwnedHeader)) {
		return zero, errors.New("постоянный файл Netplan принадлежит другому владельцу")
	}
	if staged, err := readNetplanSource(b.trial(j)); err != nil || staged != nil {
		return zero, errors.Join(err, errors.New("имя временной конфигурации Netplan уже занято"))
	}
	if j.Source, err = b.preflight(p, plan); err != nil {
		return zero, err
	}
	if bytes.Equal(base, plan) {
		return zero, errors.New("эта конфигурация Netplan уже сохранена")
	}
	var secret [16]byte
	if _, err = rand.Read(secret[:]); err != nil {
		return zero, err
	}
	j.ID = hex.EncodeToString(secret[:])
	now := time.Now()
	j.Starts, j.Deadline = now.Unix(), now.Add(netplanWindow).Unix()
	if err = armNetplanRecovery(j); err != nil {
		return zero, err
	}
	if err = persistNetplanChange(j); err != nil {
		return zero, err
	}
	if digest, err := b.sourceDigest(""); err != nil || digest != j.Source {
		j.Reason = "исходные файлы изменились до применения"
		return zero, errors.Join(err, errors.New("иерархия Netplan изменилась во время предпроверки"), b.recover(j, j.Boot))
	}
	j.Phase = "applying"
	if err = persistNetplanChange(j); err != nil {
		return zero, err
	}
	if err = saveNetplanSource(b.trial(j), plan); err == nil {
		err = netplanRun(35*time.Second, "apply")
	}
	if err != nil {
		j.Reason = "ошибка применения"
		return zero, errors.Join(err, b.recover(j, j.Boot))
	}
	j.Phase = "trial"
	if j.NewIPv4, err = b.addresses(p.Interface); err != nil {
		j.Reason = "ошибка чтения IPv4 после применения"
		return zero, errors.Join(err, b.recover(j, j.Boot))
	}
	if err = persistNetplanChange(j); err != nil {
		return zero, err
	}
	return j.view(requester), nil
}

func settleNetplanChange(id, requester string, confirm bool) error {
	applyMu.Lock()
	defer applyMu.Unlock()
	unlock, err := lockRouteFiles()
	if err != nil {
		return err
	}
	defer unlock()
	j, err := readNetplanChange(netplanPendingFile)
	if err != nil {
		return err
	}
	if j.ID != id || j.Requester != requester || j.Phase != "trial" || requester == "" {
		return errors.New("изменение должен подтверждать или отменять инициатор пробы")
	}
	b := systemNetplan
	boot, err := gatewayBootID()
	if err != nil {
		return err
	}
	if !confirm || boot != j.Boot {
		j.Reason = "отменено администратором"
		return b.recover(j, boot)
	}
	if !netplanChangesEnabled() || time.Now().Unix() >= j.Deadline-3 {
		return errors.New("окно подтверждения Netplan истекло")
	}
	return b.confirmLocked(j)
}

func (b netplanBackend) confirmLocked(j netplanChange) error {
	staged, err := readNetplanSource(b.trial(j))
	if err != nil || !bytes.Equal(staged, j.Plan) {
		return errors.Join(err, errors.New("временная конфигурация Netplan изменилась"))
	}
	digest, err := b.sourceDigest(netplanFilename(j.Interface))
	if err != nil || digest != j.Source {
		return errors.Join(err, errors.New("исходная конфигурация Netplan изменилась"))
	}
	if j.NewIPv4, err = b.addresses(j.Interface); err != nil {
		return err
	}
	if len(j.NewIPv4) == 0 || j.Expected != "" && !containsAddress(j.NewIPv4, j.Expected) {
		return errors.New("интерфейс ещё не получил ожидаемый IPv4-адрес")
	}
	out, code := S.Run(5*time.Second, "", "networkctl", "--no-pager", "status", j.Interface)
	if code != 0 || !strings.Contains(out, "/"+filepath.Base(netplanNetworkFile(j.Interface))) {
		return errors.New("networkd ещё не применил ожидаемую конфигурацию интерфейса")
	}
	if j.NeedsRouter {
		out, code := S.Run(5*time.Second, "", "ip", "-4", "route", "show", "default", "dev", j.Interface)
		if code != 0 || !strings.HasPrefix(strings.TrimSpace(out), "default ") {
			return errors.New("на WAN ещё не появился маршрут по умолчанию")
		}
		target := cfg("vpn.probeUrl", "https://1.1.1.1")
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return errors.New("для подтверждения WAN нужен контрольный URL HTTPS")
		}
		if result := observeHTTPSPath(qualityTarget{ID: "direct", Iface: j.Interface}, target); result.HTTPStatus == 0 {
			return errors.New("WAN ещё не проходит контрольную проверку HTTPS")
		}
	}
	j.Phase = "committing"
	j.Reason = "подтверждено администратором"
	if err = persistNetplanChange(j); err != nil {
		return err
	}
	if err = saveNetplanSource(b.persistent(j), j.Plan); err != nil {
		return err
	}
	if err = b.removeTrial(j); err != nil {
		return err
	}
	return finishNetplanChange(j, "confirmed")
}

func containsAddress(values []string, expected string) bool {
	expect, _, err := net.ParseCIDR(expected)
	if err != nil {
		return false
	}
	for _, value := range values {
		ip, _, err := net.ParseCIDR(value)
		if err == nil && ip.Equal(expect) && value == expected {
			return true
		}
	}
	return false
}
