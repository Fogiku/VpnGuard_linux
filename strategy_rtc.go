package main

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

//go:embed deploy/discord_rtc.py
var rtcWorker string

const rtcKey = "strategies.rtc"
const rtcSecret = "discord-rtc.private"
const rtcBaseline = "Discord RTC · без обработки"

type rtcSettings struct {
	Enabled, Required, Debug         bool
	Guild, Channel, Revision         string
	Timeout, Quick, Stability, Count int
}

func rtcConfig() rtcSettings {
	c := rtcSettings{Required: true, Timeout: 60, Quick: 12, Stability: 60, Count: 2}
	if raw := cfg(rtcKey, ""); raw != "" {
		if json.Unmarshal([]byte(raw), &c) != nil {
			return rtcSettings{Enabled: true, Required: true}
		}
	}
	return c
}
func (c rtcSettings) scope() string {
	if !c.Enabled {
		return ""
	}
	return "discord-v1/" + c.Revision
}
func (c rtcSettings) mandatory() bool { return c.Enabled && c.Required }
func (c rtcSettings) validate() error {
	for _, id := range []string{c.Guild, c.Channel} {
		n, err := strconv.ParseUint(id, 10, 64)
		if c.Enabled && (err != nil || n == 0 || strconv.FormatUint(n, 10) != id) {
			return errors.New("укажите числовые ID сервера и голосового канала")
		}
	}
	if c.Timeout < 15 || c.Timeout > 120 || c.Quick < 10 || c.Quick > 30 || c.Stability < c.Quick || c.Stability > 120 || c.Count < 1 || c.Count > 3 {
		return errors.New("проверьте диапазоны времени и число подтверждений")
	}
	return nil
}
func rtcActions() []Action {
	c := rtcConfig()
	fields := []Field{
		{Key: "enable", Type: "bool", Title: "Включить Discord RTC", Value: strconv.FormatBool(c.Enabled)},
		{Key: "token", Type: "password", Title: "Токен официального бота", Help: "Оставьте пустым, чтобы сохранить прежний токен. Используйте защищённое соединение с панелью."},
		{Key: "guild", Type: "text", Title: "ID сервера Discord", Value: c.Guild},
		{Key: "channel", Type: "text", Title: "ID выделенного голосового канала", Value: c.Channel},
		{Key: "require", Type: "bool", Title: "Требовать RTC для допуска в резерв", Value: strconv.FormatBool(c.Required)},
		{Key: "timeout", Type: "number", Title: "Подключение, с (15–120)", Value: strconv.Itoa(c.Timeout)},
		{Key: "quick", Type: "number", Title: "Быстрая проверка, с (10–30)", Value: strconv.Itoa(c.Quick)},
		{Key: "stability", Type: "number", Title: "Стабильность, с (от быстрой проверки до 120)", Value: strconv.Itoa(c.Stability)},
		{Key: "count", Type: "number", Title: "Независимые сессии (1–3)", Value: strconv.Itoa(c.Count)},
		{Key: "debug", Type: "bool", Title: "Подробный отчёт DNS и TLS", Value: strconv.FormatBool(c.Debug)}}
	actions := []Action{{ID: "rtc-save", Title: "Настроить Discord RTC", Confirm: "Нужен бот с правами просмотра и подключения к пустому голосовому каналу. После включения шлюз установит зависимости и проверит настройки в испытательной сети.", Args: fields}}
	if c.Enabled {
		actions = append(actions, Action{ID: "rtc-test", Title: "Проверить настройки"}, Action{ID: "rtc-stop", Title: "Остановить испытание"})
	}
	return append(actions, Action{ID: "rtc-delete", Title: "Удалить токен", Danger: true, Confirm: "Отключить проверку RTC и удалить токен с этого шлюза?"})
}

var botFormat = regexp.MustCompile(`^[a-zA-Z0-9._-]{24,256}$`)

func botPresent() bool {
	st, e := os.Lstat(filepath.Join(DataDir, rtcSecret))
	return e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0077 == 0 && st.Size() >= 24 && st.Size() <= 256
}

func readBot() string {
	if !botPresent() {
		return ""
	}
	path := filepath.Join(DataDir, rtcSecret)
	b, e := os.ReadFile(path)
	if e != nil || !botFormat.Match(b) {
		return ""
	}
	return string(b)
}

func (m *zapret2) configureRTC(id string, a map[string]string) (string, error) {
	c := rtcConfig()
	switch id {
	case "rtc-stop":
		m.controller.stop()
		return "Запрошена остановка испытания", nil
	case "rtc-test":
		if !c.Enabled {
			return "", errors.New("включите Discord RTC")
		}
		m.controller.checkRTC = true
		return "Проверка настроек добавлена в очередь", nil
	case "rtc-delete":
		if e := os.Remove(filepath.Join(DataDir, rtcSecret)); e != nil && !os.IsNotExist(e) {
			return "", e
		}
		c.Enabled = false
	case "rtc-save":
		c.Guild, c.Channel = strings.TrimSpace(a["guild"]), strings.TrimSpace(a["channel"])
		for key, dst := range map[string]*bool{"enable": &c.Enabled, "require": &c.Required, "debug": &c.Debug} {
			if a[key] != "true" && a[key] != "false" {
				return "", errNoField
			}
			*dst = a[key] == "true"
		}
		for key, dst := range map[string]*int{"timeout": &c.Timeout, "quick": &c.Quick, "stability": &c.Stability, "count": &c.Count} {
			n, e := strconv.Atoi(a[key])
			if e != nil {
				return "", errNoField
			}
			*dst = n
		}
		if e := c.validate(); e != nil {
			return "", e
		}
		if token := strings.TrimSpace(a["token"]); token != "" {
			if !botFormat.MatchString(token) {
				return "", errors.New("нужен токен бота без префикса Bot")
			}
			if err := saveFile(rtcSecret, []byte(token)); err != nil {
				return "", err
			}
		} else if c.Enabled && readBot() == "" {
			return "", errors.New("укажите токен бота")
		}
	default:
		return "", errNoField
	}
	m.controller.stop()
	c.Revision = rand.Text()
	raw, _ := json.Marshal(c)
	if err := setCfg(rtcKey, string(raw)); err != nil {
		return "", err
	}
	m.controller.checkRTC = c.Enabled
	m.poolNext = time.Time{}
	if c.Enabled {
		return "Настройки сохранены. Проверка поставлена в очередь", nil
	}
	return "Discord RTC отключён", nil
}

type rtcStep struct {
	Name, Status string
	MS           int
}
type rtcTransport struct {
	Host, IP, SNI, TLS string
	Answers            []string
	Family, Port       int
}
type rtcReport struct {
	Hypothesis                                                                                                                             string `json:",omitempty"`
	Unrelated, Malformed, Stale                                                                                                            int    `json:",omitempty"`
	LastDrop                                                                                                                               string `json:",omitempty"`
	Routed                                                                                                                                 bool   `json:",omitempty"`
	IdentifyAgeMS                                                                                                                          *int   `json:",omitempty"`
	Decision, Parent, Trial                                                                                                                string `json:",omitempty"`
	Epoch, WebRuns, Streak                                                                                                                 int
	Early                                                                                                                                  bool
	Cause, ObservedCode                                                                                                                    string
	LuaCalls                                                                                                                               int
	At                                                                                                                                     time.Time
	ID, Strategy, Name, Scope, Kind, Tools                                                                                                 string
	Status, Code, Failed, Host, IP, Mode, DAVE, Plugin, Queue, Profile, Audio, Stream, TLSFailure                                          string
	Port, Family, Protocol, Sent, Received, Bytes, Packets, Close, GatewayACK, VoiceACK, Reconnects, Retry, ConnectedMS, StableMS, TotalMS int
	Gateway, Voice                                                                                                                         rtcTransport
	Steps                                                                                                                                  []rtcStep
}

var rtcSteps = strings.Fields("bot_api gateway_dns gateway_tcp gateway_tls gateway_ws authorization gateway_ready permissions voice_state voice_server voice_dns voice_tcp voice_tls voice_ws voice_identify voice_ready udp_discovery select_protocol session_description dave rtc_connected stability disconnect cleanup")

func (r rtcReport) complete(duration int, baseline bool) bool {
	if r.Status != testPass || r.Code != "" || len(r.Steps) != len(rtcSteps) || r.Protocol != 8 || r.Plugin != "1" || r.StableMS < duration*1000 || r.VoiceACK < 1 || r.GatewayACK < 1 || r.Reconnects != 0 || r.Host == "" || r.IP == "" || r.Port < 1 || r.Port > 65535 || r.Received < 2 || r.Received != r.Sent || r.Bytes != 74 || r.DAVE != "v1 · SOLO_PENDING" || (r.Mode != "aead_aes256_gcm_rtpsize" && r.Mode != "aead_xchacha20_poly1305_rtpsize") || (!baseline && (r.Queue != "VERIFIED" || r.Packets < r.Sent)) {
		return false
	}
	for i, s := range r.Steps {
		if s.Name != rtcSteps[i] || s.Status != testPass {
			return false
		}
	}
	return true
}
func (r rtcReport) verdict() string {
	if r.Code == "UDP_DISCOVERY_TIMEOUT" || r.Code == "UDP_ICMP_ERROR" || r.Cause == "UDP_RECHECK_TIMEOUT" {
		if r.Sent <= 0 || r.Sent <= r.Received || (r.Kind != "baseline" && r.Queue != "VERIFIED") {
			return testUnclear
		}
	}
	if r.Queue == "NFQUEUE_NOT_MATCHED" || (r.Sent > 0 && r.Queue == "VERIFIED" && r.Packets < r.Sent) {
		return testUnclear
	}
	if r.Status == testPass && r.Code == "" {
		return testPass
	}
	if r.Status != testFail || r.TLSFailure == "certificate" {
		return testUnclear
	}
	switch r.Code {
	case "VOICE_TCP_TIMEOUT", "VOICE_TCP_RESET", "VOICE_TLS_FAILURE", "VOICE_WS_FAILURE", "VOICE_READY_TIMEOUT", "UDP_DISCOVERY_TIMEOUT", "UDP_ICMP_ERROR", "RTC_DISCONNECTED", "RTC_UNSTABLE", "GATEWAY_TIMEOUT", "GATEWAY_RESET", "GATEWAY_WS_FAILURE", "GATEWAY_TLS_FAILURE":
		return testFail
	}
	return testUnclear
}

// A plugin owns one short-lived process. The controller supplies the deadline,
// cancellation, namespace, strategy identity and the sole trial slot.
type strategyTestPlugin interface {
	validate() error
	run(context.Context, zStrategy, bool) rtcReport
}

func (c rtcSettings) run(ctx context.Context, p zStrategy, quick bool) rtcReport {
	r := rtcReport{Status: testError, Code: "TEST_ENVIRONMENT_ERROR"}
	parent, err := os.Readlink("/proc/self/ns/net")
	token := readBot()
	if token == "" || c.validate() != nil {
		r.Code = "BOT_CONFIG_ERROR"
		return r
	}
	if err != nil || Sim || ctx.Err() != nil || !c.Enabled || (p.Args != "" && !eligiblePoolArgs(p.Args)) {
		return r
	}
	// Only consecutive short bot sessions can require a residual IDENTIFY
	// interval. The worker holds the sole trial slot, never the UI lock.
	m := mod("zapret").(*zapret2)
	if delay := time.Until(m.rtcIdentifyAfter); delay > 0 {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return r
		case <-timer.C:
		}
	}
	duration := c.Stability
	if quick {
		duration = c.Quick
	}
	opts := map[string]any{"Token": token, "Guild": c.Guild, "Channel": c.Channel, "Timeout": c.Timeout, "Duration": duration}
	job := map[string]any{"rtc": opts, "rtcProbe": rtcWorker, "parent": parent, "args": strings.Fields(p.Args), "video": "jNQXAC9IVRw", "baselineCheck": p.Args == ""}
	if dir, e := os.MkdirTemp("/run", "vpnguard-rtc-"); e == nil {
		defer os.RemoveAll(dir)
		path := filepath.Join(dir, "progress")
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			return r
		}
		// A persistent namespace must finish its nft cleanup even on cancel.
		// Unlinking the progress file signals the already-open descriptor.
		stop := context.AfterFunc(ctx, func() { _ = os.Remove(path) })
		defer stop()
		m.mu.Lock()
		m.reserveProgressPath = path
		m.mu.Unlock()
		defer func() { m.mu.Lock(); m.reserveProgressPath = ""; m.mu.Unlock() }()
		job["progress"] = path
	}
	out := runIsolatedReserveJobContext(ctx, job, time.Duration(c.Timeout+duration+60)*time.Second)
	if out.RTC == nil || ctx.Err() != nil {
		return r
	}
	r = *out.RTC
	if r.IdentifyAgeMS != nil && *r.IdentifyAgeMS >= 0 && *r.IdentifyAgeMS < 5000 {
		m.rtcIdentifyAfter = time.Now().Add(time.Duration(5000-*r.IdentifyAgeMS) * time.Millisecond)
	}
	if r.Status == testPass && (!r.complete(duration, p.Args == "") || strings.Contains(p.Args, "--payload=discord_ip_discovery") && r.Profile != "discord_ip_discovery · fake") {
		r.Status, r.Code = testError, "INCOMPLETE_REPORT"
	}
	if !c.Debug {
		r.Gateway.Answers = nil
		r.Voice.Answers = nil
	}
	return r
}

func ensureRTC(ctx context.Context) bool {
	const python = "/opt/vpnguard-reserve/bin/python"
	const check = "import davey,websockets;assert davey.__version__=='0.2.1' and websockets.__version__=='15.0.1'"
	run := func(args ...string) bool {
		_, _, code := runSystemCommandContext(ctx, 2*time.Minute, "", python, args, true)
		return code == 0
	}
	return run("-I", "-c", check) || (run("-I", "-m", "pip", "install", "--disable-pip-version-check", "--only-binary=:all:", "--no-deps", "davey==0.2.1", "websockets==15.0.1") && run("-I", "-c", check))
}

func (c rtcSettings) qualify(ctx context.Context, p zStrategy, q *qualification, plugin strategyTestPlugin) {
	if !c.Enabled || q.result != testPass || plugin.validate() != nil {
		return
	}
	for i := len(q.rtc); i < c.Count; i++ {
		if ctx.Err() != nil {
			q.result = testUnclear
			return
		}
		r := c.session(ctx, p, plugin)
		q.rtc = append(q.rtc, r)
		if r.verdict() != testPass {
			break
		}
	}
}
func (c rtcSettings) admit(p zStrategy, q *qualification) {
	if !c.Enabled || q.result != testPass {
		return
	}
	q.rtcVerified = false
	seen := map[string]bool{}
	for _, r := range q.rtc {
		if r.verdict() != testPass {
			q.detail += " · RTC " + r.diagnosis()
			if c.mandatory() {
				q.result = r.verdict()
			}
			return
		}
		if r.validFor(c, p) && r.ID != "" {
			seen[r.ID] = true
		}
	}
	if c.validate() != nil || len(seen) != c.Count || len(q.rtc) != c.Count {
		if c.mandatory() {
			q.result = testUnclear
			q.detail += " · RTC не подтверждён"
		}
		return
	}
	q.rtcVerified = true
	q.detail += fmt.Sprintf(" · RTC ×%d", c.Count)
}
