package main

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const discordStrictKey = "zapret.requireDiscordMedia"
const discordMediaTTL = 24 * time.Hour
const discordVoice = "discord-voice"
const discordStream = "discord-stream"
const discordNoReserve = "Нет другой стратегии, прошедшей все проверки резерва, включая голос и стрим Discord. Сохранена текущая стратегия."
const discordMissing = "Нет кандидатов с подтверждёнными голосом и стримом Discord. В «Поиске стратегий» проверьте кандидатов без входа, выберите профиль вручную и подтвердите оба сеанса в «Потоках и приложениях»."

// Persist only the scope hashes and operator-confirmed outcomes. A Gateway
// Hello, browser playback or imported report never creates a media proof.
type discordMediaProof struct {
	Revision, Client string
	Voice, Stream    time.Time
}

func strictDiscord() bool { return cfg(discordStrictKey, "true") != "false" }

// Scoped profiles have their own arguments and cannot inherit the base
// strategy's Discord measurements. Keep those comparisons in the lab.
func discordScopeBlocked(target RecoveryProbeTarget) bool {
	if !strictDiscord() {
		return false
	}
	host := dnsName(target.Host)
	return builtinFlowRules.service(host) == "Discord" || strings.EqualFold(currentCatalog().custom.service(host), "Discord")
}

func (m *zapret2) mediaNetwork() string {
	return serviceHash(m.armFile(), cfg("zapret.hosts", ""), cfg("zapret.exclude", ""), cfg(strictQueueKey, "false"), cfg("zapret.limitWgMSS", "false"), cfg("net.pinFlows", "false"))
}
func (s zStrategy) mediaRevision(network string) string {
	return serviceHash("discord-media-v1", network, s.Name, s.Args)
}
func recentMedia(at, now time.Time) bool {
	return !at.IsZero() && !at.After(now) && now.Sub(at) < discordMediaTTL
}
func (s zStrategy) mediaChecks(network string, now time.Time) (bool, bool) {
	p := s.Discord
	if p == nil || p.Client == "" || p.Revision != s.mediaRevision(network) {
		return false, false
	}
	return recentMedia(p.Voice, now), recentMedia(p.Stream, now)
}
func (s zStrategy) mediaAllowed(network string, now time.Time) bool {
	if !strictDiscord() {
		return true
	}
	voice, stream := s.mediaChecks(network, now)
	return voice && stream
}
func (s zStrategy) mediaSummary(network string, now time.Time) string {
	voice, stream := s.mediaChecks(network, now)
	label := func(ok bool, voice bool) string {
		if !ok {
			return "нет подтверждения"
		}
		at := s.Discord.Stream
		if voice {
			at = s.Discord.Voice
		}
		return "до " + at.Add(discordMediaTTL).UTC().Format("02.01 15:04 UTC")
	}
	return "Discord RTC · " + label(voice, true) + "   /   Стрим · " + label(stream, false)
}

// A ticket is issued only from a server-side observation. Only one can be
// outstanding. A second measurement supersedes the first, even on failure.
type discordRuntime struct {
	name, revision, queue, wan string
	started                    time.Time
}
type discordSession struct {
	runtime                             discordRuntime
	serial                              uint64
	generation, client, scenario, token string
	measured                            time.Time
}

func (m *zapret2) mediaRuntimeLocked() (discordRuntime, error) {
	i := m.index(m.running)
	if i < 0 || !cfgBool("zapret.enabled", true) || !active(zUnit) || m.stopping.Load() || m.mediaStarted.IsZero() {
		return discordRuntime{}, errors.New("выберите и запустите стратегию zapret2 перед подключением к Discord")
	}
	if len(m.appProfiles) > 0 || m.scopedRuntimeArgs != "" || m.installedArgs != m.strat[i].Args {
		return discordRuntime{}, errors.New("для проверки базовой стратегии дождитесь завершения временных профилей приложений")
	}
	args, err := S.ReadFile(zArgs)
	q := zapretQueueOwner()
	wan := wanIface()
	if err != nil || strings.TrimSpace(args) != strings.TrimSpace(m.installedArgs) || q == "" || wan == "" || m.nfqDiagnosticPressure(time.Now()) {
		return discordRuntime{}, errors.New("не удалось подтвердить действующую стратегию, WAN и состояние очереди zapret2")
	}
	return discordRuntime{m.running, m.strat[i].mediaRevision(m.mediaNetwork()), q, wan, m.mediaStarted}, nil
}

func (m *zapret2) mediaSnapshot(flow flowRow, scenario string) (discordSession, error) {
	if flow.Protocol != "udp" || flow.Zone != 0 || flow.ConntrackID == nil || flow.GatewayProcess != "" || flow.DestinationPort == 53 {
		return discordSession{}, errors.New("выберите клиентское UDP-соединение Discord с ID в нулевой зоне")
	}
	dst, err := netip.ParseAddr(flow.Destination)
	if err != nil || !safeApplicationIPv4(dst) {
		return discordSession{}, errors.New("нужен внешний адрес медиасервера")
	}
	m.tk.Lock()
	runtime, err := m.mediaRuntimeLocked()
	m.tk.Unlock()
	if err != nil {
		return discordSession{}, err
	}
	view := flowsMod.pageSnapshot()
	boundary, ready := view.events.waitBoundary(workers.Context(), view.at, "")
	if !ready || view.truncated || boundary.At.Before(view.at) || time.Since(view.at) > time.Minute {
		return discordSession{}, errors.New("нужен свежий полный снимок и наблюдение жизненного цикла соединений")
	}
	var generation string
	for _, life := range boundary.Frame.Rows {
		if life.Row.ConntrackID == nil || dpiKey(life.Row) != dpiKey(flow) {
			continue
		}
		if generation != "" || life.Generation == "" || life.ObservedNewAt <= float64(runtime.started.UnixNano())/1e9 {
			return discordSession{}, errors.New("переподключитесь к Discord после запуска стратегии и выберите новое соединение")
		}
		generation = boundary.Frame.Epoch + "/" + life.Generation
	}
	if generation == "" {
		return discordSession{}, errors.New("поколение соединения не подтверждено")
	}
	rtMu.Lock()
	model := rt
	rtMu.Unlock()
	zones, _ := configuredIngress()
	owner := dpiSourceOwners(model, zones, wgMod.Clients(), time.Now())[flow.Source]
	if owner == "" {
		return discordSession{}, errors.New("для подтверждения нужен известный клиент LAN или WireGuard")
	}
	if o, ok := view.snapshotLabels()[dpiKey(flow)]; ok {
		if label := dpiServiceName(o.Flow.Application); label != "" && label != "Discord" || o.handshakeApp != "" && o.handshakeApp != "Discord" {
			return discordSession{}, errors.New("метка потока указывает на другое приложение")
		}
	}
	client := serviceHash(flow.Source, owner, lanProfile(model, zones, flow.Source))
	return discordSession{runtime: runtime, generation: generation, client: client, scenario: scenario}, nil
}

type mediaMeasurement struct {
	Samples []struct {
		ZapretPackets int64 `json:"zapretPackets"`
		Paths         []struct {
			Interface, Direction string
			Packets, Bytes       int64
		}
	}
}

// This is route and continuity evidence. It does not claim that a particular
// UDP packet was modified or that the client decoded media.
func mediaQuality(raw []byte, wan, scenario string) error {
	var report mediaMeasurement
	if json.Unmarshal(raw, &report) != nil || len(report.Samples) != 6 || wan == "" {
		return errors.New("нужны шесть интервалов измерения по пять секунд")
	}
	sending, receiving := true, true
	for i, s := range report.Samples {
		var tx, rx, out, in int64
		for _, p := range s.Paths {
			if p.Interface != wan || p.Packets <= 0 || p.Bytes <= 0 {
				return fmt.Errorf("интервал %d · трафик не подтверждён на WAN %s. Проверьте выход в «Разборе»", i+1, wan)
			}
			switch p.Direction {
			case "original":
				tx += p.Packets
				out += p.Bytes
			case "reply":
				rx += p.Packets
				in += p.Bytes
			default:
				return errors.New("неизвестное направление обмена")
			}
		}
		if tx > 0 && tx != s.ZapretPackets {
			return fmt.Errorf("интервал %d · поток идёт другим выходом или меняет маршрут. Проверьте правило в «Разборе»", i+1)
		}
		if tx < 5 || rx < 5 {
			return fmt.Errorf("интервал %d · недостаточно двустороннего обмена", i+1)
		}
		sending = sending && out >= 64*1024
		receiving = receiving && in >= 64*1024
	}
	if scenario == discordStream && !sending && !receiving {
		return errors.New("объём стрима ниже 64 КиБ за пять секунд в одном направлении хотя бы в одном интервале")
	}
	return nil
}

func (m *zapret2) saveMediaLocked(i int, p *discordMediaProof) error {
	next := slices.Clone(m.strat)
	next[i].Discord = p
	if err := saveJSON("zapret2.json", next); err != nil {
		return err
	}
	m.strat = next
	m.mediaSerial++
	if m.compareStatus == discordMissing || m.compareStatus == discordNoReserve {
		m.compareStatus = ""
	}
	m.mediaPending = discordSession{}
	m.retryAt = time.Time{}
	m.compareNext = time.Time{}
	return nil
}

func (m *zapret2) mediaFeedback(token, belongs, first, second string) (string, error) {
	m.tk.Lock()
	defer m.tk.Unlock()
	ticket := m.mediaPending
	now := time.Now()
	if token == "" || token != ticket.token || ticket.measured.After(now) || now.Sub(ticket.measured) >= 2*time.Minute {
		return "", errors.New("результат устарел, повторите проверку")
	}
	runtime, err := m.mediaRuntimeLocked()
	if err != nil || runtime != ticket.runtime {
		return "", errors.New("условия изменились, повторите проверку")
	}
	if belongs != "yes" || (first != "yes" && first != "no") || (second != "yes" && second != "no") {
		return "", errors.New("подтвердите принадлежность потока Discord и заполните оба результата")
	}
	i := m.index(runtime.name)
	proof := m.strat[i].Discord
	p := discordMediaProof{Revision: runtime.revision, Client: ticket.client}
	if proof != nil && proof.Revision == p.Revision && proof.Client == p.Client {
		p = *proof
	}
	outcome := &p.Voice
	if ticket.scenario == discordStream {
		outcome = &p.Stream
	}
	if first == "yes" && second == "yes" {
		*outcome = ticket.measured
	} else {
		*outcome = time.Time{}
	}
	if err = m.saveMediaLocked(i, &p); err != nil {
		return "", err
	}
	// Keep feedback separate from the proof. Only record an explicit answer
	// to a valid measurement. No client, flow ID or ticket goes into the log.
	network := m.mediaNetwork()
	stage := "dc_voice"
	if ticket.scenario == discordStream {
		stage = "dc_stream"
	}
	entry := searchObservation{At: now.UTC(), Method: strategySteps(m.strat[i].Args), Source: stage, Checks: map[string]string{}, Verdict: "client", Reason: "Результат реального сеанса по ответу пользователя"}
	entry.mark(stage, !outcome.IsZero())
	entry.classify()
	if err := rememberSearch(network, entry, ""); err != nil {
		Log("WARN", "Проверка Discord: %v", err)
	}
	return runtime.name + " · " + m.strat[i].mediaSummary(network, now), nil
}

func (m *zapret2) finishMedia(start discordSession, flow flowRow, raw []byte) (string, string) {
	end, err := m.mediaSnapshot(flow, start.scenario)
	if err != nil {
		return "", err.Error()
	}
	end.serial = start.serial
	if end != start {
		return "", "Изменились стратегия, клиент, сеть или поколение соединения. Повторите проверку."
	}
	if err := mediaQuality(raw, start.runtime.wan, start.scenario); err != nil {
		return "", err.Error()
	}
	m.tk.Lock()
	defer m.tk.Unlock()
	if start.serial != m.mediaSerial {
		return "", "Результат отозван во время измерения"
	}
	start.measured = time.Now()
	start.token = rand.Text()
	m.mediaPending = start
	return start.token, "Шесть интервалов с обменом в обе стороны через zapret2. Подтвердите результат на устройстве в течение двух минут."
}

// A retest withdraws the previous result before sampling. An interrupted or
// one-way session cannot leave an older success in the selection pool.
func (m *zapret2) startMedia(session *discordSession) error {
	m.tk.Lock()
	defer m.tk.Unlock()
	current, err := m.mediaRuntimeLocked()
	if err != nil || current != session.runtime {
		return errors.New("действующая стратегия изменилась")
	}
	m.mediaPending = discordSession{}
	i := m.index(current.name)
	if p := m.strat[i].Discord; p != nil {
		next := *p
		if session.scenario == discordVoice {
			next.Voice = time.Time{}
		} else {
			next.Stream = time.Time{}
		}
		if err := m.saveMediaLocked(i, &next); err != nil {
			return err
		}
	}
	session.serial = m.mediaSerial
	return nil
}
