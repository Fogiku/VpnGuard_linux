package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"net/netip"
	"os/exec"
	"syscall"
	"time"
	"vpnguard/internal/command"
)

//go:embed deploy/session_path.py
var sessionPathScript string

func measureSession(flow flowRow, scenario string) (any, error) {
	discord := scenario == discordVoice || scenario == discordStream
	if !discord && scenario != "voice" && scenario != "game" {
		return nil, errors.New("выберите сценарий проверки сеанса")
	}
	if Sim {
		return nil, errors.New("измерение доступно на шлюзе Linux")
	}
	if flow.ConntrackID == nil || flow.Protocol != "tcp" && flow.Protocol != "udp" {
		return nil, errors.New("нужен TCP/UDP-поток с ID conntrack")
	}
	for _, ip := range []string{flow.Source, flow.Destination} {
		a, err := netip.ParseAddr(ip)
		if err != nil || !a.Is4() {
			return nil, errors.New("нужны адреса IPv4")
		}
	}
	if !videoPathLock.TryLock() {
		return nil, errors.New("другая запись пути уже выполняется")
	}
	defer videoPathLock.Unlock()
	flowsMod.mu.Lock()
	found := false
	if time.Since(flowsMod.at) < time.Minute {
		for _, r := range flowsMod.rows {
			if r.ConntrackID != nil && dpiKey(r) == dpiKey(flow) {
				flow = r
				found = true
				break
			}
		}
	}
	flowsMod.mu.Unlock()
	if !found {
		return nil, errors.New("соединение исчезло из текущего снимка, выберите его снова")
	}
	var session discordSession
	var z *zapret2
	var mark uint32
	if discord {
		z = mod("zapret").(*zapret2)
		var err error
		session, err = z.mediaSnapshot(flow, scenario)
		if err != nil {
			return nil, err
		}
		for _, r := range flowsMod.pageSnapshot().resources {
			if r.Owner == "zapret" {
				mark = r.Mark
			}
		}
		if mark == 0 {
			return nil, errors.New("не удалось подтвердить метку маршрута zapret2")
		}
		if err := z.startMedia(&session); err != nil {
			return nil, err
		}
	}
	data, err := json.Marshal(struct {
		flowRow
		Mark uint32 `json:"zapretMark,omitempty"`
	}{flow, mark})
	if err != nil {
		return nil, err
	}
	parent, release := gatewayCommands.Bind(workers.Context())
	defer release()
	ctx, cancel := context.WithTimeout(parent, 80*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "python3", "-c", sessionPathScript)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 7 * time.Second
	cmd.Stdin = bytes.NewReader(data)
	out, err := command.Output(cmd, 16<<20, cancel, false)
	if err != nil || !json.Valid(out) {
		return nil, errors.New("не удалось завершить измерение nftables")
	}
	report := map[string]any{"scenario": scenario, "flow": flow, "measurement": json.RawMessage(out)}
	if discord {
		report["strategy"] = session.runtime.name
		report["ticket"], report["detail"] = z.finishMedia(session, flow, out)
	}
	return report, nil
}
