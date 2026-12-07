package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

type recoveryIsolatedTarget struct {
	Target RecoveryProbeTarget
	Parent string
}

func runIsolatedApplicationProbe(input io.Reader, output io.Writer) error {
	var job recoveryIsolatedTarget
	if err := json.NewDecoder(io.LimitReader(input, 8192)).Decode(&job); err != nil {
		return err
	}
	current, err := os.Readlink("/proc/self/ns/net")
	if err != nil || os.Geteuid() == 0 || !strings.HasPrefix(job.Parent, "net:[") || current == job.Parent {
		return errors.New("требуется непривилегированный процесс испытательной сети")
	}
	app := job.Target
	if app.Transport != "https" && app.Transport != "quic" || app.Address.Port() != 443 {
		return errors.New("испытание доступно для HTTPS и QUIC на порту 443")
	}
	target, err := (ApplicationPolicy{URL: app.URL, IPv4: app.Address.Addr().String(), Transport: app.Transport}).target()
	if err != nil || target.host != app.Host || target.addr != app.Address {
		return errors.New("испытательная цель не прошла проверку")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	return json.NewEncoder(output).Encode(measureApplicationQuality(ctx, target, dnsEgressBinding{}))
}
