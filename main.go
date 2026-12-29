// VpnGuard для Linux (Ubuntu Server LTS). Запуск: vpnguard [--sim] [--listen адрес:порт] [--data папка] [--import папка].
// --sim — режим имитации: система не затрагивается, работает на любой ОС, включая Windows.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"vpnguard/internal/work"
)

var (
	errNoModule = errors.New("модуль не найден")
	errNoField  = errors.New("такой настройки у модуля нет")
	errNoSim    = errors.New("доступно только в режиме имитации")
)

func main() {
	sim := flag.Bool("sim", runtime.GOOS != "linux", "режим имитации: система не затрагивается")
	listen := flag.String("listen", "", "адрес веб-интерфейса (по умолчанию 127.0.0.1:8765, в имитации 127.0.0.1:8766)")
	data := flag.String("data", "", "папка данных (по умолчанию /var/lib/vpnguard, в имитации ./data-sim)")
	imp := flag.String("import", "", "перенести WG-Server из Windows-версии и выйти")
	writeWg := flag.Bool("write-wg-config", false, "вместе с --import записать /etc/wireguard; службы не запускать")
	version := flag.Bool("version", false, "показать версию и выйти")
	buildID := flag.Bool("build-id", false, "показать версию с каналом сборки и выйти")
	panelPassword := flag.Bool("panel-password", false, "показать пароль веб-панели в терминале администратора и выйти")
	networkCheck := flag.Bool("check-network-settings", false, "проверить сетевые настройки без запуска служб")
	ingressGuard := flag.Bool("ingress-guard", false, "загрузить ранний сетевой guard для доверенных входов LAN")
	netplanRollback := flag.String("netplan-rollback", "", "восстановить пробу Netplan из независимого таймера")
	reserveAddr := flag.String("reserve-target-check", "", "проверка целей из испытательной сети")
	scoreTargets := flag.Bool("reserve-score", false, "вернуть результаты проверки каждой цели")
	videoID := flag.String("reserve-video", "jNQXAC9IVRw", "контрольный ролик")
	videoHost := flag.String("reserve-cdn", "", "адрес ранее измеренного CDN")
	playerJS := flag.String("reserve-player", "", "ранее измеренный JS плеера")
	progressFD := flag.Int("reserve-progress-fd", -1, "дескриптор прогресса испытания")
	phase := flag.String("reserve-phase", "Кандидат", "этап испытания")
	appProbe := flag.Bool("reserve-application-probe", false, "измерение приложения в испытательной сети")
	extra := flag.Bool("reserve-diagnostics", false, "расширенная проверка протоколов")
	screen := flag.Bool("reserve-network-screen", false, "предварительная проверка сети в изолированном окружении")
	verifyCopy := flag.String("verify-copy", "", "проверить архив без извлечения, пароль из stdin")
	copyFile := flag.String("restore-copy", "", "извлечь защищённую копию настроек, пароль из stdin")
	copyDir := flag.String("restore-dir", "", "новый абсолютный путь для извлечения копии")
	flag.Parse()
	if *verifyCopy != "" || *copyFile != "" || *copyDir != "" {
		if *verifyCopy != "" {
			if *copyFile != "" || *copyDir != "" {
				fmt.Fprintln(os.Stderr, "укажите только --verify-copy")
				os.Exit(2)
			}
			if err := unpackCopy(*verifyCopy, "", os.Stdin); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Println("Целостность архива и версия подтверждены. Файлы не извлекались.")
			return
		}
		if *copyFile == "" || *copyDir == "" {
			fmt.Fprintln(os.Stderr, "укажите --restore-copy и --restore-dir")
			os.Exit(2)
		}
		if err := unpackCopy(*copyFile, *copyDir, os.Stdin); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println("Файлы проверены и извлечены. Службы не запускались.")
		return
	}
	if *screen {
		var plan screenPlan
		if runtime.GOOS != "linux" || json.NewDecoder(os.Stdin).Decode(&plan) != nil || json.NewEncoder(os.Stdout).Encode(probeStrategy(plan, *extra)) != nil {
			os.Exit(2)
		}
		return
	}
	if *appProbe {
		if runtime.GOOS != "linux" || runIsolatedApplicationProbe(os.Stdin, os.Stdout) != nil {
			os.Exit(2)
		}
		return
	}
	if *reserveAddr != "" {
		ip, err := netip.ParseAddr(*reserveAddr)
		var targets []string
		if err != nil || !ip.Is4() || json.NewDecoder(os.Stdin).Decode(&targets) != nil {
			os.Exit(2)
		}
		S = realSys{}
		if !validReserveVideo.MatchString(*videoID) || (*videoHost != "" && !videoRouteHost.MatchString(*videoHost)) || (*playerJS != "" && (!strings.HasPrefix(*playerJS, "https://www.youtube.com/s/player/") || strings.Contains(*playerJS, "..") || "https://www.youtube.com"+zPlayerJS.FindString(*playerJS) != *playerJS)) {
			os.Exit(2)
		}
		var report func(int, string)
		if *progressFD >= 3 {
			f := os.NewFile(uintptr(*progressFD), "progress")
			if f != nil {
				defer f.Close()
				report = func(done int, label string) {
					b, _ := json.Marshal(checkProgress{Label: *phase + " · " + label, Done: done, Total: len(targets)})
					if _, err := f.WriteAt(b, 0); err == nil {
						_ = f.Truncate(int64(len(b)))
					}
				}
			}
		}
		r := reserveTargetChecks(targets, ip.String(), *videoID, *videoHost, *playerJS, report)
		if *scoreTargets {
			json.NewEncoder(os.Stdout).Encode(r)
			return
		}
		if !r.Passed {
			fmt.Println("FAILED")
			os.Exit(1)
		}
		return
	}
	if *buildID {
		fmt.Println(BuildID)
		return
	}
	if *version {
		fmt.Println(Version)
		return
	}
	if *writeWg && (*imp == "" || *sim || runtime.GOOS != "linux") {
		fmt.Fprintln(os.Stderr, "--write-wg-config требует --import на Linux без --sim")
		os.Exit(2)
	}

	runGatewayCommand(gatewayOptions{
		sim: *sim, listen: *listen, data: *data, panelPassword: *panelPassword, netplanRollback: *netplanRollback,
		networkCheck: *networkCheck, ingressGuard: *ingressGuard, imp: *imp, writeWg: *writeWg,
	})
}

type gatewayOptions struct {
	sim, panelPassword, networkCheck, ingressGuard, writeWg bool
	listen, data, netplanRollback, imp                      string
}

// Keep the instance lease until all background work has drained.
func runGatewayCommand(opts gatewayOptions) {
	Sim = opts.sim
	if runtime.GOOS != "linux" && !Sim {
		fmt.Println("На этой системе доступен только режим имитации: запустите с --sim")
		os.Exit(2)
	}
	DataDir, S = "/var/lib/vpnguard", realSys{}
	addr := "127.0.0.1:8765"
	if Sim {
		DataDir, S, addr = "data-sim", newSim(), "127.0.0.1:8766"
	}
	if opts.data != "" {
		DataDir = opts.data
	}
	if opts.listen != "" {
		addr = opts.listen
	}
	if opts.panelPassword {
		if Sim || os.Geteuid() != 0 {
			fmt.Fprintln(os.Stderr, "пароль панели доступен администратору шлюза через sudo")
			os.Exit(1)
		}
		if err := loadCfg(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		password := cfg("web.token", "")
		if password == "" {
			fmt.Fprintln(os.Stderr, "пароль ещё не создан. Проверьте установку и запуск VpnGuard")
			os.Exit(1)
		}
		fmt.Println(password)
		return
	}
	if err := os.MkdirAll(DataDir, 0o700); err != nil {
		fmt.Println("не удалось создать папку данных:", err)
		os.Exit(1)
	}
	if opts.netplanRollback != "" {
		if Sim {
			os.Exit(2)
		}
		if err := runNetplanRecovery(opts.netplanRollback, false); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if !opts.networkCheck && !opts.ingressGuard {
		unlock, err := lockGatewayInstance()
		if err != nil {
			fmt.Fprintln(os.Stderr, "не удалось занять каталог данных; проверьте, не работает ли агент или импорт с этим каталогом:", err)
			os.Exit(1)
		}
		defer unlock()
	}
	if !Sim && !opts.networkCheck && !opts.ingressGuard && opts.imp == "" {
		if err := runNetplanRecovery("", true); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if err := loadCfg(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if opts.ingressGuard {
		zones, err := configuredIngress()
		if err == nil && len(zones) != 0 && !Sim {
			if out, code := S.Run(10*time.Second, ingressGuardRules(zones, activeWGInterface()), "nft", "-f", "-"); code != 0 {
				err = fmt.Errorf("ранний guard LAN: %s", strings.TrimSpace(out))
			}
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	if opts.networkCheck {
		if err := validateStartupNetwork(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Println("NETWORK_POLICY_OK")
		return
	}

	recoverGateway(opts, addr)
}

func recoverGateway(opts gatewayOptions, addr string) {
	var deferWGGuard bool
	if opts.imp == "" && !Sim && wgEnabled() {
		var err error
		deferWGGuard, err = prepareWGBootGuard(wgMod.iface(), installWGBootGuard)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if err := recoverWGOnStartup(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := recoverRoutesOnStartup(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := loadCfg(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if opts.imp != "" {
		r, err := importWindows(opts.imp, opts.writeWg)
		if err != nil {
			fmt.Println("импорт не выполнен:", err)
			os.Exit(1)
		}
		fmt.Print(r)
		return
	}

	initializeGateway()
	runGatewayServices(addr, deferWGGuard)
}

func initializeGateway() {
	exits, err := configuredTunnelExits(cfg("vpn.extraWireGuard", ""), cfg("vpn.olcRTC", ""), cfg("vpn.externalTUN", ""), extraTransportSettings()...)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	for _, exit := range exits {
		Register(exit)
	}
	zones, err := configuredIngress()
	if err == nil && len(zones) != 0 {
		err = validateIngressRoles(zones, egressProviders())
		if err == nil && !Sim {
			err = checkIngressGuard(zones)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if err := readRoutes(true); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	loadAIHistory()
	loadEgressExperience()
	loadApplicationEvidence()
	loadRecoveryExperience()
	if err := freezeModules(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	initTelemetry()
	Log("INFO", "VpnGuard %s запущен (имитация: %v, данные: %s)", Version, Sim, DataDir)
	if Sim && wgEnabled() {
		seedSim()
	}
	routesStarting.Store(true)
	routeSimulationRunning = Sim
	if !Sim && !cfgBool("modules.olc", false) {
		if err := stopOlcServices(); err != nil {
			Log("ERROR", "Остановка отключённого модуля: %v", err)
		}
	}
}

func runGatewayServices(addr string, deferWGGuard bool) {
	ctx, cancel := signal.NotifyContext(workers.Context(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	var modulePollsDone <-chan struct{}
	// Requires refers to registration/start order, not probe success. The
	// first full round of module polls still gates kernel policy publication.
	plan := []work.Service{
		{ID: "dns", Start: initDNS},
		{ID: "routes", Requires: []string{"dns"}, Start: startRoutes},
		{ID: "geo", Requires: []string{"routes"}, Start: func() { startGeoEvidence(ctx) }},
		{ID: "applications", Requires: []string{"routes", "geo"}, Start: func() {
			recoverZapretApplicationProbe()
			startRecoveryApplicationSearch(ctx)
			startApplicationEvidence(ctx)
		}},
		{ID: "modules", Requires: []string{"routes", "applications"}, Start: func() { modulePollsDone = startModules(ctx) }},
		{ID: "egress", Requires: []string{"modules"}, Start: func() {
			startEgressStandby(ctx)
			startEgressRecovery(ctx)
			if deferWGGuard {
				workers.Go(func() { finishDeferredWGBootGuard(ctx, wgMod.iface()) })
			}
		}},
		{ID: "diagnostics", Requires: []string{"modules"}, Start: startDiag},
	}
	routeAgentRunning = true
	if err := work.Start(plan); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if Sim {
		fmt.Printf("VpnGuard %s — режим имитации. Откройте в браузере: http://%s/\n", Version, addr)
	}
	closeWeb, serveErr := serveGateway(ctx, addr)
	// A failed HTTP/TLS listener must drain the same workers as SIGTERM.
	cancel()
	workers.Stop()
	deadline, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	drain := func() {
		for _, m := range Mods {
			if owner, ok := m.(probeDrainer); ok {
				owner.drainProbe()
			}
		}
	}
	flush := func() error {
		for _, m := range Mods {
			if owner, ok := m.(listenerOwner); ok {
				owner.closeListeners()
			}
		}
		workers.Wait()
		return errors.Join(checkpointEgress(0), telemetry.flush(time.Now().Unix()))
	}
	err := shutdownGateway(deadline, closeWeb, drain, flush, modulePollsDone)
	// Even if graceful draining timed out, cancel and reap local helpers.
	// The independent systemd update and rollback units are not child jobs.
	reap, finish := context.WithTimeout(context.Background(), 10*time.Second)
	defer finish()
	if err = errors.Join(serveErr, err, gatewayCommands.Close(reap)); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Called by the standalone preflight process before any listeners start.
func validateStartupNetwork() error {
	if _, err := parseLocalNetworks(cfg("net.localNetworks", "")); err != nil {
		return err
	}
	if value := cfg(strictQueueKey, "false"); value != "true" && value != "false" {
		return errors.New("zapret.strictQueue: нужно true или false")
	}
	if pin := cfg("net.pinFlows", "false"); pin != "true" && pin != "false" {
		return errors.New("net.pinFlows: нужно true или false")
	}
	settings, err := readDNSClientSettings(nil)
	if err != nil {
		return err
	}
	if _, err = settings.plans(Sim); err != nil {
		return err
	}
	exits, err := configuredTunnelExits(cfg("vpn.extraWireGuard", ""), cfg("vpn.olcRTC", ""), cfg("vpn.externalTUN", ""), extraTransportSettings()...)
	if err != nil {
		return err
	}
	for _, exit := range exits {
		Register(exit)
	}
	if err = loadRoutes(); err != nil {
		return err
	}
	if err = validateDNSBinding(cfg("dns.egress", ""), cfg("dns.upstream", "127.0.0.53:53")); err != nil {
		return err
	}
	if familyEnabled("wg-client") {
		if _, err = parseColdWireGuard(cfg(coldWireGuardKey, ""), cfg("vpn.extraWireGuard", "")); err != nil {
			return err
		}
	}
	zones, err := configuredIngress()
	if err != nil {
		return err
	}
	if len(zones) != 0 {
		if err = validateIngressRoles(zones, egressProviders()); err != nil {
			return err
		}
	}
	if _, err = decodeSecureDNS(cfg("dns.secureResolvers", "")); err != nil {
		return err
	}
	if wgEnabled() {
		return validateWGExportDNS(cfg("wg.dns", "1.1.1.1"))
	}
	return nil
}

func serveGateway(ctx context.Context, addr string) (func(context.Context) error, error) {
	noop := func(context.Context) error { return nil }
	httpsAddr, cert, key := os.Getenv("VPNGUARD_HTTPS_LISTEN"), os.Getenv("VPNGUARD_TLS_CERT"), os.Getenv("VPNGUARD_TLS_KEY")
	if (httpsAddr != "" || cert != "" || key != "") && (httpsAddr == "" || cert == "" || key == "") {
		return noop, errors.New("для HTTPS укажите адрес, сертификат и ключ")
	}
	if webToken() == "" {
		return noop, errors.New("не удалось инициализировать токен веб-панели")
	}
	handler := webHandler(addr)
	serverContext := func(net.Listener) context.Context { return ctx }
	srv := &http.Server{Addr: addr, Handler: handler, BaseContext: serverContext, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second}
	var servers sync.WaitGroup
	webDone := make(chan error, 2)
	var secure *http.Server
	if httpsAddr != "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil || !net.ParseIP(host).IsLoopback() {
			return noop, errors.New("при включении HTTPS задайте --listen на loopback для локальных инструментов")
		}
		secure = &http.Server{Addr: httpsAddr, Handler: handler, BaseContext: serverContext, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, IdleTimeout: 90 * time.Second, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
		servers.Go(func() { webDone <- secure.ListenAndServeTLS(cert, key) })
	}
	servers.Go(func() { webDone <- srv.ListenAndServe() })
	closeWeb := func(ctx context.Context) error {
		err := srv.Shutdown(ctx)
		if secure != nil {
			err = errors.Join(err, secure.Shutdown(ctx))
		}
		servers.Wait()
		return err
	}
	select {
	case <-ctx.Done():
		return closeWeb, nil
	case err := <-webDone:
		return closeWeb, fmt.Errorf("веб-сервер остановлен: %w", err)
	}
}

func shutdownGateway(ctx context.Context, stopWeb func(context.Context) error, drain func(), flush func() error, modulePollsDone <-chan struct{}) error {
	done := make(chan error, 2)
	go func() { done <- stopWeb(ctx) }()
	go func() { drain(); done <- nil }()

	var result error
	for i := 0; i < cap(done); i++ {
		select {
		case err := <-done:
			result = errors.Join(result, err)
		case <-ctx.Done():
			return errors.Join(result, ctx.Err())
		}
	}
	select {
	case <-modulePollsDone:
		go func() { done <- flush() }()
		select {
		case err := <-done:
			return errors.Join(result, err)
		case <-ctx.Done():
			return errors.Join(result, ctx.Err())
		}
	case <-ctx.Done():
		return errors.Join(result, ctx.Err())
	}
}

// seedSim наполняет имитацию примером: шесть клиентов и три профиля.
func seedSim() {
	if err := wgMod.ensure(); err != nil {
		Log("ERROR", "WG-Server: %v", err)
		return
	}
	if len(wgMod.d.Clients) > 0 {
		return
	}
	for _, n := range []string{"Телефон", "Ноутбук", "Планшет", "Телевизор", "Приставка", "Рабочий ноутбук"} {
		_, _ = wgMod.add(n)
	}
	sub := wgMod.subnet()
	rt.Profiles = append(rt.Profiles,
		Profile{ID: "p2", Name: "Телевизоры", Rules: []Rule{{ID: "r1", Title: "YouTube и Discord", Preset: "yt", Exit: "zapret"}, {ID: "r2", Title: "Всё остальное", Exit: "direct", Last: true}}},
		Profile{ID: "p3", Name: "Работа", Rules: []Rule{{ID: "r1", Title: "Всё остальное", Exit: "awg", Last: true}}})
	rt.Profiles[0].Rules = []Rule{{ID: "r1", Title: "YouTube и Discord", Preset: "yt", Exit: "zapret"},
		{ID: "r3", Title: "Банки и госуслуги", Preset: "bank", Exit: "direct"}, {ID: "r2", Title: "Всё остальное", Exit: "meduza", Last: true}}
	rt.Clients = map[string]string{sub + ".5": "p2", sub + ".6": "p2", sub + ".7": "p3"}
	saveJSON("routes.json", rt)
	setCfg("wg.endpoint", "vpn.example.org")
}
