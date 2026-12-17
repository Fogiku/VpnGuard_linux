# Протокол исходной версии 1.9.173

[Обзор этапа 00](README.md) · [Проверки на оборудовании](FIELD.md)

## Зафиксированные версии

Ветки и теги сверены 17 декабря 2026 года. Контрольные суммы ниже относятся к опубликованным файлам.

| Объект | Git commit или SHA-256 |
| --- | --- |
| `origin/main` и `v1.9.173` | `3dc738fd59c5a6bbf48f20e286f8ed67b0329ddf` |
| `origin/releases` и `bin-v1.9.173` | `0a2418c762b5e2c3911a38d5c44a615025f9aafb` |
| `vpnguard-linux-amd64` | `9c6881b33ef58b348c76b2e86de41f9339c89089353dfdb3933871529b8ab07d` |
| `vpnguard-linux-arm64` | `d8dbd6c7c0b6db08894f0ac5ac32d65e92281dbefa6c185ab3789cf0f007d60d` |
| `source.zip`, 502 файла | `e65b225572098f9a82d291efe40dbf891574ed2a4115bcdc0919b9ad944ee63b` |
| `release.zip`, 3 файла | `7197635f270de54681de508e2c64f4499b5afd24c5b582337f0d96ca934affd2` |

Архивы получены через `git archive --format=zip` по соответствующим тегам. Проверены CRC, список имён и Git blob каждого файла через `git ls-tree -r`. Поле `source` в манифесте совпало с коммитом исходников. Сверены SHA-256 двух бинарников, двух помощников восстановления и десяти файлов установки. `go version -m` показал у обеих архитектур Go 1.26.12, тот же `vcs.revision` и `vcs.modified=false`. Эти проверки не подтверждают внешнюю подпись издателя или состояние установленной машины.

**Сборка воспроизведена побайтно.** В отдельном чистом клоне тега `v1.9.173` с официальным Go 1.26.12 для Linux/amd64 выполнена команда `GOFLAGS='' GOTOOLCHAIN=local python3 deploy/build_release.py "$R/rebuilt"`, код 0. Оба файла и `manifest.json` по отдельности сравнены с содержимым тега `bin-v1.9.173` командой `cmp`, все три кода 0. ARM64 проверен сборкой и сравнением, без запуска на процессоре ARM.

## Сборка и автоматические проверки

Среда — Linux 6.18.64, amd64, Intel Xeon Platinum 8573C, Go 1.26.11, `GOMAXPROCS=4`, `GOFLAGS=-buildvcs=false`, Node 24.22.1, Python 3.12.14, Chromium 156.0.8078.79. `R` обозначает временный каталог вне исходников. Прогоны выполнены на чистом исходном теге до правок документации.

| Команда | Код | Результат |
| --- | --- | --- |
| `go build -mod=readonly -o "$R/vpnguard" .` | 0 | Локальная сборка для проверок |
| `go mod verify` | 0 | Модули проверены |
| `go list -json ./...` | 0 | 204 рабочих файла и 163 тестовых по текущим ограничениям сборки |
| `go vet ./...` | 0 | Без замечаний |
| `go test -json -count=1 ./...` | 0 | 440 прошли, 35 пропущены, 0 упали. Учтены только верхнеуровневые тесты. [Список пропусков](skipped.csv) относится к этому запуску |
| `go test -race -count=1 ./...` | 0 | В запущенных сценариях гонки не обнаружены |
| `node --test frontend-tests/*.test.mjs` | 0 | 7 прошли |
| `python3 -m unittest discover -s deploy -v` | 0 | 118 прошли, 13 пропущены |
| `python3 deploy/replay_panel_navigation.py "$R/vpnguard" --chromium /usr/bin/chromium` | 0 | Симулятор, навигация по 35 страницам |
| `go test -c -o "$R/lab/multi.test" .` | 0 | Исполняемый файл для изолированной ВМ |

Микроизмерения проведены командой ниже, код 0. Приведена медиана `ns/op` из трёх прогонов по 100 итераций в пересчёте на миллисекунды. Возможна фоновая нагрузка облачной машины.

```sh
go test -run '^$' -bench '^Benchmark(PageState|PredictFullModel)$' -benchtime=100x -count=3 -benchmem . ./internal/flowml
```

| Операция | мс на вызов |
| --- | ---: |
| PageState/home | 0,276 |
| PageState/wg | 0,337 |
| PageState/legacy | 3,221 |
| PredictFullModel | 3,378 |

## Сетевые проверки

QEMU TCG с двумя vCPU, 1000 МиБ, `-nic none`, Linux `6.12.107+deb13-cloud-amd64`, systemd 257.13, ndpiReader 4.2.0. Сеть создана внутри гостевой ОС. Использованы тестовые интерфейсы, пространства имён, WireGuard, nftables и conntrack. Выходы в сценариях с несколькими провайдерами имитируются внутри стенда.

Скомпилированный тест установлен в госте как `/work/testbin`. Внутри ВМ каждый случай запускался в отдельном пространстве имён. Для пассивного DPI дополнительно поднят loopback. Нужны инструменты Linux, службы systemd и файлы тестовой среды, включая `testdata/legacy-routes-pending.json` из тега.

```sh
export VPNGUARD_NETNS_TEST=1 VPNGUARD_TEST_WG_PATH=1 VPNGUARD_TEST_PASSIVE_DPI=1
unshare --net ./testbin -test.timeout 90s -test.run "^$name$" -test.v
# Для TestPassiveDPIWireGuardSample
unshare --net sh -c 'ip link set lo up && exec ./testbin -test.timeout 90s -test.run "^TestPassiveDPIWireGuardSample$" -test.v'
```

В финальном запуске **16 из 16** сценариев прошли. У каждого отдельно проверены код 0 и строка PASS. Они входят в число 35 пропусков обычного запуска. Для остальных 19 здесь не заявлен отдельный успешный прогон.

| Тест | Код |
| --- | ---: |
| `TestLegacyRouteStartupRecoveryIsolatedKernel` | 0 |
| `TestPassiveDPIWireGuardSample` | 0 |
| `TestWGBootGuardIsolatedKernel` | 0 |
| `TestPolicyLANIngressIsolatedKernel` | 0 |
| `TestRouteJournalIndependentRecoveryIsolatedKernel` | 0 |
| `TestLANWGMultiExitKernel` | 0 |
| `TestTcpFlowPinningIsolatedKernel` | 0 |
| `TestLANWGParityIsolatedKernel` | 0 |
| `TestClientDefaultIsolatedKernel` | 0 |
| `TestDNSCoverageIsolatedKernel` | 0 |
| `TestFlowPinningIsolatedKernel` | 0 |
| `TestAuditScopedDNSIsolatedKernel` | 0 |
| `TestDNSTTLRefreshIsolatedKernel` | 0 |
| `TestRouteSnapshotIsolatedKernel` | 0 |
| `TestVPNAssignmentIsolatedKernel` | 0 |
| `TestAdditionalVPNRecoveryIsolatedKernel` | 0 |

В частности, проверены одинаковые правила LAN и WG с разными выходами, ограничения входа, DNS, привязка потоков и восстановление правил. В `route_crash_test.go` дочерний процесс аварийно завершается с кодом 79. Независимый таймер systemd запускает восстановление. Тест проверяет маршруты, сохранность стороннего правила, nftables, настройки, побайтовое совпадение `routes.json` и запись о восстановлении. Это проверка узкого сценария, полная репетиция восстановления машины ещё предстоит.

В черновых прогонах обнаружены ограничения стенда. В первом образе отсутствовал `systemd-run`. При расширении набора понадобились `ping` и файл старого журнала. В образе с systemd скопированные библиотеки читались только root, а `deploy/passive_dpi.py` сбрасывает права до UID 65534. В результате выборка сообщала о неподдерживаемой версии даже при наличии 4.2.0. После исправления доступа к библиотекам внутри образа повторная выборка распознала DNS и привязала поток. Код продукта и тестовые ожидания не менялись.

**Наблюдение для ветки 1.9.** В `deploy/passive_dpi.py:203–206` отсутствие ожидаемой строки в stdout приводит к коду `version`. Стоит различать ошибку запуска или доступа после снижения привилегий и несовместимость версии. Воспроизведено на специально ограниченном стенде. На пользовательском шлюзе причина не подтверждена.

Автоматический прогон в облаке не покрывает весь CI, реальные VPN-провайдеры, физические интерфейсы, нагрузку N200, восстановление машины и переключение на Core. Новый Core в этом этапе не собирался. Сравнения на регрессию с ним пока нет.

## Идентификация исходных материалов

| Материал | SHA-256 |
| --- | --- |
| `VpnGuard_Core_TZ_v2.0.docx` | `351ddbfc528facfa1bb6cddff2f5d52dc9eb9a3bbaa93e52578ffce8e3926d94` |
| `VpnGuard_Core_Migration_Plan_v2.0.docx` | `8595f56df25b400ad2586ac6cc87b067810741bebd7beedd28b86be04b24beb4` |
| Приложенный `AGENTS.md` | `bd67a9833907e875b5b819bb8afe0ae7bfa638bf9cc2a6b59ff46e23b427739e` |
