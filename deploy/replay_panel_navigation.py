"""Exercise the administrator's navigation against the real loopback simulator."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile

from playwright.sync_api import expect, sync_playwright


GROUPS = {
    "СЕТЕВАЯ ИНФРАСТРУКТУРА": ["Сетевые интерфейсы", "Клиенты и сети", "Локальные сети"],
    "ВХОДЯЩИЕ СЕРВИСЫ": [
        "Обзор входящих сервисов", "LAN Gateway", "WireGuard Server", "AmneziaWG Server", "Добавить сервис",
    ],
    "ИСХОДЯЩИЕ СЕРВИСЫ": [
        "Обзор интернет-выходов", "Direct", "zapret2", "MeduzaVPN", "WireGuard Client",
        "AmneziaWG Client", "olcRTC", "External TUN", "Добавить выход",
    ],
    "УПРАВЛЕНИЕ ТРАФИКОМ": [
        "Глобальная политика", "Правила маршрутизации", "Приложения и сервисы", "DNS", "Потоки и приложения", "Проблемный трафик",
    ],
    "АДАПТИВНОЕ УПРАВЛЕНИЕ": [
        "Adaptive Controller", "Поиск стратегий", "База опыта", "Резервы и восстановление", "Искусственный интеллект",
    ],
    "СИСТЕМА": [
        "Управление модулями", "Мониторинг", "Диагностика", "Журнал событий",
        "Зависимости и обновления", "Настройки", "Внешний API",
    ],
}


def replay(binary, executable):
    with tempfile.TemporaryDirectory(prefix="vpnguard-navigation-") as directory:
        root = Path(directory)
        token = "navigation-test-panel-token"
        (root / "config.json").write_text(json.dumps({"web.token": token, "zapret.enabled": "true", "net.wan": "eth0",
                                                                "flows.enabled": "true", "modules.olc": "true"}))
        (root / "bootstrap.json").write_text(json.dumps({
            "version": "1.9.142", "ubuntu": "24.04", "arch": "amd64", "state": "ready",
            "modules": {"ndpi": {"state": "failed", "message": "Пакет недоступен в текущих репозиториях"}},
        }))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address, port = sock.getsockname()
        url = f"http://{address}:{port}"
        env = {**os.environ, "VPNGUARD_INSECURE_LOOPBACK_NO_AUTH": ""}
        with (root / "sim.log").open("w+") as log:
            process = subprocess.Popen(
                [str(binary), "--sim", "--data", directory, "--listen", f"{address}:{port}"],
                stdout=log, stderr=subprocess.STDOUT, env=env,
            )
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(executable_path=executable)
                    context = browser.new_context()
                    preview = f"{url}/api/ingress/preview"
                    zone = {"interface": "lan0", "role": "lan", "sources": ["192.168.201.0/24"]}
                    unauthenticated = context.request.post(preview, data={"zone": zone}, headers={"X-VG": "1"}, max_retries=5)
                    assert unauthenticated.status == 401
                    authenticated = context.request.post(f"{url}/api/login", form={"token": token}, max_retries=5)
                    assert authenticated.json()["ok"], "simulator login failed"
                    rejected = context.request.post(preview, data={"zone": {**zone, "interface": "eth0"}}, headers={"X-VG": "1"})
                    assert rejected.json()["error"], "WAN must not be assigned as a trusted input"
                    keys = context.new_page()
                    keys.goto((Path(__file__).resolve().parents[1]/"web/tailscale-key.html").as_uri())
                    expect(keys.locator("#values")).to_be_visible()
                    assert hashlib.sha256(keys.locator("#token").input_value().encode()).hexdigest() == keys.locator("#digest").input_value()
                    keys.close()
                    page = context.new_page()
                    page.set_default_timeout(12000)
                    errors = []
                    page.on("pageerror", lambda err: errors.append(str(err)))
                    page.goto(url)
                    nav = page.locator("#navitems")
                    expect(nav.locator("a").first).to_have_text("Главная")
                    assert nav.locator("a svg[aria-hidden=true]").count() == nav.locator("a").count()
                    expect(page.locator("#flow-watch")).to_be_hidden()
                    initial = page.locator("#page").get_by_role("link", name="Первичная настройка", exact=True)
                    expect(initial).to_be_visible()
                    anonymous_setup = browser.new_context()
                    assert anonymous_setup.request.get(f"{url}/api/state?page=setup").status == 401
                    assert anonymous_setup.request.post(f"{url}/api/setup/complete", headers={"X-VG": "1"}).status == 401
                    assert anonymous_setup.request.get(f"{url}/api/recovery/catalog").status == 401
                    assert anonymous_setup.request.post(f"{url}/api/recovery/trial", headers={"X-VG": "1"}).status == 401
                    assert anonymous_setup.request.post(f"{url}/api/ingress/enroll", headers={"X-VG": "1"}).status == 401
                    assert anonymous_setup.request.post(f"{url}/api/diag/core-report", headers={"X-VG": "1"}).status == 401
                    anonymous_setup.close()
                    initial.click()
                    expect(page.locator("#title")).to_have_text("Первичная настройка")
                    setup_content = page.locator("#page")
                    expect(setup_content.get_by_text("Ubuntu 24.04 LTS · amd64", exact=True)).to_be_visible()
                    expect(setup_content.get_by_text("Пакет недоступен в текущих репозиториях", exact=True)).to_be_visible()
                    endpoint = setup_content.get_by_label("Внешний адрес", exact=True)
                    endpoint.fill("vpn.example:51820")
                    with page.expect_response(lambda response: response.url.endswith("/api/set")) as change:
                        endpoint.press("Tab")
                    assert change.value.json()["ok"]
                    assert json.loads((root / "config.json").read_text())["wg.endpoint"] == "vpn.example:51820"
                    setup_content.get_by_role("button", name="Завершить первичную настройку").click()
                    expect(setup_content.get_by_text("Первичная настройка завершена", exact=True)).to_be_visible()
                    nav.get_by_role("link", name="Главная", exact=True).click()
                    expect(page.locator("#title")).to_have_text("Главная")
                    expect(initial).to_have_count(0)
                    state = context.request.get(f"{url}/api/state?page=setup").json()["result"]
                    assert state["setup"]["complete"] and token not in json.dumps(state)
                    assert nav.locator(".n3").all_text_contents() == list(GROUPS)
                    for group, names in GROUPS.items():
                        heading = nav.get_by_text(group, exact=True)
                        expect(heading).to_be_visible()
                        actual = heading.evaluate("""heading => {
                            const links = [];
                            for (let node = heading.nextElementSibling; node?.matches('a'); node = node.nextElementSibling)
                                links.push(node.textContent.trim());
                            return links;
                        }""")
                        assert actual == names, (group, actual)

                    content = page.locator("#page")

                    def visit(name):
                        nav.get_by_role("link", name=name, exact=True).click()
                        expect(page.locator("#title")).to_have_text(name)
                        expect(nav.locator('[aria-current="page"]')).to_have_text(name)

                    visit("Клиенты и сети")
                    mode = page.get_by_label("Режим интерфейса")
                    expect(mode).to_have_value("advanced")
                    mode.select_option("basic")
                    expect(page.locator("#title")).to_have_text("Главная")
                    expect(nav.get_by_role("link")).to_have_count(1)
                    expect(nav.get_by_role("link", name="Главная")).to_be_attached()
                    expect(content.get_by_text("Трафик клиентов", exact=True)).to_be_visible()
                    expect(content.locator('a[href^="#"]:not([href="#home"])')).to_have_count(0)
                    expect(page.locator("#process-resources")).to_be_hidden()
                    page.evaluate("window.location.hash = '#routes'")
                    expect(page).to_have_url(url + "/#home")
                    page.reload()
                    expect(mode).to_have_value("basic")
                    expect(nav.get_by_role("link")).to_have_count(1)
                    mode.select_option("advanced")
                    expect(nav.get_by_role("link", name="Клиенты и сети")).to_be_visible()
                    assert page.evaluate("""async () => {
                      const {removeRouteProfile} = await import('/routing-model.js');
                      const draft = {profiles:[{id:'p1'},{id:'p2'},{id:'p3'}],
                        clients:{wg:'p2',other:'p3'}, lan:{
                          device:{profile:'p2'}, network:{profile:'p2'}, child:{profile:''}}};
                      removeRouteProfile(draft,'p2');
                      return [draft.clients.wg, draft.lan.device.profile, draft.lan.network.profile,
                              draft.lan.child.profile, draft.clients.other];
                    }""") == ["p1", "p1", "p1", "", "p3"]
                    assert page.evaluate("""async () => (await import('/routing-model.js')).earlierRouteMatches([
                        {sc:'o', r:{match:'198.51.100.0/24 tcp:440-445'}},
                        {sc:'p', r:{match:'198.51.100.9 tcp:443'}},
                        {sc:'p', r:{match:'198.51.100.9 udp:443'}},
                        {sc:'p', r:{match:'198.51.101.9 tcp:443'}},
                        {sc:'p', r:{match:'dpi:video'}},
                        {sc:'p', r:{match:'tcp:443', disabled:true}},
                        {sc:'p', r:{match:'example.test tcp:443'}},
                        {sc:'p', r:{preset:'web'}},
                        {sc:'p', r:{last:true}}
                    ], [{id:'web', match:'example.test tcp:443'}])""") == [
                        None, 1, None, None, None, None, None, 7, None
                    ]

                    for name, anchor in [
                        ("Главная", "table"),
                        ("Сетевые интерфейсы", "#network-preview"),
                        ("Клиенты и сети", 'a[href="#wg"]'),
                        ("Локальные сети", 'a[href="#lan"]'),
                        ("Обзор входящих сервисов", "table"),
                        ("LAN Gateway", 'a[href="#add-ingress"]'),
                        ("WireGuard Server", "table"),
                        ("AmneziaWG Server", 'a[href="#add-ingress"]'),
                    ]:
                        visit(name)
                        expect(content.locator(anchor).first).to_be_visible()

                    visit("Добавить сервис")
                    kind = content.get_by_label("Тип входа", exact=True)
                    iface = content.get_by_label("Интерфейс", exact=True)
                    assert kind.locator("option").all_text_contents() == [
                        "Устройство", "Локальная сеть", "Маршрутизатор", "WireGuard Server", "AmneziaWG Server",
                    ]
                    expect(iface.locator("option[value=eth0]")).to_contain_text("общий порт WAN/LAN")
                    iface.select_option("lan0")
                    content.get_by_label("IPv4 устройства", exact=True).fill("192.168.201.50")
                    content.get_by_role("button", name="Добавить", exact=True).click()
                    expect(page.locator("#title")).to_have_text("Клиенты и сети")
                    client = content.get_by_role("row").filter(has_text="192.168.201.50")
                    expect(client).to_contain_text("Обычный")
                    expect(client).to_contain_text("Нет данных")
                    assert json.loads((root / "routes.json").read_text())["lan"]["192.168.201.50"]["type"] == "device"

                    visit("Главная")
                    expect(content.get_by_text("Трафик клиентов", exact=True)).to_be_visible()
                    expect(content.get_by_role("row").filter(has_text="192.168.201.50")).to_contain_text("lan0")

                    visit("Добавить сервис")
                    iface.select_option("lan0")
                    content.get_by_label("IPv4 устройства", exact=True).fill("192.168.201.50")
                    content.get_by_role("button", name="Добавить", exact=True).click()
                    expect(page.locator("#toast")).to_contain_text("уже зарегистрирован")
                    kind.select_option("network")
                    expect(iface.locator("option[value=eth0]")).to_contain_text("общий порт WAN/LAN")
                    iface.select_option("lan0")
                    content.get_by_label("IPv4-подсеть", exact=True).fill("192.168.201.0/24")
                    content.get_by_role("button", name="Добавить", exact=True).click()
                    expect(page.locator("#title")).to_have_text("Клиенты и сети")
                    network = content.get_by_role("row").filter(has_text="192.168.201.0/24")
                    expect(network).to_be_visible()
                    network.get_by_role("button", name="Политика").click()
                    editor = page.locator("#lan-policy-editor")
                    editor.get_by_label("Транзит").select_option("block")
                    editor.get_by_role("button", name="Сохранить").click()
                    expect(network).to_contain_text("Запрещён")
                    content.get_by_role("button", name="Устройства", exact=True).click()
                    expect(content.get_by_role("row").filter(has_text="192.168.201.50")).to_contain_text("Разрешён")
                    settings = json.loads((root / "config.json").read_text())
                    assert json.loads(settings["net.trustedIngress"]) == [
                        {"interface": "lan0", "role": "lan", "sources": ["192.168.201.0/24"]},
                    ]

                    visit("Добавить сервис")
                    iface.select_option("eth0")
                    expect(content.locator("#ingress-shared-info")).to_be_visible()
                    content.get_by_label("IPv4 устройства", exact=True).fill("192.168.100.199")
                    content.get_by_role("button", name="Добавить", exact=True).click()
                    expect(page.locator("#toast")).to_contain_text("для 192.168.100.199/32 нужен явный обратный IPv4-маршрут")
                    expect(iface).to_have_value("eth0")
                    content.get_by_label("IPv4 устройства", exact=True).fill("192.168.1.55")
                    content.get_by_role("button", name="Добавить", exact=True).click()
                    expect(page.locator("#title")).to_have_text("Клиенты и сети")
                    expect(content.get_by_role("row").filter(has_text="192.168.1.55")).to_contain_text("eth0")
                    zones = json.loads(json.loads((root / "config.json").read_text())["net.trustedIngress"])
                    assert any(zone.get("shared") and zone["interface"] == "eth0" for zone in zones)

                    visit("Добавить сервис")
                    kind.select_option("network")
                    iface.select_option("eth0")
                    content.get_by_label("IPv4-подсеть", exact=True).fill("192.168.1.0/24")
                    content.get_by_role("button", name="Добавить", exact=True).click()
                    expect(page.locator("#title")).to_have_text("Клиенты и сети")
                    expect(content.get_by_role("row").filter(has_text="192.168.1.0/24")).to_contain_text("eth0")
                    visit("Добавить сервис")
                    kind.select_option("router")
                    iface.select_option("eth0")
                    content.get_by_label("IPv4 маршрутизатора", exact=True).fill("192.168.1.1")
                    content.get_by_role("button", name="Добавить", exact=True).click()
                    expect(page.locator("#title")).to_have_text("Клиенты и сети")
                    expect(content.get_by_role("row").filter(has_text="192.168.1.1").filter(has_text="Маршрутизатор")).to_be_visible()

                    content.get_by_role("button", name="Сбросить все потоки клиентов").click()
                    expect(page.get_by_text("Активные IPv4-соединения клиентов VpnGuard могут оборваться. Продолжить?")).to_be_visible()
                    with page.expect_response(lambda response: response.url.endswith("/api/flows/reset")) as reset:
                        page.get_by_role("button", name="Сбросить потоки", exact=True).click()
                    assert reset.value.json()["result"] == "Имитация сброса потоков клиентов VpnGuard"

                    visit("Настройки")
                    content.get_by_role("link", name="SSH-консоль").click()
                    expect(page.locator("#title")).to_have_text("SSH-консоль")
                    expect(content.get_by_text("SSH-консоль выключена.", exact=False)).to_be_visible()

                    def enable_ssh_for_fixture(route):
                        response = route.fetch()
                        state = response.json()
                        state["result"]["webSSHEnabled"] = True
                        route.fulfill(response=response, json=state)

                    def terminal_fixture(socket):
                        def authorize(message):
                            login = json.loads(message)
                            if "user" not in login:
                                return
                            assert login["user"] == "fixture" and login["password"] == "test-only"
                            socket.send(json.dumps({"state": "connected", "detail": "Тестовый SSH"}))
                            socket.send(b"fixture$ ")
                        socket.on_message(authorize)

                    page.route("**/api/state?page=ssh-console", enable_ssh_for_fixture)
                    page.route_web_socket("**/api/ssh/terminal", terminal_fixture)
                    page.reload()
                    expect(content.get_by_label("Пользователь Linux")).to_be_visible(timeout=9000)
                    content.get_by_label("Пользователь Linux").fill("fixture")
                    content.locator('input[name=password]').fill("test-only")
                    content.get_by_role("button", name="Подключиться").click()
                    expect(content.locator("#ssh-status")).to_have_text("Тестовый SSH")
                    expect(content.locator("#ssh-terminal .xterm")).to_be_visible()
                    expect(content.locator('input[name=password]')).to_have_value("")
                    content.get_by_role("button", name="Отключиться").click()
                    expect(content.locator("#ssh-status")).to_have_text("SSH-сеанс закрыт")

                    visit("Обзор интернет-выходов")
                    content.get_by_role("button", name="Проверить совместимость").click()
                    expect(content.get_by_text("Результаты проверки совместимости", exact=True)).to_be_visible()

                    for name, anchor in [
                        ("Direct", "table"),
                        ("zapret2", 'a[href="#strategies"]'),
                        ("MeduzaVPN", ".hero"),
                        ("WireGuard Client", '#inet0'),
                        ("AmneziaWG Client", ".hero"),
                        ("olcRTC", '#inet0'),
                        ("External TUN", '#inet0'),
                    ]:
                        visit(name)
                        expect(content.locator(anchor).first).to_be_visible()

                    visit("Добавить выход")
                    expect(content.get_by_label("Дополнительные выходы WireGuard")).to_be_visible()
                    tunnel = content.get_by_label("Внешние TUN-выходы")
                    tunnel.fill("tun-replay")
                    with page.expect_response(lambda response: response.url.endswith("/api/set")) as change:
                        tunnel.press("Tab")
                    assert change.value.json()["ok"]
                    assert json.loads((root / "config.json").read_text())["vpn.externalTUN"] == "tun-replay"

                    visit("Глобальная политика")
                    content.get_by_role("button", name="Изменить глобальную политику").click()
                    expect(page.locator("#mbody").get_by_label("Режим", exact=True)).to_be_visible()
                    page.keyboard.press("Escape")

                    for name, marker in [
                        ("Правила маршрутизации", "#frule"),
                        ("DNS", ".hero"),
                        ("Потоки и приложения", ".hero"),
                        ("Проблемный трафик", 'a[href="#flows"]'),
                        ("Adaptive Controller", 'a[href="#recovery"]'),
                    ]:
                        visit(name)
                        expect(content.locator(marker).first).to_be_visible()

                    visit("Потоки и приложения")
                    learn = content.get_by_label("Обучение по поведению потоков", exact=True)
                    expect(learn).to_have_value("false")
                    with page.expect_response(lambda response: response.url.endswith("/api/set")) as change:
                        learn.select_option("true")
                    assert change.value.json()["ok"]
                    expect(content.get_by_text("Поведенческая модель · локально", exact=True)).to_be_visible()
                    expect(content.get_by_text("Включите снимки, наблюдение жизненного цикла соединений и nDPI.")).to_be_visible()
                    with page.expect_response(lambda response: response.url.endswith("/api/set")) as change:
                        learn.select_option("false")
                    assert change.value.json()["ok"]
                    visit("Приложения и сервисы")
                    content.locator("#service-search").fill("Discord")
                    discord = content.locator(".service-entry:visible")
                    expect(discord).to_have_count(1)
                    discord.get_by_role("button", name="Состав и настройка").click()
                    editor = page.locator("#service-editor")
                    assert "discord.com" in editor.locator("#service-domains").input_value().splitlines()
                    editor.locator("#service-dns summary").click()
                    expect(editor.locator("#service-live")).to_contain_text("discord.com · 198.18.")
                    editor.locator("#service-cancel").click()
                    content.locator("#service-add").click()
                    editor.locator("#service-name").fill("Example Voice")
                    editor.locator("#service-learn").select_option("Discord")
                    editor.locator("#service-domains").fill("Example.org, full:voice.example.net")
                    editor.locator("#service-addresses").fill("192.0.2.12")
                    editor.locator("#service-ports").fill("udp:3000-3010, tcp:443")
                    editor.get_by_role("button", name="Сохранить").click()
                    expect(editor).to_have_count(0)
                    content.locator("#service-search").fill("Example Voice")
                    custom = content.locator(".service-entry:visible")
                    expect(custom).to_contain_text("Автодополнение nDPI · Discord")
                    custom.get_by_role("button", name="Состав и настройка").click()
                    expect(editor.locator("#service-learn")).to_have_value("Discord")
                    editor.locator("#service-observations summary").click()
                    expect(editor.locator("#service-history")).to_contain_text("Нет наблюдений")
                    editor.locator("#service-cancel").click()
                    visit("Правила маршрутизации")
                    content.locator("#bnft").click()
                    page.locator("#close-nft").click()
                    expect(page.locator("#close-nft")).not_to_be_visible()
                    content.locator("#nrw").select_option(label="Example Voice")
                    content.locator("#nrx").select_option("direct")
                    # Toggling exit details forces the same redraw as a status poll.
                    content.locator("[data-xedit]").first.click()
                    expect(content.locator("#nrw option:checked")).to_have_text("Example Voice")
                    expect(content.locator("#nrx")).to_have_value("direct")
                    content.locator("#frule button[type=submit]").click()
                    rule = content.locator("[data-rule]").filter(has_text="Example Voice")
                    expect(rule).to_contain_text("udp:3000-3010")
                    content.locator("#route-io").click()
                    page.locator("#route-validate").click()
                    expect(page.locator("#route-preview")).to_contain_text("Сервис · Example Voice")
                    page.keyboard.press("Escape")
                    rule.get_by_role("button", name="Изменить").click()
                    assert page.locator("#edit-preset").input_value().startswith("service:")
                    page.keyboard.press("Escape")
                    visit("Приложения и сервисы")
                    entry = content.locator(".service-entry").filter(has_text="Example Voice")
                    expect(entry.locator("[data-service-delete]")).to_be_disabled()
                    entry.locator("[data-service-edit]").click()
                    editor.locator("#service-ports").fill("udp:9000")
                    editor.get_by_role("button", name="Сохранить").click()
                    expect(editor).to_have_count(0)
                    visit("Правила маршрутизации")
                    expect(rule).to_contain_text("udp:9000")
                    rule.get_by_role("button", name="Изменить").click()
                    page.locator("#edit-preset").select_option(label="Discord")
                    page.locator("#edit-rule button[type=submit]").click()
                    expect(page.locator("#edit-rule")).to_have_count(0)
                    saved = json.loads((root / "routes.json").read_text())
                    assert any("discord.com" in row["domains"] for row in saved["services"].values())
                    assert any(row["domains"] == ["example.org", "full:voice.example.net"] for row in saved["services"].values())

                    # A personal match must not change a shared profile,
                    # even when another device uses the same service.
                    pc1, pc2 = "192.168.201.50", "192.168.1.55"
                    content.locator("#nrw").select_option(label="Discord")
                    content.locator("#nrx").select_option("block")
                    content.locator("#nrs").select_option(pc1)
                    expect(content.locator("#nrs")).to_have_value(pc1)
                    expect(content.locator("#nrx")).to_have_value("block")
                    expect(content.locator("#nrw option:checked")).to_have_text("Discord")
                    content.get_by_role("button", name="+ Личное правило", exact=True).click()
                    own = content.locator(".rule.ov").filter(has_text="Discord")
                    expect(own).to_contain_text(pc1)
                    after = json.loads((root / "routes.json").read_text())
                    assert after["profiles"] == saved["profiles"]
                    assert after["overrides"][pc1][0]["exit"] == "block"
                    assert after["overrides"][pc1][0]["match"].startswith("service:")
                    assert pc2 not in after["overrides"]
                    content.locator("#nrs").select_option(pc2)
                    expect(own).to_have_count(0)
                    content.locator("#nrs").select_option(pc1)
                    expect(own).to_contain_text(pc1)

                    visit("Приложения и сервисы")
                    content.locator("#service-search").fill("Discord")
                    content.locator(".service-entry:visible [data-service-edit]").click()
                    editor.locator("#service-copy").select_option(index=1)
                    editor.locator("#service-name").fill("Voice Copy")
                    editor.locator("#service-ports").fill("udp:9000")
                    editor.get_by_role("button", name="Сохранить").click()
                    expect(editor).to_have_count(0)
                    copied = json.loads((root / "routes.json").read_text())
                    assert copied["overrides"] == after["overrides"]
                    copy_id = next(k for k, s in copied["services"].items() if s["name"] == "Voice Copy")
                    assert any(r.get("match") == "service:" + copy_id for p in copied["profiles"] for r in p["rules"])
                    assert all(copied["services"][k] == v for k, v in after["services"].items())

                    # Inheriting the global policy must not hide an existing
                    # override or allow it to become a profile-wide rule.
                    visit("Глобальная политика")
                    content.locator("#global-edit").click()
                    page.locator("#global-mode").select_option("priority")
                    page.locator("#global-order").fill("direct")
                    page.locator("#edit-global button[type=submit]").click()
                    expect(page.locator("#edit-global")).to_have_count(0)
                    visit("Правила маршрутизации")
                    content.locator('[data-selp="global"] .s').click()
                    expect(content.locator("#nrs")).to_have_value("")
                    expect(content.locator("#frule button[type=submit]")).to_be_disabled()
                    content.locator("#nrs").select_option(pc1)
                    expect(own).to_contain_text(pc1)
                    expect(content.locator("#nrs option[value=p]")).to_have_count(0)
                    own.get_by_role("button", name="Изменить").click()
                    expect(page.locator("#edit-rule")).to_contain_text(pc1)
                    page.keyboard.press("Escape")
                    content.locator("#nrs").select_option(pc2)
                    expect(own).to_have_count(0)

                    visit("Проблемный трафик")
                    content.get_by_role("button", name="Изменить прикладные политики").click()
                    initial_policy = {"office": {"url": "https://office.example/", "transport": "quic"}}
                    page.locator("#mbody").get_by_label("Прикладные политики JSON").fill(json.dumps(initial_policy))
                    page.locator("#mbody").get_by_role("button", name="Сохранить").click()
                    expect(content.get_by_text("https://office.example/", exact=True)).to_be_visible()
                    expect(content.get_by_text("По DNS клиента", exact=True)).to_be_visible()
                    expect(content.get_by_text("Реестр проблемного трафика", exact=True)).to_be_visible()

                    assert context.request.post(f"{url}/api/recovery/trial", data={"provider": "zapret", "strategy": "nfqueue:fake"}).status == 403
                    visit("Adaptive Controller")
                    expect(content.get_by_text("Адаптеры восстановления", exact=True)).to_be_visible()
                    content.get_by_role("button", name="Испытать стратегию").click()
                    trial_dialog = page.locator("#mbody")
                    trial_dialog.get_by_label("Интернет-выход").select_option("zapret")
                    trial_dialog.get_by_label("Стратегия", exact=True).select_option("nfqueue:fake")
                    trial_dialog.get_by_role("button", name="Запустить", exact=True).click()
                    expect(trial_dialog.get_by_role("status")).to_contain_text("Симулятор")
                    page.keyboard.press("Escape")

                    visit("Поиск стратегий")
                    expect(content.get_by_text("Проверка новых кандидатов", exact=True)).to_be_visible()
                    content.get_by_role("button", name="Настроить Discord RTC", exact=True).click()
                    dialog = page.locator("#mbody")
                    expect(dialog.get_by_label("Токен официального бота")).to_have_attribute("type", "password")
                    expect(dialog.get_by_label("Включить Discord RTC")).to_have_value("false")
                    expect(dialog.get_by_label("Требовать RTC для допуска в резерв")).to_have_value("true")
                    page.keyboard.press("Escape")
                    content.get_by_role("button", name="Discord RTC", exact=True).click()
                    expect(content.get_by_text("DISABLED", exact=True).first).to_be_visible()
                    expect(content.get_by_text("История Discord RTC", exact=True)).to_be_visible()
                    expect(content.get_by_text("Почему выбран кандидат", exact=True)).to_be_visible()
                    content.get_by_role("button", name="Журнал", exact=True).click()
                    expect(content.get_by_text("Журнал поиска стратегий", exact=True)).to_be_visible()
                    content.get_by_role("button", name="Эффективность", exact=True).click()
                    expect(content.get_by_text("Эффективность автоматического поиска", exact=True)).to_be_visible()
                    content.get_by_role("button", name="Кандидаты", exact=True).click()
                    expect(content.get_by_text("Автоматические кандидаты", exact=True)).to_be_visible()
                    expect(content.get_by_label("Диагностика повторных сбоев и совет локальной Ollama при равных вариантах RTC")).to_have_value("true")
                    content.get_by_role("button", name="Обзор", exact=True).click()
                    budget = content.get_by_label("Новых кандидатов в час", exact=True)
                    expect(budget).to_have_value("120")
                    for limit in ("6", "120"):
                        with page.expect_response("**/api/set") as saved:
                            budget.fill(limit)
                            budget.blur()
                        assert saved.value.json()["ok"]
                        expect(budget).to_have_value(limit)
                    expect(content.get_by_text("Включён строгий режим Discord", exact=True)).to_have_count(0)
                    content.get_by_role("button", name="Найти и проверить стратегию", exact=True).click()
                    expect(page.locator("#mbody").get_by_label("Проверять просмотр YouTube", exact=False)).to_have_value("false")
                    expect(page.locator("#mbody").get_by_label("Привлекать настроенную", exact=False)).to_have_value("true")
                    page.keyboard.press("Escape")
                    for label in ("Обзор", "Резерв", "Измерения", "Переходы", "Выбор кандидата", "История испытаний", "Сравнение", "Кандидаты", "Диагностика"):
                        group = content.get_by_role("group", name="Анализ стратегий")
                        tab = group.get_by_role("button", name=label, exact=True)
                        tab.click()
                        expect(tab).to_have_attribute("aria-pressed", "true")
                    expect(content.get_by_role("button", name="Поиск для Discord", exact=True)).to_have_count(0)
                    web = content.get_by_label("Discord · API и файл CDN", exact=True)
                    expect(web).to_have_value("true")
                    video = content.get_by_label("HTTP/3 · видеонагрузка", exact=True)
                    expect(video).to_have_value("false")
                    expect(content.locator("#lab-6")).to_have_value("true")
                    for field in ("lab-6", "lab-5"):
                        with page.expect_response("**/api/set"):
                            content.locator("#"+field).select_option("false")
                        expect(content.locator("#"+field)).to_have_value("false")
                    with page.expect_response("**/api/set"):
                        video.select_option("true")
                    expect(video).to_have_value("true")
                    expect(content.get_by_text("замер 30 с", exact=False).first).to_have_count(1)
                    with page.expect_response("**/api/set"):
                        video.select_option("false")
                    expect(video).to_have_value("false")
                    with page.expect_response("**/api/set"):
                        content.locator("#lab-3").select_option("true")
                    for field in ("lab-3", "lab-2", "lab-1"):
                        with page.expect_response("**/api/set"):
                            content.locator("#"+field).select_option("false")
                        expect(content.locator("#"+field)).to_have_value("false")
                    sites = content.get_by_label("Сайты из настроек zapret2", exact=True)
                    with page.expect_response("**/api/set"):
                        sites.select_option("false")
                    expect(sites).to_have_value("true")
                    for field in ("lab-1", "lab-2", "lab-3"):
                        with page.expect_response("**/api/set"):
                            content.locator("#"+field).select_option("true")
                        expect(content.locator("#"+field)).to_have_value("true")
                    with page.expect_response("**/api/set"):
                        video.select_option("true")
                    expect(video).to_have_value("true")
                    content.get_by_text("Диагностика сохранённых профилей", exact=True).click()
                    expect(content.get_by_text("замер 60 с", exact=False).first).to_be_visible()
                    content.get_by_role("button", name="Общая проверка кандидатов").click()
                    expect(page.locator("#mbody").get_by_label("Кандидат", exact=True)).to_be_visible()
                    page.keyboard.press("Escape")
                    expect(content.get_by_text("Сбросить проверки Discord", exact=True)).to_have_count(0)
                    expect(page.locator("#flow-watch")).to_be_hidden()
                    content.get_by_role("button", name="Начать поиск").click()
                    expect(content.get_by_text("Включена · в очереди", exact=False)).to_be_visible()
                    content.get_by_role("button", name="Пауза", exact=True).click()
                    expect(content.get_by_role("button", name="Продолжить", exact=True)).to_be_visible()
                    state = context.request.get(f"{url}/api/recovery/optimizer").json()["result"]
                    assert state["mode"] == "paused"
                    content.get_by_role("button", name="Добавить стратегию", exact=True).click()
                    expect(page.locator("#mbody").get_by_label("Название", exact=True)).to_be_visible()
                    page.keyboard.press("Escape")

                    visit("База опыта")
                    experience = context.request.get(f"{url}/api/recovery/experience")
                    assert experience.ok and experience.json()["result"]["schemaVersion"] == 1
                    expect(content.get_by_text("Действующие профили приложений zapret2")).to_be_visible()
                    expect(content.get_by_text("Результаты испытаний zapret2", exact=True)).to_be_visible()
                    expect(content.get_by_text("Наблюдения за выходами", exact=True)).to_be_visible()

                    visit("Резервы и восстановление")
                    expect(content.get_by_text("Готовность резервных выходов", exact=True)).to_be_visible()

                    visit("Искусственный интеллект")
                    content.get_by_role("button", name="Создать стратегию с ИИ", exact=True).click()
                    expect(page.locator("#mbody").get_by_label("Исходная стратегия", exact=True)).to_be_visible()
                    page.keyboard.press("Escape")

                    for name, anchor in [
                        ("Управление модулями", 'button[data-lifecycle="meduza"]'),
                        ("Мониторинг", "[data-tl]"),
                        ("Диагностика", "#drun"),
                        ("Журнал событий", "#gateway-log"),
                    ]:
                        visit(name)
                        expect(content.locator(anchor).first).to_be_visible()

                        if name == "Диагностика":
                            expect(content.locator("#dreport")).to_be_visible()
                            content.locator("#core-report").click()
                            field = page.locator("#core-json")
                            expect(field).to_be_visible()
                            text = field.input_value()
                            report = json.loads(text)
                            assert report["schema"] == "vpnguard.core-report.v1"
                            assert report["simulation"] and report["inventory"] is None
                            assert token not in text and directory not in text
                            with page.expect_download() as download:
                                page.locator("#core-save").click()
                            assert download.value.path().read_text() == text
                            # LAN HTTP pages may have no Clipboard API. Check manual selection.
                            page.evaluate("""() => {
                              Object.defineProperty(navigator, 'clipboard', {configurable:true, value:undefined});
                              document.execCommand = () => false;
                            }""")
                            page.locator("#core-copy").click()
                            expect(page.locator("#core-feedback")).to_contain_text("Ctrl+C")
                            assert field.evaluate("e => e.selectionStart===0 && e.selectionEnd===e.value.length")
                            page.evaluate("() => {delete navigator.clipboard; delete document.execCommand}")
                            page.locator("#core-close").click()

                    visit("Зависимости и обновления")
                    content.locator("#core-report").click()
                    expect(page.locator("#core-json")).to_be_visible()
                    page.evaluate("""() => Object.defineProperty(navigator, 'clipboard',
                        {configurable:true, value:{writeText: async text => {window.savedReport = text}}})""")
                    page.locator("#core-copy").click()
                    expect(page.locator("#core-feedback")).to_have_text("Отчёт скопирован.")
                    assert page.evaluate("window.savedReport") == page.locator("#core-json").input_value()
                    page.evaluate("() => {delete navigator.clipboard; delete window.savedReport}")
                    page.keyboard.press("Escape")
                    expect(page.locator("#core-json")).to_have_count(0)
                    content.get_by_role("button", name="Проверить компоненты").click()
                    expect(content.get_by_text("wireguard-tools", exact=True)).to_be_visible()

                    visit("Настройки")
                    target = content.get_by_label("Адрес для проверки туннелей")
                    expect(target).to_be_visible()
                    expected = "https://192.0.2.44"
                    target.fill(expected)
                    with page.expect_response(lambda response: response.url.endswith("/api/set")) as change:
                        target.press("Tab")
                    assert change.value.json()["ok"]
                    assert json.loads((root / "config.json").read_text())["vpn.probeUrl"] == expected

                    expect(nav.get_by_role("link", name="Внешний API", exact=True)).to_be_visible()
                    content.get_by_role("link", name="Доступ к внешнему API · выключен", exact=True).click()
                    expect(page.locator("#title")).to_have_text("Внешний API")
                    expect(content.get_by_text("GET /v1/diagnostics/egress", exact=True)).to_be_visible()
                    content.get_by_role("button", name="Включить удалённую диагностику").click()
                    page.locator("#my").click()
                    expect(content.get_by_text("Доступ включён.", exact=False)).to_be_visible()
                    expect(nav.get_by_role("link", name="Внешний API", exact=True)).to_be_visible()
                    remote_token = json.loads((root / "config.json").read_text())["remote.token"]
                    response = context.request.get(f"{url}/v1/diagnostics/egress", headers={"X-Token": remote_token})
                    assert response.ok and response.json()["schemaVersion"] == 1
                    summary = context.request.get(f"{url}/v1/diagnostics/applications", headers={"X-Token": remote_token})
                    assert summary.ok and summary.json()["schemaVersion"] == 1
                    assert "office.example" not in summary.text()
                    visit("Управление модулями")
                    lab_switch = content.locator('button[data-lifecycle="strategies"]')
                    lab_switch.click()
                    page.locator("#my").click()
                    expect(lab_switch).to_have_text("Включить")
                    expect(nav.locator('a[href="#strategies"]')).to_have_count(0)
                    expect(nav.locator('a[href="#zapret"]')).to_be_visible()
                    lab_switch.click()
                    expect(lab_switch).to_have_text("Отключить")
                    expect(nav.locator('a[href="#strategies"]')).to_be_visible()
                    wg_switch = content.locator('button[data-lifecycle="wg"]')
                    peers = (root / "wg.json").read_bytes()
                    wg_switch.click()
                    page.locator("#my").click()
                    expect(wg_switch).to_have_text("Включить")
                    expect(nav.locator('a[href="#wg"]')).to_have_count(0)
                    expect(nav.locator('a[href="#wg-client"]')).to_be_visible()
                    visit("DNS")
                    expect(content.get_by_text("DNS для WireGuard-клиентов")).to_have_count(0)
                    visit("Клиенты и сети")
                    expect(content.locator('a[href="#wg"]')).to_have_count(0)
                    visit("Управление модулями")
                    wg_switch.click()
                    expect(wg_switch).to_have_text("Отключить")
                    expect(nav.locator('a[href="#wg"]')).to_be_visible()
                    assert (root / "wg.json").read_bytes() == peers
                    response = context.request.post(f"{url}/api/modules/lifecycle", data={"id": "dns", "enabled": False}, headers={"X-VG": "1"})
                    assert response.json()["ok"]
                    visit("Главная")
                    expect(nav.get_by_role("link", name="DNS", exact=True)).to_have_count(0)
                    assert not errors, errors
                    browser.close()
            finally:
                process.terminate()
                process.wait(timeout=15)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--chromium")
    args = parser.parse_args()
    replay(args.binary.resolve(), args.chromium)
    print(f"Verified panel navigation across {1 + sum(map(len, GROUPS.values()))} pages")
