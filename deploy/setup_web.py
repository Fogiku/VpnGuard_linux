#!/usr/bin/env python3
"""Single-file HTTPS bootstrap for a clean VpnGuard host. Python standard library only."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from urllib.request import urlopen

BASE = "https://raw.githubusercontent.com/Fogiku/VpnGuard_linux/"
FILES = ("core.go", "deploy/install_ubuntu.py", "deploy/vpnguard.service",
         "deploy/vpnguard-nfqws2.service", "deploy/vpnguard-ingress-guard.service",
         "deploy/vpnguard-olcrtc-peer@.service", "deploy/vpnguard-olcrtc-adapter.service")
EXTRA = {"olcrtc": ("deploy/install-olcrtc.sh",),
         "telemost": ("deploy/install_whitelist_bypass.py", "deploy/vpnguard-whitelist-bypass.service")}
# UI option -> title, description, installer package, lifecycle control
OPTIONS = {
    "dns": ("DNS и кэш", "Локальный DNS для правил по доменам", "", ""),
    "flows": ("Потоки", "Снимки и события соединений", "", ""),
    "ndpi": ("nDPI", "Распознавание приложений · нужен пакет 4.2.0", "ndpi", "dpi"),
    "ml": ("Обучение ML", "Локальная модель без автоматической смены маршрута", "", ""),
    "wg": ("WireGuard Server", "Приём подключений клиентов", "wireguard", "wg"),
    "wg-client": ("WireGuard Client", "Исходящий туннель · нужен профиль", "wireguard", "wg-client"),
    "openvpn": ("OpenVPN", "Нужны профиль и интерфейс TUN", "openvpn", "openvpn"),
    "ipsec": ("IPsec", "strongSwan · нужен профиль XFRM", "ipsec", "external-tun"),
    "olcrtc": ("olcRTC", "Профиль настраивается в панели", "olcrtc", "olcrtc"),
    "amneziawg": ("AmneziaWG", "Нужны пакет из APT и профиль", "amneziawg", "awg"),
    "meduza": ("MeduzaVPN", "Нужны репозиторий поставщика и вход в аккаунт", "meduza", "meduza"),
    "ollama": ("Локальный ИИ", "Запустить загрузку Qwen 2.5 1.5B", "ollama", ""),
    "strategies": ("Поиск и тестирование стратегий", "Изолированные проверки сети и подбор резервов zapret2", "", ""),
    "zapret2": ("zapret2", "Официальная сборка с проверкой SHA-256", "zapret2", "zapret"),
    "tun2socks": ("tun2socks", "Нужен локальный бинарник", "tun2socks", "external-tun"),
    "telemost": ("Телемост", "Нужны архив и файл доступа", "telemost", "whitelist-bypass"),
}
REQUIRES = {"strategies": "zapret2", "ndpi": "flows", "ml": "ndpi", "telemost": "olcrtc"}
LOCAL = {"tun2socks", "telemost"}
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def system_info():
    os_info = platform.freedesktop_os_release()
    arch = {"aarch64": "arm64", "x86_64": "amd64"}.get(platform.machine())
    if os_info["ID"] != "ubuntu" or os_info["VERSION_ID"] not in {"24.04", "26.04"} or not arch:
        raise ValueError("Нужна Ubuntu Server 24.04 или 26.04 LTS · amd64 или arm64")
    if not Path("/run/systemd/system").is_dir():
        raise ValueError("Установка требует systemd")
    links = json.loads(subprocess.check_output(["ip", "-j", "-4", "addr", "show", "up"], timeout=5))
    addresses = {}
    for link in links:
        name = link["ifname"]
        if name != "lo" and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", name):
            for item in link["addr_info"]:
                if item["scope"] == "global":
                    addresses[item["local"]] = name
    routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show", "default"], timeout=5))
    wan = min(routes, key=lambda r: r.get("metric", 0), default={}).get("dev", "")
    return dict(ubuntu=os_info["VERSION_ID"], arch=arch, addresses=addresses, wan=wan)


def management_ip(info, requested):
    addresses = info["addresses"]
    if requested:
        if requested != "127.0.0.1" and requested not in addresses:
            raise ValueError("Укажите IPv4, назначенный активному интерфейсу сервера")
        return requested
    local = [ip for ip in addresses if any(ipaddress.ip_address(ip) in net for net in PRIVATE)]
    return next((ip for ip in local if addresses[ip] != info["wan"]), local[0] if local else "127.0.0.1")


def plan(data, info):
    if not isinstance(data, dict) or set(data) != {"modules", "wan", "pin", "https", "endpoint", "port"}:
        raise ValueError("Проверьте поля установки")
    items, wan, port, endpoint = data["modules"], data["wan"], data["port"], data["endpoint"]
    if (not isinstance(items, list) or not all(isinstance(k, str) and k in OPTIONS and
            k not in info["disabled"] for k in items) or len(set(items)) != len(items)):
        raise ValueError("Проверьте выбор модулей")
    if not isinstance(wan, str) or wan != "" and wan not in info["addresses"].values():
        raise ValueError("Выберите WAN из списка")
    if type(data["https"]) is not bool or type(data["pin"]) is not bool:
        raise ValueError("Проверьте настройки панели и закрепления")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Допустимый UDP-порт от 1 до 65535")
    if not isinstance(endpoint, str) or len(endpoint) > 253 or (endpoint and not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in endpoint.split("."))):
        raise ValueError("Введите домен или IPv4 без порта")
    if endpoint and re.fullmatch(r"[0-9.]+", endpoint):
        ipaddress.IPv4Address(endpoint)
    for child, parent in REQUIRES.items():
        if child in items and parent not in items:
            raise ValueError(f"{OPTIONS[child][0]} требует {OPTIONS[parent][0]}")
    initial = {"strategies.enabled": str("strategies" in items).lower(), "net.wan": wan, "net.pinFlows": str(data["pin"]).lower(),
               "dns.enabled": str("dns" in items).lower(), "flows.enabled": str("flows" in items).lower(),
               "flows.eventsEnabled": str("flows" in items).lower(), "flows.behaviorEnabled": str("ml" in items).lower()}
    if "wg" in items:
        initial.update({"wg.endpoint": endpoint, "wg.port": str(port)})
    activations = {}
    for key, (_, _, package, control) in OPTIONS.items():
        if key in items and package:
            controls = activations.setdefault(package, [])
            if control:
                controls.append(control)
    return initial, activations


def fetch(url, limit, checksum=None):
    with urlopen(url, timeout=60) as response:
        data = response.read(limit + 1)
    if len(data) > limit or not data:
        raise ValueError("Недопустимый размер файла выпуска")
    if checksum is not None and hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError("Не совпала контрольная сумма SHA-256")
    return data


def stage(root, arch, modules, progress):
    progress("Получение манифеста выпуска")
    raw = fetch(BASE + "releases/manifest.json", 8192)
    manifest = json.loads(raw)
    version, source = manifest["version"], manifest["source"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or not re.fullmatch(r"[a-f0-9]{40}", source):
        raise ValueError("Не удалось проверить версию выпуска")
    files = [*FILES, *(name for key, names in EXTRA.items() if key in modules for name in names)]
    for name in files:
        checksum = manifest.get("installer", {}).get(name)
        if not re.fullmatch(r"[a-f0-9]{64}", checksum or ""):
            raise ValueError("В выпуске нет контрольных сумм файлов установки")
        target = root / name
        target.parent.mkdir(exist_ok=True)
        target.write_bytes(fetch(BASE + source + "/" + name, 512 << 10, checksum))
    progress(f"Загрузка VpnGuard {version} · {arch}")
    digest = manifest["sha256"][arch]
    if not re.fullmatch(r"[a-f0-9]{64}", digest or ""):
        raise ValueError("Нет контрольной суммы сборки")
    name = "vpnguard-linux-" + arch
    folder = root / "bin"
    folder.mkdir()
    (folder / "manifest.json").write_bytes(raw)
    (folder / name).write_bytes(fetch(BASE + "bin-v" + version + "/" + name, 64 << 20, digest))
    spec = importlib.util.spec_from_file_location("vg_install", root / "deploy/install_ubuntu.py")
    installer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(installer)
    if installer.source_version() != version:
        raise ValueError("Версия установщика не соответствует сборке")
    return installer


def install(root, info, data, extra, progress):
    initial, modules = plan(data, info)
    with tempfile.TemporaryDirectory(dir=root) as folder:
        installer = stage(Path(folder), info["arch"], modules, progress)
        args = []
        if data["https"]:
            args += ["--https", info["address"] + ":8767", "--tls-cert", str(root / "cert"), "--tls-key", str(root / "key")]
        for module in modules:
            args += ["--module", module, *extra.get(module, [])]
        if "ollama" in modules:
            args += ["--ollama-model", "qwen2.5:1.5b"]
        status = installer.main(args, initial=initial, activations=modules, progress=progress)
    record = json.loads(Path("/var/lib/vpnguard/bootstrap.json").read_text())
    states = {name: item["state"] for name, item in record["modules"].items()}
    address = f'https://{info["address"]}:8767/#setup' if data["https"] else ""
    return dict(phase="partial" if status else "done", message="Основная панель запущена", panel=address, states=states)


def certificate(root, address):
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "365",
                    "-subj", "/CN=" + address, "-addext", "subjectAltName=IP:" + address,
                    "-out", str(root / "cert"), "-keyout", str(root / "key")],
                   check=True, timeout=30, stderr=subprocess.DEVNULL)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(root / "cert", root / "key")
    fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert((root / "cert").read_text())).hexdigest()
    return context, fingerprint


class Wizard(ThreadingHTTPServer):
    # Handshake timeouts apply per connection, including idle browser preconnects.
    request_queue_size = 12

    def __init__(self, root, info, port, extra):
        self.root, self.info, self.extra = root, info, extra
        self.tls, self.fingerprint = certificate(root, info["address"])
        self.code = secrets.token_urlsafe(18)
        self.lock = threading.Lock()
        self.slots = threading.BoundedSemaphore(16)
        self.state = dict(phase="ready", message="")
        self.expires = time.monotonic() + 1200
        self.worker = None
        super().__init__((info["address"], port), Handler)
        self.origin = "https://%s:%d" % self.server_address
        self.timeout = 1

    def process_request(self, request, client):
        if not self.slots.acquire(False):
            self.shutdown_request(request)
            return
        super().process_request(request, client)

    def process_request_thread(self, request, client):
        try:
            request.settimeout(8)
            with self.tls.wrap_socket(request, server_side=True) as secure:
                self.finish_request(secure, client)
        except OSError:
            request.close()
        finally:
            self.slots.release()

    def progress(self, message):
        print(message, flush=True)
        with self.lock:
            self.state["message"] = message

    def run_install(self, data):
        try:
            result = install(self.root, self.info, data, self.extra, self.progress)
        except (Exception, SystemExit) as exc:
            print("Ошибка установки —", exc, file=sys.stderr, flush=True)
            reason = str(exc) if isinstance(exc, (ValueError, RuntimeError)) else "Подробности в консоли сервера."
            result = dict(phase="error", message=reason[:320])
        with self.lock:
            self.state = result
            self.expires = time.monotonic() + 300
        print("Временная страница закроется через пять минут.", flush=True)

    def serve(self, announce=True):
        if announce:
            print(f"\nНастройка VpnGuard  {self.origin}/\nSHA-256 сертификата  {self.fingerprint}\n"
                  f"Код входа  {self.code}\nСверьте отпечаток в браузере перед вводом кода. "
                  "Начните установку в течение 20 минут. Оставьте консоль открытой.", flush=True)
            if self.info["address"] == "127.0.0.1":
                print("Только локальный вход. Для SSH используйте -L 8764:127.0.0.1:8764", flush=True)
        try:
            while time.monotonic() < self.expires:
                self.handle_request()
        except KeyboardInterrupt:
            print("Закрытие мастера")
        finally:
            with self.lock:
                self.expires = 0
                worker = self.worker
            if worker:
                worker.join()


class Handler(BaseHTTPRequestHandler):
    server_version = "VpnGuard"
    sys_version = ""

    def log_message(self, *args):
        pass

    def reply(self, body, status=200):
        html = isinstance(body, str)
        raw = (body if html else json.dumps(body, ensure_ascii=False)).encode()
        self.send_response(status)
        self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path != "/" or "https://" + self.headers.get("Host", "") != self.server.origin:
            return self.reply({}, 404)
        self.reply(PAGE)

    def do_POST(self):
        s = self.server
        # Drain the bounded request before replying, including rejected POSTs.
        length = self.headers.get("Content-Length", "")
        if not re.fullmatch(r"[0-9]{1,4}", length) or int(length) > 4096 or "Transfer-Encoding" in self.headers:
            return self.reply({"error": "Проверьте размер запроса."}, 400)
        raw = self.rfile.read(int(length))
        if (self.headers.get("Origin") != s.origin or "https://" + self.headers.get("Host", "") != s.origin or
                not secrets.compare_digest(self.headers.get("X-Setup-Code", "").encode(), s.code.encode())):
            return self.reply({"error": "Проверьте код из консоли сервера."}, 403)
        if self.path == "/state":
            with s.lock:
                response = dict(s.state, info=s.info, options={k: v[:2] for k, v in OPTIONS.items()}, requires=REQUIRES)
            return self.reply(response)
        if self.path != "/install":
            return self.reply({}, 404)
        try:
            if len(raw) != int(length) or self.headers.get_content_type() != "application/json":
                raise ValueError("Неверный размер или формат запроса")
            data = json.loads(raw)
            plan(data, s.info)
        except (ValueError, RecursionError):
            return self.reply({"error": "Проверьте модули, адрес, WAN и UDP-порт."}, 400)
        with s.lock:
            accepted = not s.worker and time.monotonic() < s.expires
            if accepted:
                s.state = dict(phase="running", message="Подготовка")
                s.expires = float("inf")
                s.worker = threading.Thread(target=s.run_install, args=(data,), daemon=False)
                s.worker.start()
        if not accepted:
            return self.reply({"error": "Установка уже запущена или время истекло."}, 409)
        self.reply({"ok": True}, 202)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", help="IPv4 интерфейса управления")
    parser.add_argument("--artifact", action="append", default=[], metavar="MODULE=FILE")
    parser.add_argument("--artifact-sha256", action="append", default=[], metavar="MODULE=SHA256")
    parser.add_argument("--telemost-credentials", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError("Запустите мастер с sudo")
    if any(Path(p).exists() for p in ("/var/lib/vpnguard/bootstrap.json", "/usr/local/bin/vpnguard",
                                     "/var/lib/vpnguard/config.json", "/etc/systemd/system/vpnguard.service")):
        raise ValueError("На сервере уже есть VpnGuard. Используйте действующую панель или штатный установщик.")
    os.umask(0o077)
    info = system_info()
    info["address"] = management_ip(info, args.bind)
    extra = {}
    for pair in args.artifact:
        module, _, filename = pair.partition("=")
        if module not in LOCAL | {"amneziawg", "meduza","zapret2"} or module in extra or not Path(filename).is_file():
            raise ValueError("Проверьте название модуля и локальный файл")
        extra[module] = ["--artifact", pair]
    for pair in args.artifact_sha256:
        module, _, digest = pair.partition("=")
        if module not in extra or len(extra[module]) != 2 or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
            raise ValueError("Проверьте модуль и SHA-256")
        extra[module] += ["--artifact-sha256", pair]
    for name in extra:
        if name == "telemost":
            if not args.telemost_credentials or not args.telemost_credentials.is_file():
                raise ValueError("Для Телемоста укажите --telemost-credentials")
            extra[name] += ["--telemost-credentials", str(args.telemost_credentials)]
        elif len(extra[name]) != 4:
            raise ValueError("Требуется --artifact-sha256 для " + name)
    info["disabled"] = sorted(LOCAL - extra.keys())
    with tempfile.TemporaryDirectory(prefix="vpnguard-web-") as directory:
        with Wizard(Path(directory), info, 8764, extra) as wizard:
            wizard.serve()


PAGE = r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>VpnGuard · Установка</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f2f5f8;color:#142d40;font:16px/1.48 system-ui,sans-serif}
header{background:#10283b;color:#fff;padding:19px max(5vw,calc((100vw - 940px)/2));display:flex;align-items:center;gap:12px}
header b{font-size:21px;letter-spacing:-.7px}header span{font-size:13px;color:#b1c8d7;margin-left:auto}
main{width:min(92%,940px);margin:38px auto}section{border:1px solid #dce5eb;border-radius:20px;padding:clamp(20px,4vw,36px);background:white;box-shadow:0 6px 26px #10283b06}
#login{max-width:510px;margin:10vh auto}h1{font-size:clamp(25px,4vw,32px);line-height:1.16;letter-spacing:-.9px;margin:8px 0 15px}p,small{color:#516877}small{display:block;font-size:13px;font-weight:400}
label{font-weight:600;display:block;font-size:15px}input,select,button,a{font:inherit;border:1px solid #becdd6;border-radius:10px;padding:12px;color:inherit;background:white}
input:not([type=checkbox]),select{display:block;width:100%;margin:7px 0 18px;font-weight:400}input[type=checkbox]{width:19px;height:19px;accent-color:#097960;flex-shrink:0}
button,a{font-weight:600;cursor:pointer;padding:11px 20px;text-decoration:none}button:hover{border-color:#097960}button:disabled{opacity:.55;cursor:default}
.primary,a{color:white;background:#096f5e;border-color:#096f5e}a{display:inline-block}nav,.bar{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
nav{margin:0 0 20px;color:#607887;font-size:14px}nav b{color:#096f5e}nav span{flex:1;height:1px;background:#cfdce3}
.bar{margin-top:24px;justify-content:space-between}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,244px),1fr));gap:12px}
.check{padding:14px 12px;border:1px solid #d5e0e6;border-radius:12px;display:flex;gap:10px;align-items:flex-start;cursor:pointer}
.check:has(:checked){border-color:#1c927b;background:#effaf7}.check:has(:disabled){background:#f5f7f9;color:#677987;cursor:default}
#err{color:#a73522;font-weight:600}#err:empty,[hidden]{display:none!important}.tag{color:#09715e;font-weight:700;font-size:13px}
#review p,#results p{display:flex;gap:18px;justify-content:space-between;border-bottom:1px solid #e6edf1;padding:12px 0;margin:0}#review b,#results b{text-align:right;color:#162f3e}
code{overflow-wrap:anywhere}progress{width:100%;accent-color:#097960}#wgsettings{padding-top:18px}
</style></head>
<body><header><svg width="28" height="32" viewBox="0 0 28 32" fill="none" aria-hidden="true"><path d="M14 2 26 6V15Q25 24 14 30Q3 24 2 15V6Z" stroke="#61ddbd" stroke-width="2.4"/><path d="m8 13 5 7 8-11" stroke="white" stroke-width="2.5"/></svg><b>VpnGuard</b><span id="host">Установка Linux</span></header>
<main><section id="login"><div class="tag">ДОСТУП К СЕРВЕРУ</div><h1>Настройка VpnGuard</h1>
<p>Сверьте отпечаток сертификата и введите код из консоли сервера. Основная программа загрузится после подтверждения.</p>
<form id="auth"><label>Код входа<input id="code" type="password" autocomplete="off" required autofocus maxlength="64"></label><button class="primary">Продолжить →</button></form></section>
<nav hidden id="steps"></nav>
<section id="modules" hidden><h1>Выберите модули</h1><p>Базовая панель и маршрутизация входят в установку. Связанные компоненты выберутся автоматически.</p>
<div class="grid" id="choices"></div><p id="local">Для недоступных компонентов нужны файлы поставщика. Их можно добавить позже через командную строку.</p>
<div class="bar"><span id="count"></span><button class="primary" id="next">Параметры →</button></div></section>
<section id="settings" hidden><h1>Параметры шлюза</h1><form id="config"><div class="grid">
<label>Интерфейс провайдера (WAN)<select id="wan"></select></label>
<label>Основная панель<select id="access"><option value="https" id="direct"></option><option value="ssh">Только локально · SSH-туннель</option></select></label></div>
<label class="check"><input type="checkbox" id="pin"><span>Сохранять маршрут соединений<small>Открытые соединения сохранят выбранный выход при автоподборе.</small></span></label>
<div id="wgsettings" class="grid"><label>Внешний IPv4 или домен<input id="endpoint" placeholder="vpn.example.org" maxlength="253"></label>
<label>UDP-порт WireGuard<input id="port" type="number" min="1" max="65535" required value="51820"></label></div>
<div class="bar"><button type="button" id="back">← Модули</button><button class="primary">Проверить →</button></div></form></section>
<section id="confirm" hidden><h1>Проверьте выбор</h1><div id="review"></div>
<p>Мастер скачает сборку и зависимости, включит пересылку IPv4, настроит правила nftables и запустит службы. Существующие адреса интерфейсов останутся без изменений.</p>
<div class="bar"><button id="edit">← Параметры</button><button id="start" class="primary">Скачать и установить</button></div></section>
<section id="status" hidden><h1 id="title"></h1><progress id="busy"></progress><p id="message"></p><div id="results"></div>
<div id="finish" hidden><p>Получите пароль основной панели в консоли сервера.</p><code>sudo /usr/local/bin/vpnguard --panel-password</code>
<p id="ssh" hidden>Откройте SSH-туннель с компьютера администратора.<br><code id="tunnel"></code></p><p><a id="open">Открыть панель →</a></p>
<small>Временный мастер закроется через пять минут. Настройки подключений доступны в панели.</small></div></section>
<p id="err" role="alert"></p></main>
<script>
const $=id=>document.getElementById(id);
let key='',meta,config;
const checks={};
const selected=()=>Object.keys(checks).filter(k=>checks[k].checked);
function show(id){
  const steps=['modules','settings','confirm','status'];
  for(const name of ['login',...steps]) $(name).hidden=name!==id;
  $('steps').hidden=id==='login';
  $('steps').innerHTML=['Модули','Параметры','Проверка','Установка'].map((s,i)=>i===steps.indexOf(id)?'<b>'+(i+1)+' · '+s+'</b>':s).join('<span></span>');
  $('err').textContent='';window.scrollTo(0,0);
}
async function request(path,data={}){
  const r=await fetch('/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-Setup-Code':key},body:JSON.stringify(data)});
  const result=await r.json();if(!r.ok)throw Error(result.error||'Ошибка запроса');return result;
}
function line(id,name,value){
  const p=document.createElement('p'), b=document.createElement('b');b.textContent=value;p.append(name,b);$(id).append(p);
}
function pick(k,on){
  checks[k].checked=on;
  if(on&&meta.requires[k])pick(meta.requires[k],true);
  if(!on)for(const [child,parent] of Object.entries(meta.requires))if(parent===k)pick(child,false);
  $('count').textContent='Выбрано модулей · '+selected().length;
}
function choices(){
  const info=meta.info;
  $('host').textContent='Ubuntu '+info.ubuntu+' · '+info.arch;
  $('wan').add(new Option('Автоматически'+(info.wan?' · '+info.wan:''),''));
  for(const [ip,name] of Object.entries(info.addresses))$('wan').add(new Option(name+' · '+ip,name));
  $('direct').textContent='HTTPS · '+info.address+':8767';
  if(info.address==='127.0.0.1'){$('access').value='ssh';$('direct').disabled=true;}
  for(const [k,[name,hint]] of Object.entries(meta.options)){
    const label=document.createElement('label'), c=document.createElement('input'), t=document.createElement('span'), small=document.createElement('small');
    c.type='checkbox';c.id='m-'+k;c.disabled=info.disabled.includes(k)||info.disabled.includes(meta.requires[k]);c.onchange=()=>{pick(k,c.checked);if(k==='zapret2'&&c.checked)pick('strategies',true)};checks[k]=c;
    t.textContent=name;small.textContent=hint;t.append(small);label.className='check';label.append(c,t);$('choices').append(label);
  }
  $('local').hidden=!info.disabled.length;
  pick('dns',true);pick('flows',true);show('modules');
}
$('next').onclick=()=>{const wg=checks.wg.checked;$('wgsettings').hidden=!wg;$('port').disabled=!wg;show('settings')};
$('back').onclick=()=>show('modules');$('edit').onclick=()=>show('settings');
$('config').onsubmit=e=>{
  e.preventDefault();
  const wg=checks.wg.checked;
  config={modules:selected(),wan:$('wan').value,pin:$('pin').checked,https:$('access').value==='https',endpoint:wg?$('endpoint').value.trim():'',port:wg?Number($('port').value):51820};
  $('review').replaceChildren();line('review','Сервер',$('host').textContent);
  line('review','Модули',config.modules.map(k=>meta.options[k][0]).join(', ')||'Только основа');
  line('review','WAN',$('wan').selectedOptions[0].text);line('review','Панель',$('access').selectedOptions[0].text);
  line('review','Закрепление',config.pin?'Включено':'Выключено');
  if(wg)line('review','WireGuard',(config.endpoint||'Адрес позже')+' · UDP '+config.port);
  show('confirm');
};
function status(s){
  show('status');$('busy').hidden=s.phase!=='running';
  $('title').textContent=({running:'Устанавливаем VpnGuard',done:'VpnGuard установлен',partial:'Часть модулей требует внимания',error:'Установка остановлена'})[s.phase];
  $('message').textContent=s.message;
  if(s.phase==='running'){setTimeout(poll,1800);return}
  if(s.phase==='error'){$('message').textContent+=' Проверьте консоль сервера. Если панель уже запущена, откройте её для завершения настройки.';return}
  if(!['done','partial'].includes(s.phase))return;
  for(const [name,state] of Object.entries(s.states))line('results',name,({ready:'Включено',failed:'Ошибка · проверьте журнал','configuration-required':'Требуется настройка'})[state]||state);
  $('finish').hidden=false;$('open').href=s.panel||'http://127.0.0.1:8766/#setup';$('ssh').hidden=!!s.panel;
  $('tunnel').textContent='ssh -N -L 127.0.0.1:8766:127.0.0.1:8765 user@'+(s.info.address==='127.0.0.1'?'SERVER':s.info.address);
}
async function poll(){try{status(await request('state'))}catch(e){$('err').textContent='Связь прервана. Проверьте консоль сервера.';setTimeout(poll,5000)}}
$('auth').onsubmit=async e=>{
  e.preventDefault();key=$('code').value.trim();$('code').value='';
  $('auth').querySelector('button').disabled=true;
  try{meta=await request('state');if(meta.phase==='ready')choices();else status(meta)}
  catch(e){$('err').textContent=e.message;$('auth').querySelector('button').disabled=false}
};
$('start').onclick=async()=>{
  $('edit').disabled=$('start').disabled=true;
  try{await request('install',config);status({phase:'running',message:'Запуск установки'})}
  catch(e){$('err').textContent=e.message;$('edit').disabled=$('start').disabled=false}
};
</script></body></html>"""


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        sys.exit(f"Мастер VpnGuard — {exc}")
