"""Install a fresh VpnGuard gateway on Ubuntu Server and prepare panel access."""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import build_opener, ProxyHandler, Request, urlopen

DEPLOY = Path(__file__).resolve().parent
RELEASES = "https://raw.githubusercontent.com/Fogiku/VpnGuard_linux/"
CORE = ("nftables", "iproute2", "iputils-ping", "ca-certificates",
        "curl", "python3", "procps", "util-linux", "conntrack")
MODULES = ("wireguard", "amneziawg", "meduza", "zapret2", "olcrtc", "tun2socks", "telemost", "ndpi", "ipsec", "openvpn", "ollama")
ARTIFACT_MODULES = {"amneziawg", "meduza", "zapret2", "tun2socks", "telemost"}
PACKAGE_ARCH = {"x86_64": "amd64", "aarch64": "arm64"}
SYSTEMD = ("vpnguard.service", "vpnguard-nfqws2.service", "vpnguard-ingress-guard.service",
           "vpnguard-olcrtc-peer@.service", "vpnguard-olcrtc-adapter.service")
ARTIFACT_LIMIT = 256 << 20
BINARY_LIMIT = 64 << 20
MANIFEST_LIMIT = 8192
PANEL = "http://127.0.0.1:8765"
OPEN = build_opener(ProxyHandler({}))


def command(*args, capture=False, timeout=60, check=True):
    env = {**os.environ, "LC_ALL": "C", "DEBIAN_FRONTEND": "noninteractive"}
    return subprocess.run(args, check=check, timeout=timeout, env=env, text=True,
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.PIPE if capture else None)


def source_version():
    text = (DEPLOY.parent / "core.go").read_text(encoding="utf-8")
    return re.search(r'^const Version = "(\d+\.\d+\.\d+)"$', text, re.M)[1]


def ubuntu_version(path=Path("/etc/os-release")):
    found = {}
    for line in path.read_text().splitlines():
        key, sep, value = line.partition("=")
        if sep and key in ("ID", "VERSION_ID"):
            parts = shlex.split(value)
            if len(parts) == 1:
                found[key] = parts[0]
    if found.get("ID") != "ubuntu" or found.get("VERSION_ID") not in {"24.04", "26.04"}:
        raise ValueError("Установщик поддерживает Ubuntu Server 24.04 и 26.04 LTS")
    return found["VERSION_ID"]


def atomic(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temp = Path(handle.name)
        try:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def write_json(path, value):
    atomic(path, (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode(), 0o600)


def require_digest(value):
    if not re.fullmatch(r"[a-fA-F0-9]{64}", value or ""):
        raise ValueError("Требуется SHA-256 из 64 шестнадцатеричных знаков")
    return value.lower()


def verified_copy(source, destination, expected, limit):
    digest, size = hashlib.sha256(), 0
    with destination.open("xb") as target:
        while chunk := source.read(128 << 10):
            size += len(chunk)
            if size > limit:
                raise ValueError("Размер файла превышает предел установщика")
            digest.update(chunk)
            target.write(chunk)
    checksum = digest.hexdigest()
    if expected and checksum != require_digest(expected):
        raise ValueError("Контрольная сумма SHA-256 не совпала")
    return checksum


def require_native_elf(path):
    with path.open("rb") as binary:
        header = binary.read(20)
    machine = {"x86_64": 62, "aarch64": 183}.get(platform.machine())
    if not header.startswith(b"\x7fELF\x02\x01") or int.from_bytes(header[18:20], "little") != machine:
        raise ValueError(f"{path.name}: требуется Linux ELF для архитектуры сервера")


def stage_binary(directory, version, arch, source, expected):
    target = directory / "vpnguard"
    bundled = DEPLOY.parent / "bin"
    bundle_manifest = bundled / "manifest.json"
    if source:
        with source.open("rb") as binary:
            checksum = verified_copy(binary, target, expected, BINARY_LIMIT)
    else:
        feed = RELEASES + f"bin-v{version}/"
        uses_bundle = bundle_manifest.is_file()
        with bundle_manifest.open("rb") if uses_bundle else urlopen(feed + "manifest.json", timeout=30) as reply:
            data = reply.read(MANIFEST_LIMIT + 1)
        if len(data) > MANIFEST_LIMIT:
            raise ValueError("Манифест выпуска превышает предел")
        manifest = json.loads(data)
        if manifest.get("version") != version or not re.fullmatch(r"[a-f0-9]{40}", manifest.get("source", "")):
            raise ValueError("Манифест не соответствует версии установщика")
        name = f"vpnguard-linux-{arch}"
        with (bundled / name).open("rb") if uses_bundle else urlopen(feed + name, timeout=30) as binary:
            checksum = verified_copy(binary, target, require_digest(manifest.get("sha256", {}).get(arch)), BINARY_LIMIT)
    target.chmod(0o700)
    if command(str(target), "--version", capture=True).stdout.strip() != version:
        raise ValueError("Версия бинарника не соответствует установщику")
    return target, checksum


def https_files(args):
    if not any((args.https, args.tls_cert, args.tls_key)):
        return {}
    if not all((args.https, args.tls_cert, args.tls_key)):
        raise ValueError("Для HTTPS одновременно укажите --https, --tls-cert и --tls-key")
    host, sep, port = args.https.rpartition(":")
    if not sep or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ValueError("Для HTTPS нужен числовой адрес и порт")
    address = ipaddress.ip_address(host.strip("[]"))
    if address.is_unspecified or address.is_multicast:
        raise ValueError("Укажите конкретный IP интерфейса управления")
    listen = f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(args.tls_cert, args.tls_key)
    return {
        "panel.crt": (args.tls_cert.read_bytes(), 0o644),
        "panel.key": (args.tls_key.read_bytes(), 0o600),
        "web.env": (
            ("VPNGUARD_LOCAL_AUTH=required\n"
             f"VPNGUARD_HTTPS_LISTEN={listen}\n"
             "VPNGUARD_TLS_CERT=/etc/vpnguard/panel.crt\n"
             "VPNGUARD_TLS_KEY=/etc/vpnguard/panel.key\n").encode(), 0o600),
    }


def check_https(args):
    if not args.https:
        return
    host, _, port = args.https.rpartition(":")
    pem = args.tls_cert.read_text(encoding="ascii")
    first = re.search(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", pem, re.S)
    expected = ssl.PEM_cert_to_DER_cert(first[0])
    # This local readiness check pins the exact certificate passed to the installer.
    peer = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    peer.check_hostname = False
    peer.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host.strip("[]"), int(port)), timeout=5) as conn:
        with peer.wrap_socket(conn, server_hostname=host.strip("[]")) as secure:
            if secure.getpeercert(binary_form=True) != expected:
                raise ValueError("HTTPS-порт не представил сертификат установки")


@contextmanager
def install_lock():
    target = "/run/lock/vpnguard-install.lock"
    with os.fdopen(os.open(target, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "r+") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def apt(*packages):
    command("apt-get", "-o", "DPkg::Lock::Timeout=60", "install", "-y",
            "--no-install-recommends", "--no-remove", *packages, timeout=1200)


def copy_artifacts(args, directory, arch):
    copies = {}
    for module, source in args.artifact.items():
        name = f"{module}-{source.name}"
        if len(name) > 160 or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]+", name):
            raise ValueError(f"{module}: укажите файл с простым именем")
        target = directory / name
        with source.open("rb") as stream:
            verified_copy(stream, target, args.artifact_sha256.get(module), ARTIFACT_LIMIT)
        if module in {"amneziawg", "meduza"}:
            fields = command("dpkg-deb", "-f", str(target), "Package", "Architecture", capture=True).stdout.splitlines()
            name = {"amneziawg": "amneziawg-tools", "meduza": "meduzavpn"}[module]
            if fields != [f"Package: {name}", f"Architecture: {arch}"]:
                raise ValueError(f"{module}: требуется пакет {name} для {arch}")
            target.chmod(0o644)
        copies[module] = target
    return copies


def install_zapret(source, destination=Path("/opt/zapret2")):
    required = ("nfq2/nfqws2", "lua/zapret-lib.lua", "lua/zapret-antidpi.lua")
    if all((destination / path).is_file() for path in required):
        return
    if destination.exists() or destination.is_symlink():
        raise ValueError("В /opt/zapret2 обнаружена неполная установка")
    official = not source
    with tempfile.TemporaryDirectory(prefix=".vpnguard-zapret-", dir=destination.parent) as temp:
        if official:
            version = "v1.0.9"
            arch = {"x86_64": "linux-x86_64", "aarch64": "linux-arm64"}[platform.machine()]
            source = Path(temp) / "zapret2.tgz"
            url = f"https://github.com/bol-van/zapret2/releases/download/{version}/zapret2-{version}.tar.gz"
            with OPEN.open(url, timeout=90) as stream:
                verified_copy(stream, source, "00144e38f19ad1a82e5671310fcf854f0a27a7af3a17e2038b027336eb8caac6", 20 << 20)
        stage = Path(temp) / "zapret2"
        stage.mkdir(mode=0o755)
        count = size = 0
        with tarfile.open(source, "r:*") as archive:
            for member in archive:
                count += 1
                size += member.size
                path = PurePosixPath(member.name)
                if count > 10000 or size > ARTIFACT_LIMIT:
                    raise ValueError("Архив zapret2 превышает предел распаковки")
                if path.is_absolute() or ".." in path.parts or not path.parts:
                    raise ValueError("Недопустимый путь в архиве zapret2")
                if official:
                    if path.parts[0] != f"zapret2-{version}" or len(path.parts) < 2:
                        continue
                    path = PurePosixPath(*path.parts[1:])
                    if path.as_posix() in (f"binaries/{arch}/nfqws2", f"binaries/{arch}/mdig"):
                        path = PurePosixPath("nfq2/nfqws2" if path.name == "nfqws2" else "mdig/mdig")
                    elif path.parts[0] not in ("lua", "common", "blockcheck2.d", "blockcheck2.sh"):
                        continue
                elif path.parts[0] not in {"nfq2", "lua"}:
                    raise ValueError("В корне архива должны находиться nfq2 и lua")
                target = stage.joinpath(*path.parts)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True, mode=0o755)
                    continue
                if not member.isfile():
                    raise ValueError("Архив zapret2 должен содержать только обычные файлы и каталоги")
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                with archive.extractfile(member) as stream:
                    verified_copy(stream, target, None, BINARY_LIMIT)
                target.chmod(0o755 if path.as_posix() in ("nfq2/nfqws2","mdig/mdig","blockcheck2.sh") else 0o644)
        if not all((stage / name).is_file() for name in required):
            raise ValueError("В архиве отсутствуют nfqws2 или обязательные Lua-файлы")
        require_native_elf(stage / required[0])
        for directory in [stage, *stage.rglob("*")]:
            if directory.is_dir():
                directory.chmod(0o755)
        stage.rename(destination)


def panel_action(token, module, action, arguments=None, timeout=600):
    return panel_post(token, "/api/do", {"module": module, "action": action, "args": arguments or {}}, timeout)


def panel_post(token, path, body, timeout=60):
    request = Request(PANEL + path, data=json.dumps(body).encode(),
                      headers={"X-VG": "1", "X-VG-Token": token, "Content-Type": "application/json"})
    try:
        response = OPEN.open(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    with response:
        result = json.load(response)
    if not result.get("ok"):
        raise ValueError(result.get("error") or "Панель не выполнила установку компонента")
    return result.get("result", "")


def install_module(module, artifact, args, token):
    if module == "wireguard":
        apt("wireguard-tools")
        return "WireGuard установлен. Включите WG-Server в разделе Модули."
    if module == "amneziawg":
        if not (shutil.which("awg") and shutil.which("awg-quick")):
            apt(str(artifact) if artifact else "amneziawg-tools")
        if not (shutil.which("awg") and shutil.which("awg-quick")):
            raise ValueError("Не найдены awg и awg-quick")
        return "Инструменты установлены. Загрузите профиль AmneziaWG в панели."
    if module == "meduza":
        if not shutil.which("meduzavpn"):
            if not artifact:
                candidate = command("apt-cache", "policy", "meduzavpn", capture=True).stdout
                if not re.search(r"Candidate: (?!\(none\))\S+", candidate):
                    raise ValueError("Добавьте доверенный APT-репозиторий поставщика или передайте файл .deb с SHA-256")
            apt(str(artifact) if artifact else "meduzavpn")
        if not shutil.which("meduzavpn"):
            raise ValueError("Не найдена команда meduzavpn")
        command("systemctl", "disable", "--now", "meduzavpnd.service")
        return "Пакет установлен. Включите модуль и войдите в аккаунт из панели."
    if module == "zapret2":
        install_zapret(artifact)
        return "nfqws2 установлен. При включённой автоматизации шлюз подготовит испытательную сеть и браузер."
    if module == "olcrtc":
        if not Path("/usr/local/bin/olcrtc").is_file():
            command("sh", str(DEPLOY / "install-olcrtc.sh"), timeout=240)
        return "olcRTC установлен. Включите модуль и создайте профиль в панели."
    if module == "tun2socks":
        path = Path("/usr/local/bin/tun2socks")
        if not path.is_file():
            if not artifact:
                raise ValueError("Передайте бинарник tun2socks для своей архитектуры с SHA-256")
            require_native_elf(artifact)
            atomic(path, artifact.read_bytes(), 0o755)
        return "tun2socks установлен. Назначьте интерфейс подготовленного адаптера в панели."
    if module == "telemost":
        if not artifact or not args.telemost_credentials:
            raise ValueError("Нужны официальный архив Telemost и экспорт cookies-yandex.json")
        command(sys.executable, "-I", str(DEPLOY / "install_whitelist_bypass.py"),
                str(artifact), str(args.telemost_credentials.resolve()), timeout=180)
        return "Telemost установлен. Запустите сервис из панели после включения olcRTC."
    if module == "ndpi":
        panel_action(token, "flows", "install-ndpi")
        return "nDPI 4.2.0 установлен. Включите сбор потоков и классификацию в панели."
    if module == "ipsec":
        apt("strongswan")
        return "strongSwan установлен. Настройте IPsec и зарегистрируйте интерфейс XFRM в панели."
    if module == "openvpn":
        apt("openvpn")
        return "OpenVPN установлен. Настройте клиент и зарегистрируйте его интерфейс TUN в панели."
    if args.ollama_model:
        panel_action(token, "zapret", "ai-setup", {"model": args.ollama_model}, timeout=30)
        return "Установка модели Ollama запущена. Ход отображается в разделе «Искусственный интеллект»."
    return "Выберите и установите модель Ollama в разделе «Искусственный интеллект»."


def check_panel(token, version, wait=100):
    deadline = time.monotonic() + wait
    path = PANEL + "/api/state?page=setup"
    while time.monotonic() < deadline:
        try:
            with OPEN.open(Request(path, headers={"X-VG-Token": token}), timeout=5) as reply:
                state = json.load(reply)["result"]
        except (URLError, TimeoutError):
            time.sleep(1)
            continue
        if state.get("version") != version:
            raise ValueError("На порту панели работает другой выпуск")
        wg_enabled = state.get("panelFeatures", {}).get("wg", {}).get("enabled", True)
        wg_ready = not wg_enabled or any(m["id"] == "wg" and m["status"]["up"] for m in state["modules"])
        if state.get("routingReady") and wg_ready:
            applied = command("nft", "list", "chain", "inet", "vpnguard", "forward", capture=True, check=False)
            if applied.returncode == 0:
                break
        time.sleep(1)
    else:
        raise RuntimeError("Панель, маршруты или включённые модули не достигли готовности. Проверьте journalctl -u vpnguard")
    try:
        OPEN.open(Request(path), timeout=5).close()
    except HTTPError as exc:
        if exc.code == 401:
            return
        raise
    raise RuntimeError("Первичная проверка обнаружила доступ к API без пароля")


def write_or_check(path, data, mode):
    if path.is_symlink() or (path.exists() and (not path.is_file() or path.read_bytes() != data)):
        raise ValueError(f"Файл {path} принадлежит существующей установке или был изменён")
    if not path.exists():
        atomic(path, data, mode)
    if path.stat().st_uid != 0 or path.stat().st_mode & 0o777 != mode:
        raise ValueError(f"Неожиданные права доступа к {path}")


def first_install(args, binary, digest, arch, version, ubuntu, tls, initial=None):
    data = Path("/var/lib/vpnguard")
    config = Path("/etc/vpnguard")
    units = Path("/etc/systemd/system")
    sysctl = Path("/etc/sysctl.d/90-vpnguard.conf")
    agent = Path("/usr/local/bin/vpnguard")
    receipt = data / "bootstrap.json"
    files = {agent: (binary.read_bytes(), 0o755),
             sysctl: (b"net.ipv4.ip_forward=1\n", 0o644),
             **{units / name: ((DEPLOY / name).read_bytes(), 0o644) for name in SYSTEMD},
             **{config / name: value for name, value in tls.items()}}
    for folder in (data, config):
        if folder.is_symlink() or folder.exists() and not folder.is_dir():
            raise ValueError(f"Недопустимый каталог {folder}")
    existing = receipt.exists()
    if receipt.is_symlink():
        raise ValueError("Недопустимый файл журнала установки")
    if existing and initial is not None:
        raise ValueError("Шлюз уже установлен. Откройте действующую панель.")
    if existing:
        record = json.loads(receipt.read_text())
        if record.get("version") != version or record.get("sha256") != digest:
            raise ValueError("Для смены версии существующего шлюза используйте защищённое обновление в панели")
        if args.https and record.get("https") != args.https or record.get("state") != "ready" and record.get("https") != args.https:
            raise ValueError("Используйте прежние параметры HTTPS для повторного запуска установки")
    else:
        if any(path.exists() or path.is_symlink() for path in files) or any(
            folder.exists() and any(folder.iterdir()) for folder in (data, config)
        ):
            raise ValueError("На сервере обнаружены файлы VpnGuard. Используйте защищённое обновление или отдельный сервер")
        service = command("systemctl", "show", "vpnguard.service", "-p", "LoadState", "--value",
                          capture=True, check=False)
        if service.stdout.strip() != "not-found":
            raise ValueError("Служба VpnGuard уже установлена или systemd недоступен")
        record = dict(version=version, sha256=digest, arch=arch, ubuntu=ubuntu, state="installing", https=args.https, modules={})
        for folder in (data, config):
            folder.mkdir(mode=0o700, exist_ok=True)
        write_json(receipt, record)

    settings = data / "config.json"
    if settings.is_symlink():
        raise ValueError("Недопустимый файл config.json")
    if not settings.exists():
        write_json(settings, {"web.token": secrets.token_urlsafe(32), "meduza.enabled": "false",
                              **{"modules." + name: "false" for name in ("wg-client", "external-tun", "openvpn", "openconnect", "sstp")},
                              "net.defaultLANProfile": "true", "modules.wg": "false", "modules.telemost": "false", "awg.enabled": "false",
                              "flows.enabled": "true", "flows.eventsEnabled": "true", "flows.dpiEnabled": "false",
                              "zapret.enabled": "false", **(initial or {})})
    token = json.loads(settings.read_text())["web.token"]
    if not isinstance(token, str) or not re.fullmatch(r"[a-zA-Z0-9_-]{32,128}", token):
        raise ValueError("Сохранённый пароль панели повреждён")
    if record.get("state") == "ready":
        check_panel(token, version)
        check_https(args)
        return receipt, record

    command("apt-get", "update", timeout=480)
    apt(*CORE)
    command(str(binary), "--check-network-settings", timeout=30)
    for path, (content, mode) in files.items():
        write_or_check(path, content, mode)
    command("systemctl", "daemon-reload")
    previous_forwarding = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
    try:
        command("sysctl", "-p", str(sysctl))
        command("systemctl", "enable", "--now", "vpnguard-ingress-guard.service", timeout=60)
        command("systemctl", "enable", "--now", "vpnguard.service", timeout=60)
        check_panel(token, version)
        check_https(args)
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError):
        command("systemctl", "disable", "--now", "vpnguard.service", check=False)
        config = json.loads(settings.read_text())
        if config.get("modules.wg", "true") == "false" or command(
                "systemctl", "disable", "--now", "wg-quick@wg_server.service", check=False).returncode == 0:
            command("systemctl", "disable", "--now", "vpnguard-ingress-guard.service", check=False)
        if previous_forwarding in ("0", "1"):
            command("sysctl", "-w", "net.ipv4.ip_forward=" + previous_forwarding, check=False)
        raise
    record["state"] = "ready"
    write_json(receipt, record)
    return receipt, record


def key_values(values, allowed):
    result = {}
    for item in values:
        key, sep, value = item.partition("=")
        if key not in allowed or not sep or not value or key in result:
            raise ValueError(f"Недопустимый или повторный аргумент {item!r}")
        result[key] = value
    return result


def wait_pending(folder, attempts=40):
    # routingReady can become true just before the initial route commit
    # finishes. Wait for that writer without touching any pending record.
    for _ in range(attempts):
        if not any((folder / f"{op}-pending.json").exists() for op in ("release", "routes", "wg", "netplan")):
            return
        time.sleep(0.25)
    raise RuntimeError("Перед установкой модулей завершите незакрытое изменение шлюза")


def main(argv=None, *, initial=None, activations=None, progress=lambda message: None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, help="Собранный локально агент вместо загрузки выпуска")
    parser.add_argument("--binary-sha256", help="Ожидаемый SHA-256 локального агента")
    parser.add_argument("--module", choices=MODULES, action="append", default=[], help="Дополнительный компонент, можно повторять")
    parser.add_argument("--artifact", action="append", default=[], metavar="MODULE=FILE")
    parser.add_argument("--artifact-sha256", action="append", default=[], metavar="MODULE=SHA256")
    parser.add_argument("--telemost-credentials", type=Path)
    parser.add_argument("--ollama-model", choices=("qwen2.5:1.5b", "qwen2.5:3b", "qwen2.5:7b"))
    parser.add_argument("--https", help="IP:порт HTTPS-панели на интерфейсе управления")
    parser.add_argument("--tls-cert", type=Path)
    parser.add_argument("--tls-key", type=Path)
    parser.add_argument("--plan", action="store_true", help="Показать план без изменений")
    args = parser.parse_args(argv)
    version = source_version()
    arch = PACKAGE_ARCH.get(platform.machine())
    if not arch:
        raise ValueError("Поддерживаются архитектуры amd64 и arm64")
    args.artifact = {key: Path(value) for key, value in key_values(args.artifact, ARTIFACT_MODULES).items()}
    args.artifact_sha256 = key_values(args.artifact_sha256, ARTIFACT_MODULES)
    if not set(args.artifact) <= set(args.module) or set(args.artifact_sha256) - set(args.artifact):
        raise ValueError("Артефакт и SHA-256 следует указать для выбранного модуля")
    for module in args.artifact.keys() - {"telemost"}:
        require_digest(args.artifact_sha256.get(module))
    if "telemost" in args.artifact_sha256:
        require_digest(args.artifact_sha256["telemost"])
    if args.ollama_model and "ollama" not in args.module or args.telemost_credentials and "telemost" not in args.module:
        raise ValueError("Модель и учётные данные следует указать вместе с выбранным модулем")
    if args.binary_sha256:
        if not args.binary:
            raise ValueError("--binary-sha256 требует --binary")
        require_digest(args.binary_sha256)
    if args.plan:
        print(f"VpnGuard {version} · Ubuntu 24.04/26.04 · {arch}")
        print("Основные пакеты " + ", ".join(CORE))
        print("Дополнительные модули " + (", ".join(dict.fromkeys(args.module)) or "не выбраны"))
        print("Панель " + (f"HTTPS {args.https} и loopback" if args.https else PANEL + " через SSH"))
        return 0
    if os.geteuid() != 0:
        raise PermissionError("Запустите установщик через sudo")
    ubuntu = ubuntu_version()
    tls = https_files(args)
    os.umask(0o077)
    with install_lock(), tempfile.TemporaryDirectory(prefix="vpnguard-install-") as directory:
        stage = Path(directory)
        progress("Проверка сборки " + version + " · " + arch)
        binary, digest = stage_binary(stage, version, arch, args.binary, args.binary_sha256)
        artifacts = copy_artifacts(args, stage, arch)
        progress("Установка зависимостей, запуск шлюза и проверка панели")
        receipt, record = first_install(args, binary, digest, arch, version, ubuntu, tls, initial)
        if args.module:
            wait_pending(receipt.parent)
        apt_modules = {"wireguard", "amneziawg", "meduza", "ipsec", "openvpn"}
        apt_error = ""
        if apt_modules.intersection(args.module):
            try:
                command("apt-get", "update", timeout=480)
            except (OSError, subprocess.SubprocessError) as exc:
                apt_error = f"APT не обновил список пакетов: {exc}"
        if artifacts.keys() & {"amneziawg", "meduza"}:
            stage.chmod(0o711)  # Permit the APT sandbox to read the verified package files.
        token = json.loads((receipt.parent / "config.json").read_text())["web.token"]
        failed = []
        for module in dict.fromkeys(args.module):
            try:
                if module in apt_modules and apt_error:
                    raise ValueError(apt_error)
                progress("Установка модуля · " + module)
                message = install_module(module, artifacts.get(module), args, token)
                state = "configuration-required"
                if activations is not None:
                    controls = activations.get(module, ())
                    for control in controls:
                        wait_pending(receipt.parent)
                        panel_post(token, "/api/modules/lifecycle", {"id": control, "enabled": True}, timeout=180)
                    if controls:
                        state = "ready"
                        message = "Включено · " + ", ".join(controls)
                        if module not in {"ndpi", "zapret2", "wireguard"} or "wg-client" in controls:
                            state = "configuration-required"
                            message += ". Добавьте профиль или данные подключения в панели."
                elif module in {"ndpi", "zapret2"} and record["modules"].get(module, {}).get("state") in (None, "failed"):
                    control = {"ndpi": "dpi", "zapret2": "zapret"}[module]
                    panel_post(token, "/api/modules/lifecycle", {"id": control, "enabled": True})
                    state, message = "ready", "Установлен и включён"
                elif module in {"ndpi", "zapret2"} and record["modules"][module].get("state") == "ready":
                    state, message = "ready", "Установлен"
            except (ValueError, OSError, subprocess.SubprocessError) as exc:
                message = str(exc)
                state = "failed"
                failed.append(module)
            record["modules"][module] = {"state": state, "message": message}
            write_json(receipt, record)
        if initial is not None:
            progress("Проверка установленных служб")
            check_panel(token, version)
            check_https(args)
        print(f"VpnGuard {version} готов. Локальная панель {PANEL}/#setup")
        if args.https:
            print(f"Панель управления https://{args.https}/#setup")
        print("Получить пароль на сервере: sudo /usr/local/bin/vpnguard --panel-password")
        print("С компьютера администратора: ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8766:127.0.0.1:8765 ПОЛЬЗОВАТЕЛЬ@АДРЕС_СЕРВЕРА")
        print("В браузере через SSH: http://127.0.0.1:8766/#setup")
        if failed:
            print("Панель работает. Проверьте в ней установку модулей " + ", ".join(failed), file=sys.stderr)
        return int(bool(failed))


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as problem:
        sys.exit(f"Установка VpnGuard: {problem}")
