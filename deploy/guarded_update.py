#!/usr/bin/env python3
"""Update only the agent. A separate systemd timer restores the prior release."""
import argparse
import datetime
import fcntl
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

BASE = Path('/var/backups/vpnguard/updates')
DATA = Path('/var/lib/vpnguard')
BINARY = Path('/usr/local/bin/vpnguard')
WG_DIR = Path('/etc/wireguard')
UNIT_DIR = Path('/etc/systemd/system')
JOB_NAME = re.compile(r'\d{8}-\d{6}-\d{6}')

_spec = importlib.util.spec_from_file_location('vpnguard_route_registry', Path(__file__).with_name('route_guard.py'))
route_registry = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(route_registry)


def run(*args, input=None, check=True):
    p = subprocess.run(args, input=input, text=True, capture_output=True, timeout=40)
    if check and p.returncode:
        raise RuntimeError(f'{args[0]} failed ({p.returncode}): {p.stderr.strip()}')
    return p.stdout


def atomic_json(path, value):
    atomic_bytes(path, json.dumps(value, indent=2, ensure_ascii=False).encode())


def atomic_bytes(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            os.replace(temp, path)
            sync_dir(path.parent)
        finally:
            temp.unlink(missing_ok=True)


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def optional_file(path):
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def wg_interface(config):
    iface = config.get('wg.iface', 'wg_server')
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}', iface):
        raise ValueError('invalid WireGuard interface')
    return iface


def event(job, status, description):
    path = DATA / 'updates.json'
    events = json.loads(path.read_text()) if path.exists() else []
    events.append({'at': datetime.datetime.now().astimezone().isoformat(timespec='seconds'),
                   'version': job['version'], 'status': status, 'description': description})
    atomic_json(path, events[-200:])


def owned_rule(line, resources=None):
    return route_registry.owned_rule(line, resources)


def defaults(resources=None):
    result = {t: [] for t in route_registry.resource_tables(resources if resources is not None else route_registry.legacy_resources())}
    for line in run('ip', '-4', '-N', '-o', 'route', 'show', 'table', 'all').splitlines():
        f = line.split()
        if not f or f[0] != 'default' or 'table' not in f:
            continue
        table = f[f.index('table') + 1]
        if table in result:
            result[table].append([x for x in f if x != 'linkdown'])
    return result


def gateway_state():
    settings = json.loads((DATA / 'config.json').read_text())
    request = urllib.request.Request('http://127.0.0.1:8765/api/state?page=health',
                                     headers={'X-VG-Token': settings.get('web.token', '')})
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.load(response)['result']


def recovery_resources(state, config=None):
    if state.get('routeResourceError'):
        raise RuntimeError('gateway route registry unavailable')
    if 'routeRegistry' in state:
        registry = state['routeRegistry']
        if not isinstance(registry, dict) or type(registry.get('version')) is not int or registry['version'] != 1:
            raise RuntimeError('unsupported route registry')
        resources = route_registry.validate_resources(registry.get('resources'))
        if 'routeResources' in state and route_registry.validate_resources(state['routeResources']) != resources:
            raise RuntimeError('conflicting route resource registries')
        return resources

    # The 1.9.148–150 panel hid disabled modules, including zapret.raw.
    # Accept only the exact corresponding projection of the fixed prefix.
    legacy = route_registry.legacy_resources()
    rows = state.get('routeResources', legacy)
    if isinstance(rows, list) and rows[:len(legacy)] != legacy:
        cfg = config if config is not None else json.loads((DATA / 'config.json').read_text())
        hidden = {k for k in ('awg', 'meduza', 'zapret') if cfg.get(k + '.enabled') in ('false', '0')}
        expected = [r for r in legacy if r['owner'].split('.')[0] not in hidden]
        if not hidden or rows[:len(expected)] != expected:
            raise RuntimeError('invalid filtered route registry')
        # Equality alone also accepts booleans and floats as integers.
        # Keep the original visible rows for the strict type checks below.
        supplied = iter(rows)
        rows = [r if r['owner'].split('.')[0] in hidden else next(supplied) for r in legacy] + list(supplied)
    return route_registry.validate_resources(rows)


def snapshot(config=None):
    state = gateway_state()
    resources = recovery_resources(state, config)
    tables = run('nft', 'list', 'tables').splitlines()
    return {
        'nft': run('nft', 'list', 'table', 'inet', 'vpnguard') if 'table inet vpnguard' in tables else '',
        'resources': resources,
        'workingExits': [m['id'] for m in state.get('modules', []) if m.get('exit') and
                         m.get('status', {}).get('up') and m['id'] not in ('block', 'direct')],
        'rules': [rule for line in run('ip', '-4', '-N', '-o', 'rule', 'show').splitlines() if (rule := owned_rule(line, resources))],
        'defaults': defaults(resources),
    }


def restore_network(state):
    resources = route_registry.validate_resources(state.get('resources', route_registry.legacy_resources()))
    current = defaults(resources)
    for table, routes in state['defaults'].items():
        if current[table] == routes:
            continue
        if current[table]:
            run('ip', '-4', 'route', 'flush', 'table', table, 'default')
        for route in routes:
            run('ip', '-4', 'route', 'add', *route)
    for line in run('ip', '-4', '-N', '-o', 'rule', 'show').splitlines():
        rule = owned_rule(line, resources)
        if rule:
            run('ip', '-4', 'rule', 'del', *rule)
    for rule in state['rules']:
        run('ip', '-4', 'rule', 'add', *rule)
    run('nft', '-f', '-', input='table inet vpnguard\ndelete table inet vpnguard\n' + state['nft'])


def identity():
    config = json.loads((DATA / 'config.json').read_text())
    iface = wg_interface(config)
    conf = optional_file(WG_DIR / (iface + '.conf'))
    routes = optional_file(DATA / 'routes.json')
    result = {'routeModel': hashlib.sha256(routes).hexdigest() if routes is not None else None,
              'wgConfig': hashlib.sha256(conf).hexdigest() if conf is not None else None,
              'units': [], 'interfaces': []}
    units = ['ssh']
    for key, unit in [('meduza.enabled', 'meduzavpnd'), ('modules.wg', 'wg-quick@' + iface),
                      ('zapret.enabled', 'vpnguard-nfqws2'), ('awg.enabled', 'awg-quick@' + config.get('awg.active', 'awg0'))]:
        if config.get(key, 'true') == 'true':
            units.append(unit)
    for unit in units:
        if run('systemctl', 'is-active', unit, check=False).strip() == 'active':
            result['units'].append(unit)
    if 'wg-quick@' + iface in result['units']:
        peers = sorted(run('wg', 'show', iface, 'peers').split())
        result['peers'] = hashlib.sha256(' '.join(peers).encode()).hexdigest()
    if 'meduzavpnd' in result['units'] and config.get('meduza.enabled', 'true') == 'true':
        status = json.loads(run('meduzavpn', 'status', '--json'))
        connected = status.get('connected')
        if connected is True or (not isinstance(connected, bool) and status.get('state') == 'connected'):
            iface = status.get('interface') or config.get('meduza.iface')
            if not iface:
                iface = next((name for name in ('meduza0', 'mdz0') if (Path('/sys/class/net') / name / 'ifindex').exists()), 'meduza0')
            result['interfaces'].append(iface)
    awg = config.get('awg.active', 'awg0')
    if 'awg-quick@' + awg in result['units']:
        result['interfaces'].append(awg)
    return result


def health(job):
    if hashlib.sha256(BINARY.read_bytes()).hexdigest() != job['sha256']:
        raise RuntimeError('installed binary SHA256 mismatch')
    state = gateway_state()
    if state['version'] != job['version'] or not state.get('routingReady'):
        raise RuntimeError('agent version/startup is not ready')
    healthy = {m['id'] for m in state.get('modules', []) if m.get('status', {}).get('up')}
    if set(job['network'].get('workingExits', [])) - healthy:
        raise RuntimeError('a previously working exit is unavailable')
    before, current = job['identity'], identity()
    for key in ('routeModel', 'peers', 'wgConfig'):
        if key in before and before[key] != current.get(key):
            raise RuntimeError('gateway identity changed: ' + key)
    for key in ('units', 'interfaces'):
        if set(before[key]) - set(current[key]):
            raise RuntimeError('baseline no longer available: ' + key)
    settings = json.loads((DATA / 'config.json').read_text())
    if any(settings.get(key) != value for key, value in job.get('settings', {}).items()):
        raise RuntimeError('network settings do not match the release')
    if settings.get('dns.enabled', 'true') == 'true' and ((settings.get('modules.wg', 'true') == 'true' and settings.get('dns.serveWG') == 'true') or settings.get('dns.lanAddress')):
        service = state.get('dnsService') or {}
        if not service.get('ready') or not service.get('enabled') or service.get('simulated'):
            raise RuntimeError('client DNS listeners are not ready')
        listeners = service.get('listeners') or []
        required = []
        if (settings.get('modules.wg', 'true') == 'true' and settings.get('dns.serveWG') == 'true'):
            required.append(('WG', settings.get('wg.subnet', '10.253.0') + '.1:53', settings.get('wg.iface', 'wg_server')))
        if settings.get('dns.lanAddress'):
            required.append(('LAN', settings['dns.lanAddress'] + ':53', None))
        for kind, address, interface in required:
            if not any(item.get('kind') == kind and item.get('address') == address and item.get('interface')
                       and (interface is None or item['interface'] == interface) for item in listeners):
                raise RuntimeError('client DNS binding missing: ' + address)
    for iface in before['interfaces']:
        code = run('curl', '-q', '--interface', iface, '-sS', '--connect-timeout', '5', '--max-time', '10',
                   '-o', '/dev/null', '-w', '%{http_code}', settings.get('vpn.probeUrl') or 'https://example.com').strip()
        if not code.startswith(('2', '3')):
            raise RuntimeError('HTTPS check failed on ' + iface)


def install_binary(source):
    temp = BINARY.with_name('vpnguard.new')
    shutil.copyfile(source, temp)
    os.chmod(temp, 0o755)
    with temp.open('rb') as f:
        os.fsync(f.fileno())
    os.replace(temp, BINARY)
    sync_dir(BINARY.parent)


def boot_unit(directory):
    return 'vpnguard-recover-' + directory.name + '.service'


def finish_guard(directory):
    marker = DATA / 'release-pending.json'
    if marker.exists() and json.loads(marker.read_text())['job'] == directory.name:
        marker.unlink()
        sync_dir(DATA)
    unit = UNIT_DIR / boot_unit(directory)
    if unit.exists():
        run('systemctl', 'disable', unit.name)
        unit.unlink(missing_ok=True)
        sync_dir(UNIT_DIR)
        run('systemctl', 'daemon-reload')


def restore_file(backup, target):
    content = optional_file(backup)
    if content == optional_file(target):
        return False
    if content is None:
        target.unlink()
        sync_dir(target.parent)
    else:
        atomic_bytes(target, content)
    return True


def prune():
    keep = []
    for directory in sorted(BASE.iterdir(), reverse=True):
        if not JOB_NAME.fullmatch(directory.name) or not directory.is_dir():
            continue
        path = directory / 'job.json'
        if not path.exists():
            if time.time() - directory.stat().st_mtime > 86400:
                shutil.rmtree(directory)
            continue
        if json.loads(path.read_text())['status'] in ('confirmed', 'rolled_back'):
            keep.append(directory)
    for directory in keep[3:]:
        shutil.rmtree(directory)


def rollback(directory, job):
    if job['status'] in ['confirmed', 'rolled_back']:
        return
    failures = []
    try:
        run('systemctl', 'stop', 'vpnguard')
        # Serialize release rollback with a route recovery worker from the candidate.
        with (DATA / 'routes.lock').open('a') as lease:
            fcntl.flock(lease, fcntl.LOCK_EX)
            run('systemctl', 'stop', 'vpnguard')
            pending = DATA / 'routes-pending.json'
            if pending.exists():
                raw = pending.read_bytes()
                atomic = directory / 'route-pending-before-version-rollback.json'
                atomic.write_bytes(raw)
                os.chmod(atomic, 0o600)
                try:
                    timer = json.loads(raw).get('timer', '')
                except (ValueError, AttributeError):
                    timer = ''
                pending.unlink()
                if re.fullmatch(r'vpnguard-routes-[0-9]+', timer):
                    run('systemctl', 'stop', timer + '.timer', check=False)
            install_binary(directory / 'previous-binary')
            for name in ('config.json', 'routes.json'):
                restore_file(directory / name, DATA / name)
            if 'wgInterface' in job:
                iface = job['wgInterface']
                restore_file(directory / 'wg.json', DATA / 'wg.json')
                changed = restore_file(directory / 'wg.conf', WG_DIR / (iface + '.conf'))
                unit = 'wg-quick@' + iface
                pending_wg = (DATA / 'wg-pending.json').exists()
                if changed or pending_wg:
                    run('systemctl', 'restart' if unit in job['identity'].get('units', []) else 'stop', unit)
                (DATA / 'wg-pending.json').unlink(missing_ok=True)
            restore_network(job['network'])
    except Exception as exc:
        failures.append(str(exc))
    finally:
        try:
            run('systemctl', 'start', 'vpnguard')
        except Exception as exc:
            failures.append(str(exc))
    job['status'] = 'rollback_failed' if failures else 'rolled_back'
    job['errors'] = failures
    atomic_json(directory / 'job.json', job)
    event(job, job['status'], 'Возврат предыдущей версии.' + (' Ошибки: ' + '; '.join(failures) if failures else ''))
    if failures:
        raise RuntimeError('; '.join(failures))
    finish_guard(directory)


def prepare(candidate, version, sha, settings=None, requester=''):
    candidate = Path(candidate).resolve()
    if hashlib.sha256(candidate.read_bytes()).hexdigest() != sha:
        raise RuntimeError('candidate SHA256 mismatch')
    # Arm an independent boot worker before publishing a durable pending marker.
    directory = BASE / datetime.datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    directory.mkdir(mode=0o700, parents=True)
    job = dict(status='staging', version=version, requester=requester, deadline=int(time.time()) + 240)
    try:
        for source, target in ((Path(__file__), 'guard.py'), (Path(__file__).with_name('route_guard.py'), 'route_guard.py')):
            atomic_bytes(directory / target, source.read_bytes())
        unit = UNIT_DIR / boot_unit(directory)
        content = f"""[Unit]
Description=Recover pending VpnGuard update
After=network-online.target
RequiresMountsFor={directory} {DATA}
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I {directory}/guard.py recover {directory}
[Install]
WantedBy=multi-user.target
"""
        atomic_bytes(unit, content.encode())
        run('systemctl', 'daemon-reload')
        run('systemctl', 'enable', unit.name)
        job['timer'] = 'vpnguard-update-' + directory.name
        run('systemd-run', '--unit=' + job['timer'], '--on-active=240s', '--timer-property=AccuracySec=1s',
            '/usr/bin/python3', '-I', str(directory / 'guard.py'), 'recover', str(directory))
        with (DATA / 'routes.lock').open('a') as lease, (DATA / 'config.lock').open('a') as config_lease:
            fcntl.flock(lease, fcntl.LOCK_EX)
            fcntl.flock(config_lease, fcntl.LOCK_EX)
            for name in ('routes-pending.json', 'wg-pending.json', 'release-pending.json', 'netplan-pending.json'):
                if (DATA / name).exists():
                    raise RuntimeError('unfinished operation: ' + name)
            atomic_json(directory / 'job.json', job)
            atomic_json(DATA / 'release-pending.json', {'job': directory.name})
        stage_release(directory, job, candidate, version, sha, settings)
    except Exception:
        path = directory / 'job.json'
        if not path.exists() or json.loads(path.read_text())['status'] == 'staging':
            timer = job.get('timer')
            if timer:
                run('systemctl', 'stop', timer + '.timer', check=False)
            finish_guard(directory)
            shutil.rmtree(directory)
        raise


def stage_release(directory, job, candidate, version, sha, settings):
    if (DATA / "routes-pending.json").exists():
        raise RuntimeError("route change awaiting confirmation or rollback")
    settings = settings or {}
    if set(settings) - {'net.pinFlows', 'net.localNetworks', 'dns.serveWG', 'dns.lanAddress', 'dns.allowLAN', 'wg.dns'} or any(not isinstance(v, str) for v in settings.values()):
        raise RuntimeError('only declared network settings may be changed by this updater')
    atomic_bytes(directory / 'previous-binary', BINARY.read_bytes())
    shutil.copyfile(candidate, directory / 'candidate')
    os.chmod(directory / 'candidate', 0o755)
    if hashlib.sha256((directory / 'candidate').read_bytes()).hexdigest() != sha:
        raise RuntimeError('copied candidate SHA256 mismatch')
    config = json.loads((DATA / 'config.json').read_text())
    iface = wg_interface(config)
    for source, target in ((DATA / 'config.json', 'config.json'), (DATA / 'routes.json', 'routes.json'),
                           (DATA / 'wg.json', 'wg.json'), (WG_DIR / (iface + '.conf'), 'wg.conf')):
        data = optional_file(source)
        if data is not None:
            atomic_bytes(directory / target, data)
    # /run and the backup volume may both be mounted noexec.
    with tempfile.TemporaryDirectory(prefix='.vpnguard-check-', dir=BINARY.parent) as work:
        executable = Path(work) / 'vpnguard'
        shutil.copyfile(directory / 'candidate', executable)
        if hashlib.sha256(executable.read_bytes()).hexdigest() != sha:
            raise RuntimeError('validation copy SHA256 mismatch')
        executable.chmod(0o700)
        if run(str(executable), '--version').strip() != version:
            raise RuntimeError('candidate version mismatch')
        validation = directory / 'validation'
        validation.mkdir(mode=0o700)
        atomic_json(validation / 'config.json', {**config, **settings})
        if (directory / 'routes.json').exists():
            shutil.copyfile(directory / 'routes.json', validation / 'routes.json')
        run(str(executable), '--check-network-settings', '--data', str(validation))
    if settings:
        if settings.get('net.pinFlows') == 'true' and config.get('net.pinFlows', 'false') != 'true':
            audit = directory / 'audit_conntrack_marks.py'
            shutil.copyfile(Path(__file__).with_name('audit_conntrack_marks.py'), audit)
            run('/usr/bin/python3', str(audit), '--require-free')
    job.update(sha256=sha, status='prepared', settings=settings, wgInterface=iface,
               network=snapshot(config), identity=identity())
    atomic_json(directory / 'job.json', job)
    try:
        event(job, 'prepared', 'Подготовлена резервная копия агента, настроек и сетевого состояния.')
        if time.time() >= job['deadline']:
            raise RuntimeError('preflight exceeded protection window')
        if settings:
            atomic_json(DATA / 'config.json', {**config, **settings})
        install_binary(directory / 'candidate')
        job['status'] = 'installed'
        atomic_json(directory / 'job.json', job)
        event(job, 'installed', 'Агент обновлён; ожидаются проверка канала и подтверждение по новому SSH-подключению.')
        run('systemctl', 'restart', 'vpnguard')
    except Exception:
        rollback(directory, job)
        raise
    print(json.dumps({'job': str(directory), 'version': version, 'status': job['status']}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['prepare', 'check', 'confirm', 'rollback', 'recover'])
    parser.add_argument('path')
    parser.add_argument('--version')
    parser.add_argument('--sha256')
    parser.add_argument('--requester', default='')
    parser.add_argument('--settings', help='JSON file with declared network settings')
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise SystemExit('root required')
    os.umask(0o077)
    BASE.mkdir(parents=True, exist_ok=True, mode=0o700)
    with (BASE / '.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if args.action == 'prepare':
            prune()
            # Do not overlap an unconfirmed release or rollback timer.
            for old in BASE.glob('*/job.json'):
                if json.loads(old.read_text())['status'] not in ['confirmed', 'rolled_back']:
                    raise RuntimeError('unfinished prior update: ' + str(old.parent))
            if not args.version or not args.sha256:
                parser.error('--version and --sha256 required')
            settings = json.loads(Path(args.settings).read_text()) if args.settings else None
            prepare(args.path, args.version, args.sha256, settings, args.requester)
            return
        directory = Path(args.path).resolve()
        if args.action == 'recover' and directory.parent == BASE and not (directory / 'job.json').exists():
            finish_guard(directory)
            return
        if directory.parent != BASE or not (directory / 'job.json').is_file():
            raise RuntimeError('invalid update job')
        job = json.loads((directory / 'job.json').read_text())
        if args.action == 'recover' and job['status'] in ('staging', 'confirmed', 'rolled_back'):
            if job['status'] == 'staging':
                job['status'] = 'rolled_back'
                atomic_json(directory / 'job.json', job)
            finish_guard(directory)
        elif args.action in ('rollback', 'recover'):
            rollback(directory, job)
        else:
            if job['status'] != 'installed':
                raise RuntimeError('update is not awaiting confirmation')
            health(job)
            if args.action == 'confirm':
                if 'deadline' in job and time.time() >= job['deadline']:
                    raise RuntimeError('confirmation deadline expired')
                job['status'] = 'confirmed'
                atomic_json(directory / 'job.json', job)
                finish_guard(directory)
                event(job, 'confirmed', 'Шлюз подтвердил версию, исходное состояние подключений и сетевые настройки.')
                run('systemctl', 'stop', job['timer'] + '.timer', check=False)
            print(json.dumps({'version': job['version'], 'status': job['status'], 'health': 'ok'}))


if __name__ == '__main__':
    main()
