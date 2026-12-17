"""Check one profile inside the administrator's dedicated, routed test namespace."""
from contextlib import contextmanager, nullcontext
import json
import math
import ipaddress
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit


def result(passed, measured, detail):
    return dict(Passed=passed, Measured=measured, Detail=detail)


def sample_ok(sample):
    return (200 <= (sample.get("control_http") or 0) < 300
            and sample.get("discord_gateway") == "hello"
            and sample.get("playback") == "playing"
            and sample.get("continuous_seconds", 0) >= 5
            and bool(sample.get("media_network", {}).get("peers")))


def control_failure(sample):
    status = sample.get('control_http')
    return 'HTTP ' + str(status) if status is not None else sample.get('control_error', 'нет HTTP-ответа')


def queue(pid):
    for line in Path('/proc/net/netfilter/nfnetlink_queue').read_text().splitlines():
        fields = line.split()
        if fields[:2] == ['200', str(pid)]:
            return tuple(map(int, fields[5:8]))
    return None


def transfer_detail(sample):
    media = sample.get("media_network", {})
    data = media.get("transfers")
    if data is None or media.get("observer") != "available":
        return ""
    return (f" · CDN: запросов {data['requested']}, завершено {data['finished']}, "
            f"ошибок {data['failed']}, в работе {data['pending']}, получено {data['received_bytes']} Б"
            + (f", {data['last_error']}" if data.get("last_error") else ""))


def progress(job, label, done=0, total=0):
    path = job.get('progress')
    if path:
        try:
            tmp = Path(path + '.new')
            tmp.write_text(json.dumps(dict(Label=label, Done=done, Total=total)))
            tmp.replace(path)
        except OSError:
            pass


@contextmanager
def progress_channel(job):
    stream = None
    if job.get('progress'):
        try:
            stream = open(job['progress'], 'r+b', buffering=0)
        except OSError:
            pass
    try:
        yield (stream.fileno(),) if stream else ()
    finally:
        if stream:
            stream.close()


BROWSER_ERRORS = {
    'CONTROLS_TIMEOUT': 'Истекло время проверки HTTPS и Discord',
    'CONTROLS_ERROR': 'Не получен отчёт контрольных запросов HTTPS и Discord',
    'XVFB_MISSING': 'Не найден xvfb-run',
    'XVFB_START': 'Xvfb не запустился',
    'XAUTH_MISSING': 'Не найдена программа xauth',
    'PLAYWRIGHT': 'Playwright не смог определить путь к Chromium',
    'PROFILE_CREATE': 'Не создан временный профиль Chromium',
    'PROFILE_CLEANUP': 'Ошибка очистки временного профиля Chromium',
    'CHROMIUM_START': 'Не удалось запустить Chromium',
    'CHROMIUM_EXIT': 'Chromium завершился с ошибкой во время просмотра',
    'NETLOG_MISSING': 'Chromium не создал NetLog',
    'NETLOG_FORMAT': 'NetLog не содержит таблицы событий',
    'NETLOG_READ': 'Не удалось прочитать данные просмотра',
    'PROBE_TIMEOUT': 'Истекло время браузерной проверки (165 с)',
    'PROBE_EXIT': 'Программа проверки завершилась с ошибкой',
    'PROBE_EMPTY': 'Программа проверки не вернула отчёт',
    'PROBE_FORMAT': 'Некорректный отчёт о просмотре',
    'PROBE_IO': 'Системная ошибка браузерной проверки',
    'QUEUE_MISSING': 'Трафик Chromium не подтверждён испытательной очередью',
}


def browser_error(issue, exit_code=None, os_error=None, browser_exit=None):
    detail = BROWSER_ERRORS[issue] + ' · ' + issue
    for name, value in [('код выхода', exit_code), ('errno', os_error), ('выход Chromium', browser_exit)]:
        if type(value) is int:
            detail += f' · {name} {value}'
    return dict(result(False, False, detail), BrowserIssue=issue)


def native_report(native):
    # xvfb-run also uses status 1. Only a complete, consistent JSON report
    # can distinguish an unconfirmed video from a failed measurement.
    rc = native.returncode
    if not native.stdout.strip():
        stderr = getattr(native, 'stderr', '') or ''
        if 'Xvfb failed to start' in stderr:
            return None, browser_error('XVFB_START', rc)
        if 'xauth command not found' in stderr:
            return None, browser_error('XAUTH_MISSING', rc)
        return None, browser_error('PROBE_EMPTY' if rc in (0, 1) else 'PROBE_EXIT', rc)
    try:
        report = json.loads(native.stdout)
        if not isinstance(report, dict):
            raise ValueError
        if report.get('result') == 'probe_error':
            issue = report.get('issue')
            if issue not in BROWSER_ERRORS:
                raise ValueError
            return None, browser_error(issue, rc, report.get('os_error'), report.get('browser_exit'))
        if rc not in (0, 1):
            return None, browser_error('PROBE_EXIT', rc)
        seconds, size, codes = report['watchtime_from_start'], report['cdn_bytes'], report['cdn_http']
        if (type(seconds) not in (int, float) or not math.isfinite(seconds) or not 0 <= seconds < 86400
                or type(size) is not int or not 0 <= size < 2**63 or not isinstance(codes, dict)
                or not all(re.fullmatch(r'[0-9]{3}', k) and type(v) is int and v > 0 for k, v in codes.items())):
            raise ValueError
        passed = seconds >= 90 and size > 0 and any(k.startswith('2') for k in codes)
        if report['result'] != ('watchtime_confirmed' if passed else 'unconfirmed') or rc != int(not passed):
            raise ValueError
        for key in ('cdn_mbps','gaps','buffer_seconds'):
            value = report.get(key)
            if value is not None and (type(value) not in (int,float) or not math.isfinite(value) or value < 0):
                raise ValueError
    except (ValueError, KeyError, TypeError, OverflowError):
        return None, browser_error('PROBE_FORMAT', rc)
    return report, None


def endurance_probe(job, python, client, proc, initial):
    try:
        controls = client([python, '-', '--discord', '--control', 'https://example.com',
                           '--path-label', 'reserve', '--runs', '1', '--browser-sandbox'],
                          job['browserProbe'], 45)
        if controls.returncode:
            return browser_error('CONTROLS_ERROR', controls.returncode)
        sample, = json.loads(controls.stdout)['samples']
        if not isinstance(sample, dict):
            raise ValueError
    except subprocess.TimeoutExpired:
        return browser_error('CONTROLS_TIMEOUT')
    except (KeyError, ValueError, TypeError, OSError):
        return browser_error('CONTROLS_ERROR')
    if not 200 <= (sample.get('control_http') or 0) < 300:
        return dict(result(False, False, 'Контроль HTTPS · ' + control_failure(sample)), RetryEndurance=True)
    before = queue(proc.pid)
    if not before or before[:2] != initial[:2]:
        return result(False, False, 'Очередь недоступна перед запуском Chromium')
    gateway = sample.get('discord_gateway')
    if gateway != 'hello':
        if before[2] == initial[2] or proc.poll() is not None:
            return result(False, False, 'Трафик Discord не подтверждён испытательной очередью')
        if gateway not in ('timeout', 'connection_error', 'closed_before_hello', 'unexpected_message'):
            return result(False, False, 'Не завершено наблюдение Discord Gateway')
        return dict(result(False, True, 'Discord Gateway · ' + gateway + ' · просмотр YouTube пропущен'),
                    Focus='discord', BrowserIssue='gateway_failed',
                    Stages={'control': 'ok', 'dc_gateway': 'fail'})
    with progress_channel(job) as fds:
        command = ['xvfb-run', '-a', 'sh', '-c', 'exec "$@" 2>/dev/null', 'native-probe',
                   python, '-', '--installed-chromium', '--video', 'aqz-KE-bpKQ']
        if fds:
            command.extend(['--progress-fd', str(fds[0])])
        try:
            native = client(command, job['nativeProbe'], 165, pass_fds=fds)
        except subprocess.TimeoutExpired:
            return browser_error('PROBE_TIMEOUT')
        except FileNotFoundError as exc:
            return browser_error('XVFB_MISSING' if exc.filename == 'xvfb-run' else 'PROBE_IO', os_error=exc.errno)
        except OSError as exc:
            return browser_error('PROBE_IO', os_error=exc.errno)
    report, error = native_report(native)
    if error:
        return error
    after = queue(proc.pid)
    if not after or after[:2] != before[:2] or after[2] == before[2]:
        return browser_error('QUEUE_MISSING')
    seconds = report['watchtime_from_start']
    video = report['result'] == 'watchtime_confirmed'
    http = ', '.join(f'{code} ×{count}' for code, count in sorted(report['cdn_http'].items())) or '—'
    detail = (f"Chromium · просмотр с начала {seconds:g} с при пороге 90 с, CDN {report['cdn_bytes']} Б, "
              f"HTTP CDN {http}, Discord {gateway}, HTTPS {sample['control_http']}")
    stages = {'yt_playback': 'ok' if video else 'fail',
              'dc_gateway': 'ok', 'control': 'ok'}
    metrics = dict(MediaBytes=int(report['cdn_bytes']), PlaybackMS=round(seconds * 1000))
    if report.get("cdn_mbps") is not None:
        detail += f", средняя загрузка {report['cdn_mbps']} Мбит/с"
    if report.get('gaps') is not None:
        detail += f", разрывы просмотра {report['gaps']}"
    if report.get('buffer_seconds') is not None:
        detail += f", буфер {report['buffer_seconds']} с"
    if not video:
        codes = sorted(report['cdn_http'])
        finding = ''
        if codes and all(code.startswith(('4', '5')) for code in codes):
            finding = 'cdn_http_' + '_'.join(codes)
        elif 0 < seconds < 90 and report['cdn_bytes'] and any(c.startswith('2') for c in codes):
            finding = 'short_watchtime'
        outcome = dict(result(False, False, detail), RetryEndurance=True, Stages=stages, BrowserIssue=finding or 'unknown', **metrics)
        if codes and all(code == '429' or code.startswith('5') for code in codes):
            outcome['BrowserIssue'] = 'unknown'
        elif finding:
            outcome['EnduranceFinding'] = finding
        return outcome
    return dict(result(True, True, detail), Stages=stages, **metrics)


def network_check(job, client, proc, previous, score=None):
    """Reuse the candidate namespace. Site measurements retain their own outcome."""
    plan = int(job['networkPlan'])
    if plan <= 0 or plan & ~47:
        raise ValueError('Не выбраны сетевые тесты')
    progress(job, 'Проверка выбранных сетевых этапов')
    run = client([job['exe'], '--reserve-network-screen'], str(plan), 95)
    final = queue(proc.pid)
    # STUN alone uses UDP 3478 and 19302, outside the queue for web traffic.
    if (run.returncode or not final or final[:2] != previous[:2]
            or (plan != 2 and final[2] == previous[2]) or proc.poll() is not None):
        raise ValueError('Не подтверждена работа испытательной очереди')
    network = json.loads(run.stdout)
    if score is None:
        return network
    return dict(score, Screen=network.get('Screen'), Detail=' · '.join(
        text for text in (score.get('Detail'), network.get('Detail')) if text))


def joint_playback(job, score, python, client, proc, previous):
    # Keep the independent site/network observations even if Chromium is missing.
    try:
        playback = endurance_probe(job, python, client, proc, previous)
        return dict(score, Stages=playback.get('Stages', {}), BrowserDetail=playback['Detail'],
                    BrowserIssue=playback.get('BrowserIssue',''), MediaBytes=playback.get('MediaBytes',0),
                    PlaybackMS=playback.get('PlaybackMS',0))
    except (OSError, subprocess.SubprocessError) as exc:
        error = browser_error('PROBE_IO', os_error=getattr(exc, 'errno', None))
    except (ValueError, TypeError, KeyError):
        error = browser_error('PROBE_FORMAT')
    return dict(score, BrowserDetail=error['Detail'], BrowserIssue=error['BrowserIssue'])



def blockcheck_summary(output, allowed):
    # Only identities generated by the local compiler are eligible. Never
    # execute, evaluate or copy a command line from the tool's stdout.
    summary = output.split('* SUMMARY\n', 1)
    if len(summary) != 2:
        raise ValueError('blockcheck2 не вернул SUMMARY')
    hits, direct, checked = {}, [], 0
    for line in summary[1].splitlines():
        if line.startswith('* '):
            break
        match = re.fullmatch(r'curl_test_(https_tls1[23]|http3) ipv4 (www\.youtube\.com|discord\.com) : (.+)', line)
        if not match:
            continue
        proto, host, outcome = match.groups()
        key = host + ' ' + proto
        checked += 1
        if outcome == 'working without bypass':
            direct.append(key)
        elif outcome.startswith('nfqws2 '):
            name = allowed.get(outcome[7:].strip())
            if name:
                hits.setdefault(key, []).append(name)
    if not checked:
        raise ValueError('Формат отчёта blockcheck2 не распознан')
    return dict(result(False, True, f'blockcheck2 · строк {checked}, прямой доступ {len(direct)}, групп с вариантами {len(hits)}'),
                Suggestions=hits, Direct=direct)


def original_blockcheck(job):
    # Dedicated PID, mount and network namespaces. Never allow the upstream
    # sweep of temporary files to see the host's /tmp.
    if os.getpid() != 1 or os.readlink('/proc/self/ns/net') == job['parent'] or os.readlink('/proc/self/ns/mnt') == job['mnt']:
        raise ValueError('Для blockcheck2 нужна отдельная среда')
    subprocess.run(['mount', '-t', 'tmpfs', '-o', 'size=12m,nodev,nosuid,mode=1777', 'tmpfs', '/tmp'], check=True)
    root = Path('/opt/zapret2')
    support = root
    if not all((root / p).is_file() for p in ('blockcheck2.sh', 'blockcheck2.d/custom/10-list.sh', 'mdig/mdig')):
        support = Path('/opt/vpnguard-reserve/blockcheck-v1.0.9')
    allowed = job['methods']
    if not 1 <= len(allowed) <= 7 or any(not re.fullmatch(r'--payload=(?:tls_client_hello|quic_initial) --lua-desync=[a-zA-Z0-9_:.,=-]{1,160}', s) for s in allowed):
        raise ValueError('Несовместимый набор методов blockcheck2')
    with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
        base = Path(tmp)
        for name in ('common', 'blockcheck2.d'):
            (base / name).symlink_to(support / name)
        (base / 'lua').symlink_to(root / 'lua')
        for proto in ('tls', 'quic'):
            (base / proto).write_text(''.join(k+'\n' for k in allowed if k.startswith('--payload='+proto)))
        (base / 'config').write_text('FWTYPE=nftables\n')
        env = dict(PATH='/usr/sbin:/usr/bin:/sbin:/bin', HOME=tmp, LC_ALL='C',
                   ZAPRET_BASE=tmp, ZAPRET_CONFIG=tmp+'/config', ZAPRET_RW=tmp,
                   NFQWS2=str(root/'nfq2/nfqws2'), MDIG=str(support/'mdig/mdig'),
                   TEST='custom', BATCH='1', IPVS='4', REPEATS='1', PARALLEL='0',
                   SKIP_DNSCHECK='1', SKIP_IPBLOCK='1', SCANLEVEL='quick',
                   ENABLE_HTTP='0', ENABLE_HTTPS_TLS12='1', ENABLE_HTTPS_TLS13='1',
                   ENABLE_HTTP3='1', DOMAINS='www.youtube.com discord.com',
                   CURL_MAX_TIME='4', LIST_HTTPS_TLS12=tmp+'/tls', LIST_HTTPS_TLS13=tmp+'/tls',
                   LIST_QUIC=tmp+'/quic')
        cmd = ['sh', str(support / 'blockcheck2.sh')]
        report = subprocess.run(cmd, cwd=tmp, env=env, input='', capture_output=True,
                                timeout=175, text=True, errors='replace')
        if report.returncode:
            raise ValueError(f'blockcheck2 завершился с кодом {report.returncode}')
        return blockcheck_summary(report.stdout, allowed)


# Only in the isolated process. Report dispatch after the upstream function
# returns. Never collect packets, session parameters or verbose daemon logs.
RTC_TRACE = ('--lua-init=local f=fake;fake=function(c,d) local r=f(c,d);'
             'if d.l7payload=="discord_ip_discovery" then DLOG_ERR("VG_DISCOVERY") end;return r end')


def rtc_coverage(report, args, initial, final, exitcode, packets, calls):
    """Keep the original symptom even if the trial itself isn't trustworthy."""
    error = ''
    sent = report.get('Sent', 0)
    if exitcode is not None or not final or final[:2] != initial[:2]:
        error = 'TEST_ENVIRONMENT_ERROR'
    elif sent:
        report.update(Packets=packets, LuaCalls=calls)
        queued = packets >= sent and (final[2] - initial[2]) % (1 << 32) >= sent
        report['Queue'] = 'VERIFIED' if queued else 'NFQUEUE_NOT_MATCHED'
        report['Profile'] = 'NO_UDP_PROFILE'
        if '--payload=discord_ip_discovery' in args:
            report['Profile'] = 'discord_ip_discovery · fake' if calls else 'PROFILE_NOT_MATCHED'
            if not calls:
                error = 'PROFILE_NOT_MATCHED'
        if not queued:
            error = 'NFQUEUE_NOT_MATCHED'
    if error:
        report.update(Status='ERROR', ObservedCode=report.get('Code', ''), Code=error)


def rtc_probe(job, python, client, table, proc=None, initial=None, trace=None):
    options = dict(job['rtc'])
    with progress_channel(job) as fds:
        if job.get('progress') and not fds:
            return result(False, False, 'Проверка Discord RTC отменена')
        if fds:
            options['ProgressFD'] = fds[0]
        run = client([python, '-I', '-c', job['rtcProbe']], json.dumps(options),
                     options['Timeout'] + options['Duration'] + 20, pass_fds=fds)
    if run.returncode:
        return result(False, False, 'Ошибка среды Discord RTC')
    report = json.loads(run.stdout)
    report.update(Queue='N/A', Profile='N/A')
    if proc:
        final = queue(proc.pid)
        packets = 0
        calls = 0
        if report.get('Sent'):
            counters = json.loads(subprocess.check_output(
                ['nft', '-j', 'list', 'counter', 'inet', table, 'discovery']))
            packets = sum(obj.get('counter', {}).get('packets', 0) for obj in counters['nftables'])
            calls = os.pread(trace.fileno(), 65536, 0).count(b'VG_DISCOVERY')
        rtc_coverage(report, job['args'], initial, final, proc.poll(), packets, calls)
    return dict(result(report['Status'] == 'PASS', True, 'Discord RTC'), RTC=report)


def verify(job):
    if os.getpid() != 1 or os.readlink('/proc/self/ns/net') == job['parent']:
        raise ValueError('требуется отдельная сеть и PID namespace')
    if not re.fullmatch(r'[A-Za-z0-9_-]{11}', job['video']):
        raise ValueError('неверный ID контрольного ролика')
    if job.get('blockcheck'):
        return original_blockcheck(job)
    app = job.get('application')
    matrix = job.get('applications')
    endpoints = matrix or ([app] if app else [])
    if len(endpoints) > 32:
        raise ValueError('слишком много прикладных целей')
    for host in (() if job.get('rtc') or endpoints or job.get('networkScreen') or job.get('compare') or job.get('networkPlan') else ('www.youtube.com', 'gateway.discord.gg', 'example.com')):
        try:
            socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror:
            raise ValueError('DNS испытательной сети не разрешает ' + host)
    phase = job.get('phase', 'Кандидат')
    if not job.get('rtc'):
        progress(job, phase + ' · подготовка браузера и очереди')
    user = pwd.getpwnam('nobody')
    if not job.get('rtc'):
        route = json.loads(subprocess.check_output(['ip', '-j', '-4', 'route', 'get', '1.1.1.1']))[0]
        address = route['prefsrc']
    table = 'vg_reserve_' + secrets.token_hex(5)
    rules = f'''create table inet {table}
add set inet {table} users {{ type uid; flags timeout; }}
add element inet {table} users {{ {user.pw_uid} timeout 14m }}
add chain inet {table} test {{ type filter hook output priority mangle; policy accept; }}
add rule inet {table} test meta mark & 0x40000000 != 0 return
add rule inet {table} test meta skuid @users meta nfproto ipv6 reject
add rule inet {table} test meta skuid @users tcp dport {{ 80,443 }} ct original packets 1-9 queue num 200
add rule inet {table} test meta skuid @users udp dport 443 ct original packets 1-9 queue num 200
'''
    if job.get('rtc'):
        # Match the 74-byte IP Discovery packet on the negotiated port, both
        # IP families. No host-wide UDP range or second interception on 443.
        rules = rules.split('add rule inet ' + table + ' test meta skuid')[0]
        rules += f"""add counter inet {table} discovery
add rule inet {table} test meta skuid @users meta l4proto tcp ct original packets 1-9 queue num 200
add rule inet {table} test meta skuid @users udp length 82 @th,64,32 0x00010046 counter name discovery queue num 200
"""
    if endpoints:
        rules = '\n'.join(line for line in rules.splitlines() if 'queue num' not in line) + '\n'
        scoped = set()
        for target in endpoints:
            destination = ipaddress.IPv4Address(target['Address'].split(':', 1)[0])
            transport = {'quic': 'udp', 'https': 'tcp'}[target['Transport']]
            scoped.add((str(destination), transport))
        for destination, transport in sorted(scoped):
            rules += f'add rule inet {table} test meta skuid @users ip daddr {destination} {transport} dport 443 ct direction original ct original packets 1-9 queue num 200\n'
    if Path('/proc/sys/net/netfilter/nf_conntrack_acct').read_text().strip() != '1':
        raise ValueError('в испытательной сети требуется nf_conntrack_acct=1')
    with tempfile.TemporaryDirectory() as home:
        os.chown(home, user.pw_uid, user.pw_gid)
        python = '/opt/vpnguard-reserve/bin/python'
        if not os.path.exists(python):
            python = 'python3'
        env = dict(PATH='/usr/local/bin:/usr/bin:/bin:/usr/sbin', HOME=home,
                   PLAYWRIGHT_BROWSERS_PATH=os.environ.get('PLAYWRIGHT_BROWSERS_PATH','/opt/vpnguard-reserve/browsers'))
        def client(cmd, data, timeout, **options):
            return subprocess.run(cmd, input=data, text=True, capture_output=True, timeout=timeout,
                                  user=user.pw_uid, group=user.pw_gid, extra_groups=[], env=env, cwd=home, **options)
        if job.get('rtc') and job.get('baselineCheck'):
            return rtc_probe(job, python, client, table)
        if job.get('baselineCheck'):
            run = client([job['exe'], '--reserve-network-screen','--reserve-diagnostics'], '33', 95)
            if run.returncode:
                raise ValueError('Базовый замер не выполнен')
            return json.loads(run.stdout)
        if job.get('directLoad'):
            # Fixed public HTTP/3 endpoint, no profile process or routing changes.
            if not job.get('networkScreen') or job.get('networkPlan') not in ('4', '8', '12'):
                raise ValueError('Неверный состав контрольного теста HTTP/3')
            run = client([job['exe'], '--reserve-network-screen'], job['networkPlan'], 95)
            if run.returncode:
                raise ValueError('Не завершена контрольная загрузка')
            return json.loads(run.stdout)
        if not job.get('rtc') and not endpoints and not job.get('compare') and not job.get('networkScreen') and not job.get('networkPlan'):
            ready = client([python, '-c', 'from playwright.sync_api import sync_playwright\n'
                            'with sync_playwright() as p: p.chromium.launch(chromium_sandbox=True).close()'], '', 35)
            if ready.returncode:
                if 'No usable sandbox' in ready.stderr or 'Chromium sandboxing failed' in ready.stderr:
                    raise ValueError('Chromium не смог включить песочницу для nobody. Повторите установку испытательного браузера.')
                raise ValueError('Playwright и Chromium должны быть доступны пользователю nobody')
        queues = Path('/proc/net/netfilter/nfnetlink_queue')
        if queues.exists() and any(line.split()[:1] == ['200'] for line in queues.read_text().splitlines()):
            raise ValueError('очередь 200 испытательной сети уже занята')
        plain = job.get('plain') and (app or job.get('component') == 'tcp')
        if plain:
            rules = rules.replace('queue num 200', 'counter')
        args = list(job['args'])
        if job.get('rtc') and '--payload=discord_ip_discovery' in args:
            args.insert(3, RTC_TRACE)
        with (tempfile.TemporaryFile() if job.get('rtc') else nullcontext(subprocess.DEVNULL)) as trace, \
                (nullcontext(None) if plain else subprocess.Popen(['/opt/zapret2/nfq2/nfqws2', *args], cwd='/opt/zapret2',
                              stdout=subprocess.DEVNULL, stderr=trace)) as proc:
            try:
                if not plain:
                    for _ in range(50):
                        if proc.poll() is not None:
                            return result(False, True, 'Испытательный nfqws2 завершился при запуске профиля')
                        if queue(proc.pid) is not None:
                            break
                        time.sleep(.1)
                    initial = queue(proc.pid)
                    if initial is None:
                        raise ValueError('нет подтверждения владения испытательной очередью')
                subprocess.run(['nft','-f','-'],input=rules,text=True,check=True)
                try:
                    if job.get('rtc'):
                        return rtc_probe(job, python, client, table, proc, initial, trace)
                    if job.get('networkScreen'):
                        return network_check(job, client, proc, initial)
                    if endpoints:
                        def sample(target):
                            before = queue(proc.pid) if proc else None
                            run = client([job['exe'], '--reserve-application-probe'],
                                         json.dumps({'Target': target, 'Parent': job['parent']}), 8)
                            after = queue(proc.pid) if proc else None
                            if (run.returncode or (not plain and (not before or not after
                                    or after[:2] != before[:2] or after[2] == before[2]))):
                                return result(False, False, 'Прикладная проба или очередь не подтверждена')
                            sample = json.loads(run.stdout)
                            outcome = sample['outcome']
                            measured = outcome in APPLICATION_OUTCOMES
                            return dict(result(outcome == 'responding', measured, 'Измерение приложения'),
                                        AppOutcome=outcome, AppSample=sample)

                        if matrix:
                            return qualify_matrix(matrix, sample, time.sleep, job.get("matrixRepeat"))
                        return sample(app)
                    if job.get('enduranceOnly'):
                        progress(job, phase + ' · 90 секунд видео, CDN и Discord')
                        return endurance_probe(job, python, client, proc, initial)
                    component = job.get('component')
                    if component:
                        progress(job, phase + ' · компонент ' + component)
                        if component == 'player':
                            control = client(['curl', '-fsS', '--max-time', '10', '-o', '/dev/null', 'https://example.com'], '', 15)
                            if control.returncode:
                                return result(False, False, 'Нет независимого HTTPS-контроля')
                            run = client([job['exe'], '--reserve-target-check', address, '--reserve-score',
                                          '--reserve-video', job['video'], '--reserve-cdn', '',
                                          '--reserve-player', job.get('player', '')], json.dumps(['ytspeed']), 60)
                            if run.returncode:
                                return result(False, False, 'Не завершена проверка скрипта плеера')
                            score = json.loads(run.stdout)
                            outcome = dict(result(score['Passed'], bool(score.get('Player')), '; '.join(score['Reasons'])), Player=score.get('Player', ''))
                        else:
                            target = ['--discord'] if component == 'discord' else ['--video-id', 'aqz-KE-bpKQ', '--continuous-seconds', '30']
                            if component == 'tcp':
                                target.append('--tcp-video')
                            run = client([python, '-', *target, '--control', 'https://example.com', '--path-label',
                                          'component', '--runs', '1', '--browser-sandbox'], job['browserProbe'], 170)
                            if run.returncode:
                                return result(False, False, 'Браузер не завершил проверку')
                            sample, = json.loads(run.stdout)['samples']
                            if not 200 <= (sample.get('control_http') or 0) < 300:
                                return result(False, False, 'HTTPS-контроль · ' + control_failure(sample))
                            if component == 'discord':
                                hello = sample.get('discord_gateway')
                                outcome = result(hello == 'hello', True, 'Discord · ' + str(hello))
                            else:
                                protocols = {p['protocol'] for p in sample['media_network']['peers']}
                                known = {'h3'} if component == 'quic' else {'h2','http/1.1'}
                                measured = bool(protocols) and protocols <= known and not sample['media_network']['truncated']
                                transfers = sample['media_network'].get('transfers', {})
                                if (component == 'tcp' and not protocols and sample['media_network'].get('observer') == 'available'
                                        and transfers.get('received_bytes') == 0 and transfers.get('failed', 0) >= 2
                                        and transfers.get('last_error') in ('net::ERR_TIMED_OUT', 'net::ERR_SSL_PROTOCOL_ERROR',
                                                                           'net::ERR_CONNECTION_RESET')):
                                    measured = True
                                seconds = sample.get('continuous_seconds', 0)
                                outcome = result(measured and seconds >= 30 and sample['playback']=='playing', measured,
                                                 f"Отбор компонента: видео {seconds:g}/30 с · CDN " + (', '.join(sorted(protocols)) or 'не определён') + transfer_detail(sample))
                                if (component == 'quic' and protocols and protocols <= {'h2', 'http/1.1'}
                                        and not sample['media_network']['truncated'] and seconds >= 30 and sample['playback'] == 'playing'):
                                    outcome['OnlyTCP'] = True
                        if plain:
                            return outcome
                        after = queue(proc.pid)
                        if not after or after[:2] != initial[:2] or after[2] == initial[2]:
                            return result(False, False, 'Испытательная очередь не подтверждена')
                        return outcome
                    screen = job.get('screen')
                    if screen in ('discord', 'video'):
                        progress(job, phase + ' · короткая проверка ' + screen)
                        target = ['--discord'] if screen == 'discord' else ['--video-id', job['video']]
                        run = client([python, '-', *target, '--control', 'https://example.com', '--path-label',
                                      'reserve', '--runs', '1', '--browser-sandbox'], job['browserProbe'], 75)
                        after = queue(proc.pid)
                        if run.returncode or not after or after[:2] != initial[:2] or after[2] == initial[2]:
                            return result(False, False, 'Короткая проверка: нет подтверждённого измерения')
                        sample, = json.loads(run.stdout)['samples']
                        if not 200 <= (sample.get('control_http') or 0) < 300:
                            return result(False, False, 'Короткая проверка: HTTPS-контроль · ' + control_failure(sample))
                        ok = (sample.get('discord_gateway') == 'hello' if screen == 'discord' else
                              sample.get('playback') == 'playing' and sample.get('continuous_seconds', 0) >= 5
                              and bool(sample.get('media_network', {}).get('peers')))
                        return result(ok, True, screen + (' проходит' if ok else ' не проходит'))
                    query = [job['exe'], '--reserve-target-check', address, '--reserve-score',
                             '--reserve-video', job['video'], '--reserve-cdn', job.get('cdn', ''),
                             '--reserve-player', job.get('player', '')]
                    progress(job, phase + ' · проверка целей', 0, len(job['targets']))
                    with progress_channel(job) as fds:
                        if fds:
                            query.extend(['--reserve-progress-fd', str(fds[0]), '--reserve-phase', phase])
                        sites = client(query, json.dumps(job['targets']), 400, pass_fds=fds)
                    before_browser = queue(proc.pid)
                    if (sites.returncode or not before_browser or before_browser[:2] != initial[:2]
                            or before_browser[2] == initial[2]):
                        raise ValueError('Нет подтверждённых результатов проверки целей в испытательной сети')
                    score = json.loads(sites.stdout)
                    checked = score
                    if job.get('networkPlan') and not job.get('phase'):
                        network = network_check(job, client, proc, before_browser)
                        checked = dict(score, Screen=network.get('Screen'), Detail=' · '.join(
                            text for text in (score.get('Detail'), network.get('Detail')) if text))
                        before_browser = queue(proc.pid)
                        if not before_browser or before_browser[:2] != initial[:2] or proc.poll() is not None:
                            raise ValueError('Очередь изменилась после проверки сети')
                        if job.get('compare'):
                            if job.get('playback') and score['Passed'] and network.get('Passed') and network.get('Measured'):
                                return joint_playback(job, checked, python, client, proc, before_browser)
                            return checked
                        if not network.get('Measured') or not network.get('Passed'):
                            return dict(checked, Passed=False, Measured=False, NetworkFailed=True)
                    if job.get('compare') or not score['Passed']:
                        return checked
                    progress(job, 'Короткие пробы · HTTPS, Discord и воспроизведение YouTube', 1, 3)
                    browser = client([python,'-','--video-id',job['video'],'--discord','--control',
                                      'https://example.com','--path-label','reserve','--runs','2','--browser-sandbox'],job['browserProbe'],160)
                    if browser.returncode:
                        raise ValueError('браузерная проверка не завершена')
                    samples = json.loads(browser.stdout)['samples']
                    final = queue(proc.pid)
                    if not final or final[:2] != initial[:2] or final[2] == before_browser[2]:
                        raise ValueError('прохождение испытательной очереди не подтверждено')
                    if any(not 200 <= (s.get('control_http') or 0) < 300 for s in samples):
                        details = ', '.join(control_failure(s) for s in samples if not 200 <= (s.get('control_http') or 0) < 300)
                        return result(False, False, 'Контроль HTTPS коротких проб · ' + details)
                    if len(samples) != 2:
                        return result(False, False, 'Нет двух коротких браузерных замеров')
                    ok = all(sample_ok(s) for s in samples)
                    detail = ('Все цели шлюза, YouTube и Discord подтверждены' if ok
                              else 'Успешные проверки из двух: HTTPS %d, Discord Hello %d, видео ≥5 с с адресом CDN %d' % (
                                  sum(200 <= (s.get('control_http') or 0) < 300 for s in samples),
                                  sum(s.get('discord_gateway') == 'hello' for s in samples),
                                  sum(s.get('playback') == 'playing' and s.get('continuous_seconds', 0) >= 5
                                      and bool(s.get('media_network', {}).get('peers')) for s in samples)))
                    if ok:
                        progress(job, 'Длительная проба · 90 секунд просмотра видео, CDN и Discord', 2, 3)
                        outcome = endurance_probe(job, python, client, proc, final)
                        outcome.setdefault('Stages', {})['yt_short'] = 'ok'
                        outcome['SiteOutcomes'] = score['Outcomes']
                        if checked.get('Screen'):
                            outcome['Screen'] = checked['Screen']
                            outcome['Detail'] += ' · ' + checked['Detail']
                        return outcome
                    required = 5
                    video_ok = all(s.get('playback') == 'playing' and s.get('continuous_seconds', 0) >= required
                                   and s.get('media_network', {}).get('peers') for s in samples)
                    discord_ok = all(s.get('discord_gateway') == 'hello' for s in samples)
                    focus = ''
                    if samples and not ok and video_ok != discord_ok:
                        focus = 'discord' if video_ok else 'video'
                    for observation in samples:
                        gap = observation.get('interruption', {})
                        if 'seconds' in gap and observation.get('playback') != 'playing':
                            detail += (f". Перерыв {gap['seconds']} с, буфер {gap['buffered_seconds']} с, "
                                       f"readyState {gap['ready_state']}, paused {gap['paused']}, seeking {gap['seeking']}, "
                                       f"последний HTTP CDN {observation['media_network'].get('last_http', 'нет ответа')}")
                            break
                    stages = {'yt_short': 'ok' if video_ok else 'fail', 'control': 'ok',
                              'dc_gateway': 'ok' if discord_ok else 'fail'}
                    return dict(result(False, bool(focus), detail), Focus=focus,
                                Stages=stages, SiteOutcomes=score['Outcomes'], Screen=checked.get('Screen'))
                finally:
                    subprocess.run(['nft','delete','table','inet',table],check=True)
            finally:
                if proc is not None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()


APPLICATION_FAILURES = {'http-451', 'timeout', 'connect-timeout', 'connect', 'tls',
                        'tcp-reset', 'tcp-refused', 'tls-timeout', 'response-timeout'}
APPLICATION_OUTCOMES = APPLICATION_FAILURES | {'responding', 'http-other', 'tls-certificate'}


def qualify_matrix(targets, sample, wait, repeated=None):
    if repeated is not None and (not repeated or len(repeated) > 4 or any(target not in targets for target in repeated)):
        raise ValueError('неверный список повторных прикладных проб')
    for round_index in range(3):
        if round_index:
            wait(15)
        for target in (targets if not round_index or repeated is None else repeated):
            observed = sample(target)
            if not observed['Measured'] or not observed['Passed']:
                return result(False, observed['Measured'], 'Совместная серия профилей прервана')
    if repeated is None or len(repeated) == len(targets):
        return result(True, True, 'Все профили прошли три совместные серии за 30 секунд')
    return result(True, True, f'Проверено профилей: {len(targets)} · ещё две серии для {len(repeated)} целей')


def qualify_application(job, probe, wait):
    direct, candidate, direct_samples, candidate_samples = [], [], [], []
    started = time.monotonic()
    def paired(passed, measured, detail):
        return dict(result(passed, measured, detail), Direct=direct, Candidate=candidate,
                    DirectSamples=direct_samples, CandidateSamples=candidate_samples,
                    ElapsedMS=int(1000 * (time.monotonic() - started)))
    for path in ('direct', 'candidate', 'candidate', 'candidate', 'direct'):
        if path == 'candidate' and direct in (['responding'], ['tls-certificate']):
            detail = 'Прямой контроль уже отвечает' if direct[0] == 'responding' else 'Прямой контроль: ошибка сертификата'
            return paired(False, True, detail)
        if path == 'candidate' and len(candidate) in (1, 2) and candidate[-1] != 'responding':
            return paired(False, True, 'Кандидат не прошёл прикладную пробу')
        if len(candidate) in (1, 2):
            wait(15)
        trial = probe(dict(job, plain=path == 'direct'))
        if not trial['Measured']:
            return paired(False, False, trial['Detail'])
        (direct if path == 'direct' else candidate).append(trial['AppOutcome'])
        if trial.get('AppSample'):
            (direct_samples if path == 'direct' else candidate_samples).append(trial['AppSample'])
    blocked = all(value in APPLICATION_FAILURES for value in direct)
    sustained = candidate == ['responding'] * 3
    return paired(blocked and sustained, True, 'Две прямые пробы и три пробы профиля за 30 секунд')


def service_target(target):
    if target in ('ytvideo', 'ytspeed'):
        return 'video'
    try:
        url = urlsplit(target)
        host = (url.hostname or '').lower().rstrip('.')
    except ValueError:
        return ''
    if url.scheme == 'https' and any(host == domain or host.endswith('.' + domain)
                                     for domain in ('youtube.com', 'googlevideo.com', 'ytimg.com')):
        return 'video'
    if url.scheme == 'https' and any(host == domain or host.endswith('.' + domain)
                                     for domain in ('discord.com', 'discord.gg', 'discordapp.com',
                                                    'discordapp.net', 'discord.media')):
        return 'discord'
    return ''


def qualify(job, probe=verify):
    # Preserve the first candidate's measurements across paired comparisons.
    # Neither a repeat nor the reference can contribute a successful stage.
    captured = {}
    def observe(config):
        report = probe(config)
        if config is job:
            if report.get('Screen'):
                captured['Screen'] = report['Screen']
            captured.update(Stages=report.get('Stages', {}),
                            SiteOutcomes=report.get('SiteOutcomes', report.get('Outcomes', [])))
        return report
    outcome = qualify_trial(job, observe)
    if not any(job.get(k) for k in ('compare', 'component', 'application', 'applications', 'networkScreen')):
        outcome.update(captured)
    return outcome


def discord_failure(report):
    sample = report.get('Screen') or {}
    plan = sample.get('Plan', 0)
    if (sample.get('Issue') or 'DNS' in sample.get('WebIssue', '')
            or sample.get('GatewayIssue') == 'DNS'):
        return ''
    if plan & 1 and sample.get('Hello') is False:
        return 'gateway'
    if plan & 32:
        for key in ('API', 'CDN'):
            if sample.get(key) is False:
                return key
    return ''


def qualify_trial(job, probe):
    started = time.monotonic()
    if job.get('rtc') or job.get('networkScreen') or job.get('blockcheck') or job.get('baselineCheck'):
        return probe(job)
    if job.get('application'):
        return qualify_application(job, probe, time.sleep)
    if job.get('applications'):
        return probe(job)
    if job.get('component'):
        candidate = dict(job, phase='Кандидат')
        reference = dict(job, args=job['baseline'], phase='Сравнение')
        first, second = (reference, candidate) if job.get('reverse') else (candidate, reference)
        a = probe(first)
        diagnostic = job['component'] == 'tcp' and bool(job.get('activeArgs'))
        if not a['Measured'] and not diagnostic and not a.get('OnlyTCP'):
            return result(False, False, first['phase'] + ' · ' + a['Detail'])
        if a.get('Player'):
            second['player'] = a['Player']
        b = probe(second)
        c, r = (b, a) if job.get('reverse') else (a, b)
        measured = c['Measured'] and r['Measured'] and (c['Passed'] or r['Passed'])
        detail = 'Кандидат: ' + c['Detail'] + ' · Сравнение: ' + r['Detail']
        if diagnostic:
            controls = [('Без обработки', dict(job, plain=True)),
                        ('Действующий профиль', dict(job, args=job['activeArgs']))]
            for label, config in (reversed(controls) if job.get('reverse') else controls):
                if not config.get('plain') and config['args'] in (candidate['args'], reference['args']):
                    obs = c if config['args'] == candidate['args'] else r
                else:
                    obs = probe(dict(config, phase=label))
                detail += ' · ' + label + ': ' + obs['Detail']
                if obs['Measured'] and obs['Passed'] and c['Measured']:
                    measured = True
        if job['component'] == 'quic' and c.get('OnlyTCP') and r.get('OnlyTCP'):
            return dict(result(False, False, detail + ' · Оба профиля получили видео по TCP, проверка HTTP/3 отложена'), QUICUnavailable=True)
        return result(c['Passed'] and measured, measured, detail)
    # Full candidates run the selected checks on their own nfqws2 process.
    # A cached quick browser result must never bypass this measurement.
    focus = None if job.get('networkPlan') else job.get('focus')
    if not job.get('compare') and job.get('baseline') and focus in ('video', 'discord'):
        quick = dict(job, screen=focus)
        first = probe(quick)
        if not first['Measured']:
            return first
        if not first['Passed']:
            base = probe(dict(quick, args=job['baseline'], phase='Действующий профиль'))
            if not base['Passed'] or not base['Measured']:
                return dict(result(False, False, 'Короткая проверка · действующий профиль также не подтвердил ' + focus),
                            Common=bool(base['Measured']), Stages={'yt_short' if focus == 'video' else 'dc_gateway': 'fail'})
            repeat = probe(dict(quick, phase='Повтор кандидата'))
            if not repeat['Measured']:
                return repeat
            if not repeat['Passed']:
                return dict(result(False, True, 'Короткая проверка: ' + focus + ' дважды не прошёл у кандидата, у действующего профиля прошёл'), Focus=focus, Paired=True, Stages={'yt_short' if focus == 'video' else 'dc_gateway': 'fail'})
    first = probe(job)
    if first.get('NetworkFailed'):
        stage = discord_failure(first)
        if not stage or not job.get('baseline') or job['baseline'] == job['args']:
            return first
        control = probe(dict(job, networkScreen=True, args=job['baseline'], phase='Действующий профиль'))
        if not control.get('Measured') or not control.get('Passed'):
            return dict(first, Common=discord_failure(control) == stage,
                        Detail=first['Detail'] + ' · Нет успешного контроля действующей стратегии')
        repeat = probe(dict(job, networkScreen=True, phase='Повтор кандидата'))
        if repeat.get('Measured') and discord_failure(repeat) == stage:
            return dict(first, Measured=True, Focus='discord', Paired=True,
                        Detail=first['Detail'] + ' · Сбой Discord повторился только у кандидата')
        return dict(first, Detail=first['Detail'] + ' · Сбой Discord не повторился')
    if (first.get('Focus') in ('discord', 'video') and first.get('Measured') and not first['Passed']
            and not job.get('compare') and not first.get('Outcomes')):
        focus = first['Focus']
        if not job.get('baseline') or job['baseline'] == job['args']:
            return result(False, False, first['Detail'] + ' · Нет сравнения с рабочим профилем')
        for label, args in [('Действующий профиль', job['baseline']), ('Повтор кандидата', job['args'])]:
            sample = probe(dict(job, screen=focus, args=args, phase=label))
            if not sample['Measured'] or sample['Passed'] != (args == job['baseline']):
                return dict(result(False, False, first['Detail'] + ' · Различие не подтверждено'),
                            Common=bool(sample['Measured'] and not sample['Passed']))
        return dict(first, Paired=True, Detail=first['Detail'] + ' · Сбой повторился только у кандидата')
    finding = first.get('EnduranceFinding')
    if (finding and job.get('baseline') and job['baseline'] != job['args']
            and not job.get('compare') and not job.get('enduranceOnly')):
        detail = first['Detail']
        for label, args in [('Действующий профиль', job['baseline']), ('Повтор кандидата', job['args'])]:
            # Leave room for setup, HTTPS/Discord and the full native observation
            # within the bootstrap worker's 810-second deadline.
            if time.monotonic() - started > 520:
                return dict(result(False, False, detail + ' · Сравнение отложено по лимиту времени'), RetryEndurance=True)
            observed = probe(dict(job, args=args, phase=label, enduranceOnly=True))
            detail += ' · ' + label + ': ' + observed['Detail']
            if label == 'Действующий профиль':
                if not (observed['Passed'] and observed['Measured']):
                    reason = ('Одинаковый исход на обоих профилях' if observed.get('EnduranceFinding') == finding
                              else 'Нет успешного контрольного измерения')
                    return dict(result(False, False, detail + ' · ' + reason), RetryEndurance=True)
            elif observed.get('EnduranceFinding') == finding:
                if finding == 'short_watchtime':
                    return dict(result(False, False, detail + ' · Повторно получен неполный отчёт просмотра'), RetryEndurance=True)
                return dict(result(False, True, detail + ' · Исход воспроизведён дважды только у кандидата'), Focus='video', Paired=True)
        return dict(result(False, False, detail + ' · Прежний исход при повторе не воспроизведён'), RetryEndurance=True)
    if job.get('compare') or not first.get('Outcomes') or first['Passed']:
        return first
    failed = [(target, reason) for target, ok, reason in
              zip(job['targets'], first['Outcomes'], first['Reasons']) if not ok]
    detail = 'Кандидат: ' + '; '.join(reason for _, reason in failed)
    services = [(target, reason) for target, reason in failed if service_target(target)]
    targets = [target for target, _ in services]
    if not targets:
        return result(False, not any('DNS' in reason for _, reason in failed), detail)
    if not job.get('baseline'):
        return result(False, False, detail + '. Сравнение с активным профилем недоступно.')
    paired = dict(job, compare=True, targets=targets, cdn=first.get('CDN', ''), player=first.get('Player', ''))
    base = probe(dict(paired, args=job['baseline'], phase='Действующий профиль'))
    if not base.get('Outcomes'):
        return result(False, False, detail + '. Нет измерения активного профиля.')
    # If discovery initially failed, reuse the endpoints discovered by the baseline.
    paired.update(cdn=base.get('CDN', ''), player=base.get('Player', ''))
    repeat = probe(dict(paired, phase='Повтор кандидата'))
    if not repeat.get('Outcomes'):
        return result(False, False, detail + '. Нет повторного измерения кандидата.')
    if any(len(report.get(field, [])) != len(targets) for report in (base, repeat)
           for field in ('Outcomes', 'Reasons')):
        return result(False, False, detail + '. Неполное парное измерение.')
    detail += '. Активный · ' + ', '.join(base['Reasons']) + '. Повтор кандидата · ' + ', '.join(repeat['Reasons'])
    confirmed = [service_target(target) for (target, initial), b, c, reason in
                 zip(services, base['Outcomes'], repeat['Outcomes'], repeat['Reasons'])
                 if b and not c and 'DNS' not in reason and 'DNS' not in initial]
    if not confirmed:
        detail += '. Различие не подтверждено, требуется повторное испытание.'
    focus = ''
    if len(confirmed) == len(failed) and set(confirmed) == {'discord'}:
        focus = 'discord'
    elif len(confirmed) == len(failed) and set(confirmed) == {'video'}:
        focus = 'player' if all(t == 'ytspeed' for t, _ in failed) else 'video'
    shared = not confirmed and any(not a and not b for a, b in zip(base['Outcomes'], repeat['Outcomes']))
    return dict(result(False, bool(confirmed), detail), Focus=focus, Paired=bool(confirmed), Common=shared)


if __name__ == '__main__':
    try:
        outcome = qualify(json.load(sys.stdin))
    except (ValueError, OSError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) else 'Проверьте доступность испытательной сети и её программ'
        outcome = result(False, False, detail)
    print(json.dumps(outcome))
