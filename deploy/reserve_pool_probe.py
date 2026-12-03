"""Check one profile inside the administrator's dedicated, routed test namespace."""
from contextlib import contextmanager, nullcontext
import json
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


def endurance_probe(job, python, client, proc, initial):
    with progress_channel(job) as fds:
        command = [python, '-', '--video-id', 'aqz-KE-bpKQ', '--discord', '--control',
                   'https://example.com', '--path-label', 'reserve', '--runs', '1',
                   '--continuous-seconds', '90', '--browser-sandbox']
        if fds:
            command.extend(['--reserve-progress-fd', str(fds[0])])
        endurance = client(command, job['browserProbe'], 155, pass_fds=fds)
    if endurance.returncode:
        raise ValueError('Длительная проверка браузера не завершена')
    sample, = json.loads(endurance.stdout)['samples']
    end = queue(proc.pid)
    if not end or end[:2] != initial[:2] or end[2] == initial[2]:
        raise ValueError('Длительная проверка не подтверждена испытательной очередью')
    if not 200 <= (sample.get('control_http') or 0) < 300:
        return sample, dict(result(False, False, 'Контроль HTTPS длительной проверки · ' + control_failure(sample)), RetryEndurance=True)
    seconds = sample.get('continuous_seconds', 0)
    ok = sample_ok(sample) and seconds >= 90
    detail = (f"Длительная проверка: видео {seconds:g}/90 с, "
              f"CDN {'есть' if sample.get('media_network', {}).get('peers') else 'нет'}, "
              f"Discord {sample.get('discord_gateway')}, HTTPS {sample.get('control_http')}")
    detail += transfer_detail(sample)
    player = sample.get('interruption', {}).get('player') or {}
    if player:
        detail += (f" · Позиция {player.get('time')} из {player.get('duration')} с, конец {player.get('ended')}, "
                   f"состояние плеера {player.get('playerState')}, доступность {player.get('playability')}, "
                   f"mediaError {player.get('mediaError')}, networkState {player.get('network')}")
    code = sample.get("player_error_code")
    if code:
        detail += " · Код плеера YouTube: " + code
    return sample, dict(result(ok, True, detail), PlayerError=code)


def verify(job):
    if os.getpid() != 1 or os.readlink('/proc/self/ns/net') == job['parent']:
        raise ValueError('требуется отдельная сеть и PID namespace')
    if not re.fullmatch(r'[A-Za-z0-9_-]{11}', job['video']):
        raise ValueError('неверный ID контрольного ролика')
    for host in ('www.youtube.com', 'gateway.discord.gg', 'example.com'):
        try:
            socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror:
            raise ValueError('DNS испытательной сети не разрешает ' + host)
    phase = job.get('phase', 'Кандидат')
    progress(job, phase + ' · подготовка браузера и очереди')
    user = pwd.getpwnam('nobody')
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
        if not job.get('compare'):
            ready = client([python, '-c', 'from playwright.sync_api import sync_playwright\n'
                            'with sync_playwright() as p: p.chromium.launch(chromium_sandbox=True).close()'], '', 35)
            if ready.returncode:
                if 'No usable sandbox' in ready.stderr or 'Chromium sandboxing failed' in ready.stderr:
                    raise ValueError('Chromium не смог включить песочницу для nobody. Повторите установку испытательного браузера.')
                raise ValueError('Playwright и Chromium должны быть доступны пользователю nobody')
        queues = Path('/proc/net/netfilter/nfnetlink_queue')
        if queues.exists() and any(line.split()[:1] == ['200'] for line in queues.read_text().splitlines()):
            raise ValueError('очередь 200 испытательной сети уже занята')
        plain = job.get('plain') and job.get('component') == 'tcp'
        if plain:
            rules = rules.replace('queue num 200', 'counter')
        with (nullcontext(None) if plain else subprocess.Popen(['/opt/zapret2/nfq2/nfqws2', *job['args']], cwd='/opt/zapret2',
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)) as proc:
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
                    if job.get('enduranceOnly'):
                        progress(job, 'Действующий профиль · 90 секунд видео, CDN и Discord')
                        return endurance_probe(job, python, client, proc, initial)[1]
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
                              sample.get('playback') == 'playing' and bool(sample.get('media_network', {}).get('peers')))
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
                    if job.get('compare') or not score['Passed']:
                        return score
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
                    ok = len(samples) == 2 and all(sample_ok(s) for s in samples)
                    detail = ('Все цели шлюза, YouTube и Discord подтверждены' if ok
                              else 'Успешные проверки из двух: HTTPS %d, Discord Hello %d, видео ≥5 с с адресом CDN %d' % (
                                  sum(200 <= (s.get('control_http') or 0) < 300 for s in samples),
                                  sum(s.get('discord_gateway') == 'hello' for s in samples),
                                  sum(s.get('playback') == 'playing' and s.get('continuous_seconds', 0) >= 5
                                      and bool(s.get('media_network', {}).get('peers')) for s in samples)))
                    if ok:
                        progress(job, 'Длительная проба · 90 секунд непрерывного видео, CDN и Discord', 2, 3)
                        sample, outcome = endurance_probe(job, python, client, proc, final)
                        if not outcome['Measured']:
                            return outcome
                        ok, detail = outcome['Passed'], outcome['Detail']
                        samples = [sample]
                        required = 90
                    else:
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
                    return dict(result(ok, True, detail), Focus=focus, PlayerError=samples[0].get('player_error_code') if required == 90 else None,
                                CompareEndurance=required == 90 and not video_ok and discord_ok)
                finally:
                    subprocess.run(['nft','delete','table','inet',table],check=True)
            finally:
                if proc is not None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        proc.kill()


def qualify(job, probe=verify):
    if job.get('component'):
        candidate = dict(job, phase='Кандидат')
        reference = dict(job, args=job['baseline'], phase='Сравнение')
        first, second = (reference, candidate) if job.get('reverse') else (candidate, reference)
        a = probe(first)
        diagnostic = job['component'] == 'tcp' and bool(job.get('activeArgs'))
        if not a['Measured'] and not diagnostic:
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
        return result(c['Passed'] and measured, measured, detail)
    focus = job.get('focus')
    if not job.get('compare') and job.get('baseline') and focus in ('video', 'discord'):
        quick = dict(job, screen=focus)
        first = probe(quick)
        if not first['Measured']:
            return first
        if not first['Passed']:
            base = probe(dict(quick, args=job['baseline'], phase='Действующий профиль'))
            if not base['Passed']:
                return result(False, False, 'Короткая проверка: действующий профиль также не подтвердил ' + focus)
            repeat = probe(dict(quick, phase='Повтор кандидата'))
            if not repeat['Measured']:
                return repeat
            if not repeat['Passed']:
                return dict(result(False, True, 'Короткая проверка: ' + focus + ' дважды не прошёл у кандидата, у действующего профиля прошёл'), Focus=focus)
    first = probe(job)
    if first.get('CompareEndurance') and job.get('baseline') and not job.get('compare'):
        control = probe(dict(job, args=job['baseline'], enduranceOnly=True))
        detail = first['Detail'] + ' · Действующий профиль: ' + control['Detail']
        if first.get('PlayerError') and first['PlayerError'] == control.get('PlayerError') and not control['Passed']:
            return result(False, False, detail + ' · Одинаковый отказ плеера у кандидата и действующего профиля')
        if not control['Passed']:
            return result(False, False, detail + ' · Различие по длительной пробе не подтверждено')
        return dict(first, Detail=detail)
    if job.get('compare') or not first.get('Outcomes') or first['Passed']:
        return first
    failed = [(target, reason) for target, ok, reason in
              zip(job['targets'], first['Outcomes'], first['Reasons']) if not ok]
    detail = 'Кандидат: ' + '; '.join(reason for _, reason in failed)
    targets = [target for target, _ in failed if target in ('ytvideo', 'ytspeed')]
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
    detail += '. Активный: ' + '; '.join(base['Reasons']) + '. Повтор кандидата: ' + '; '.join(repeat['Reasons'])
    negative = any(b and not c and 'DNS' not in reason for b, c, reason in
                   zip(base['Outcomes'], repeat['Outcomes'], repeat['Reasons']))
    if not negative:
        detail += '. Различие не подтверждено; требуется повторное испытание.'
    return dict(result(False, negative, detail), Focus='video' if negative and len(failed) == 1 and failed[0][0] == 'ytvideo' else '')


if __name__ == '__main__':
    try:
        outcome = qualify(json.load(sys.stdin))
    except (ValueError, OSError, KeyError, IndexError, subprocess.SubprocessError) as exc:
        detail = str(exc) if isinstance(exc, ValueError) else 'Проверьте доступность испытательной сети и её программ'
        outcome = result(False, False, detail)
    print(json.dumps(outcome))
