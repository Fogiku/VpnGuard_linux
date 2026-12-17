"""One isolated Discord bot connection. Input by pipe, no raw events in output."""
import errno
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import struct
import sys
import time

STEPS = ('bot_api gateway_dns gateway_tcp gateway_tls gateway_ws authorization gateway_ready '
         'permissions voice_state voice_server voice_dns voice_tcp voice_tls voice_ws '
         'voice_identify voice_ready udp_discovery select_protocol session_description '
         'dave rtc_connected stability disconnect cleanup').split()
MODES = ('aead_aes256_gcm_rtpsize', 'aead_xchacha20_poly1305_rtpsize')
ERROR = dict(bot_api='GATEWAY_TIMEOUT', gateway_dns='GATEWAY_DNS_FAILURE',
             gateway_tcp='GATEWAY_TIMEOUT', gateway_tls='GATEWAY_TLS_FAILURE',
             gateway_ws='GATEWAY_WS_FAILURE', authorization='GATEWAY_TIMEOUT',
             gateway_ready='GATEWAY_TIMEOUT', permissions='BOT_PERMISSION_ERROR',
             voice_state='VOICE_STATE_TIMEOUT', voice_server='VOICE_SERVER_UPDATE_TIMEOUT',
             voice_dns='VOICE_DNS_FAILURE', voice_tcp='VOICE_TCP_TIMEOUT', voice_tls='VOICE_TLS_FAILURE',
             voice_ws='VOICE_WS_FAILURE', voice_identify='VOICE_IDENTIFY_FAILURE',
             voice_ready='VOICE_READY_TIMEOUT', udp_discovery='UDP_DISCOVERY_TIMEOUT',
             select_protocol='SELECT_PROTOCOL_FAILURE', session_description='SESSION_DESCRIPTION_TIMEOUT',
             dave='DAVE_NEGOTIATION_FAILURE', stability='RTC_UNSTABLE', disconnect='RTC_DISCONNECTED')


class Failure(Exception):
    pass


def require(condition, code='TEST_ENVIRONMENT_ERROR'):
    if not condition:
        raise Failure(code)


def endpoint(value, report=None):
    """Keep the numeric routing path on the WebSocket only, never in DNS or logs."""
    def check(ok, reason):
        if not ok:
            if report is not None:
                report['Cause'] = reason
            raise Failure('VOICE_SERVER_INVALID')

    check(isinstance(value, str) and 0 < len(value) <= 320 and value.isascii()
          and all(32 < ord(c) < 127 for c in value), 'ENDPOINT_FORMAT')
    if value[:6].lower() == 'wss://':
        value = value[6:]
    check('://' not in value, 'ENDPOINT_SCHEME')
    check(not any(c in value for c in '@?#\\%'), 'ENDPOINT_FORMAT')
    authority, _, route = value.partition('/')
    name, separator, raw_port = authority.partition(':')
    host = name.lower().removesuffix('.')
    check(len(host) <= 253 and re.fullmatch(
        r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+discord\.(?:media|gg|com)', host),
        'ENDPOINT_HOST')
    port = 443
    if separator:
        check(re.fullmatch(r'[0-9]{1,5}', raw_port) and 0 < int(raw_port) <= 65535, 'ENDPOINT_PORT')
        port = int(raw_port)
    if route:
        check(re.fullmatch(r'[1-9][0-9]{0,19}/?', route) and int(route.rstrip('/')) < 2**64,
              'ENDPOINT_PATH')
    return host, port, '/' + route


class InvalidDiscovery(Failure):
    def __init__(self, reason):
        super().__init__('UDP_DISCOVERY_INVALID')
        self.reason = reason


def discovery_response(data, ssrc):
    if data[:2] != b'\x00\x02':
        raise InvalidDiscovery('UDP_OTHER')
    if len(data) != 74 or struct.unpack_from('!H', data, 2)[0] != 70:
        raise InvalidDiscovery('UDP_LENGTH')
    if data[4:8] != struct.pack('!I', ssrc):
        raise InvalidDiscovery('UDP_SSRC')
    try:
        field = data[8:72].split(b'\0', 1)[0].decode('ascii')
        if '%' in field:
            raise ValueError
        addr = str(ipaddress.ip_address(field))
    except ValueError:
        raise InvalidDiscovery('UDP_ADDRESS') from None
    port, = struct.unpack('!H', data[-2:])
    if not port:
        raise InvalidDiscovery('UDP_PORT')
    return addr, port


def check_channel(guild, uid, channel):
    room = next((c for c in guild['channels'] if c['id'] == channel), None)
    require(room and room['type'] == 2, 'BOT_CONFIG_ERROR')
    require(not any(s.get('channel_id') == channel or s.get('user_id') == uid
                    for s in guild['voice_states']), 'BOT_CHANNEL_BUSY')
    member = next((m for m in guild['members'] if m['user']['id'] == uid), None)
    require(member, 'BOT_PERMISSION_ERROR')
    roles = set(member['roles'])
    roles.add(guild['id'])
    perms = 0
    for role in guild['roles']:
        if role['id'] in roles:
            perms |= int(role['permissions'])
    if perms & 8:
        return
    for group in ({guild['id']}, roles - {guild['id']}, {uid}):
        allow = deny = 0
        for row in room['permission_overwrites']:
            if row['id'] in group:
                allow |= int(row['allow'])
                deny |= int(row['deny'])
        perms = (perms & ~deny) | allow
    require(perms & (1 << 10) and perms & (1 << 20), 'BOT_PERMISSION_ERROR')


def http_status(status, retry, report):
    if status == 429:
        try:
            report['Retry'] = max(60, int(float(retry)) + 1)
        except (ValueError, TypeError, OverflowError):
            report['Retry'] = 300
        raise Failure('DISCORD_RATE_LIMIT')
    if status >= 500:
        raise Failure('DISCORD_SERVICE_ERROR')


class Socket:
    """Gateway v10 or Voice v8. The polling loop services both sockets."""
    def __init__(self, ws, voice, report):
        self.ws, self.voice, self.report = ws, voice, report
        self.seq = -1 if voice else None
        self.next = self.pending = None
        self.acks = 0

    def send(self, op, data):
        self.ws.send(json.dumps(dict(op=op, d=data)))

    def heartbeat(self):
        if self.pending is not None:
            self.report['Cause'] = 'VOICE_HEARTBEAT' if self.voice else 'GATEWAY_HEARTBEAT'
            raise Failure('RTC_UNSTABLE' if self.voice else 'GATEWAY_TIMEOUT')
        self.pending = time.monotonic_ns() // 1000000
        if self.voice:
            self.send(3, dict(t=self.pending, seq_ack=self.seq))
        else:
            self.send(1, self.seq)
        self.next = time.monotonic() + self.period

    def poll(self, timeout):
        if self.next is not None and time.monotonic() >= self.next:
            self.heartbeat()
        try:
            raw = self.ws.recv(timeout=timeout)
        except TimeoutError:
            return
        if isinstance(raw, bytes):
            require(self.voice and len(raw) >= 3, 'DAVE_NEGOTIATION_FAILURE')
            self.seq, op = struct.unpack_from('!HB', raw)
            return op, raw[3:], ''
        msg = json.loads(raw)
        op, data = msg['op'], msg.get('d')
        if msg.get('seq' if self.voice else 's') is not None:
            self.seq = msg['seq' if self.voice else 's']
        if op == (8 if self.voice else 10):
            require(not self.voice or data.get('v', 8) == 8, 'VOICE_VERSION_UNSUPPORTED')
            self.period = min(30, data['heartbeat_interval'] / 1000)
            require(self.period >= 1)
            self.heartbeat()
        elif op == (6 if self.voice else 11):
            if self.pending is not None and (not self.voice or data == self.pending or
                                              isinstance(data, dict) and data.get('t') == self.pending):
                self.pending = None
                self.acks += 1
                self.report['VoiceACK' if self.voice else 'GatewayACK'] = self.acks
        elif not self.voice and op == 1:
            self.heartbeat()
        elif not self.voice and op in (7, 9):
            raise Failure('DISCORD_SESSION_INVALID')
        return op, data, msg.get('t')


class Probe:
    def __init__(self, cfg):
        self.cfg = cfg
        self.start = time.monotonic()
        self.deadline = self.start + cfg['Timeout']
        self.report = dict(Status='ERROR', Code='', Protocol=8, Plugin='1',
                           Steps=[dict(Name=s, Status='SKIPPED', MS=0) for s in STEPS],
                           Audio='NOT_TESTED', Stream='NOT_TESTED', Sent=0, Received=0,
                           Unrelated=0, Malformed=0, Stale=0,
                           Reconnects=0, GatewayACK=0, VoiceACK=0, DAVE='NOT_TESTED')
        self.step = self.main = self.voice = self.udp = self.external = None
        self.joined = False
        self.identified_at = None
        self.guild, self.channel = cfg['Guild'], cfg['Channel']

    def enter(self, name):
        self.step = self.report['Steps'][STEPS.index(name)]
        self.then = time.monotonic()
        if self.cfg.get('ProgressFD') is not None:
            fd = self.cfg['ProgressFD']
            label = 'Discord RTC · ' + name
            if 'Host' in self.report:
                label += ' · ' + self.report['Host'] + ' UDP ' + str(self.report.get('Port', '—'))
            line = json.dumps(dict(Label=label, Done=STEPS.index(name), Total=len(STEPS))).encode()
            os.pwrite(fd, line, 0)
            os.ftruncate(fd, len(line))

    def done(self, status='PASS'):
        self.step.update(Status=status, MS=round((time.monotonic() - self.then) * 1000))
        self.step = None

    def left(self, limit=12):
        fd = self.cfg.get('ProgressFD')
        if fd is not None and os.fstat(fd).st_nlink == 0:
            raise Failure('CANCELLED')
        left = self.deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError
        return min(limit, left)

    def validate(self):
        self.enter('bot_api')
        api = http.client.HTTPSConnection('discord.com', timeout=self.left())
        try:
            api.request('GET', '/api/v10/users/@me', headers={
                'Authorization': 'Bot ' + self.cfg['Token'],
                'User-Agent': 'DiscordBot (https://github.com/Fogiku/VpnGuard_linux, 1.0)'})
            response = api.getresponse()
            http_status(response.status, response.getheader('Retry-After'), self.report)
            require(response.status != 401, 'BOT_AUTH_FAILED')
            require(response.status != 403, 'BOT_PERMISSION_ERROR')
            require(response.status == 200, 'BOT_API_UNAVAILABLE')
            me = json.loads(response.read(65536))
            require(me.get('bot') is True, 'BOT_AUTH_FAILED')
            self.uid = me['id']
        finally:
            api.close()
        self.done()

    def connect(self, host, port, voice, path='/'):
        from websockets.sync.client import connect
        key = 'voice' if voice else 'gateway'
        self.enter(key + '_dns')
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        public = [a for a in addresses if ipaddress.ip_address(a[4][0]).is_global]
        require(public, ERROR[key + '_dns'])
        info = dict(Host=host, Port=port, Answers=list(dict.fromkeys(a[4][0] for a in public))[:12])
        self.report['Voice' if voice else 'Gateway'] = info
        self.done()
        self.enter(key + '_tcp')
        for family, kind, proto, _, addr in public[:6]:
            sock = socket.socket(family, kind, proto)
            try:
                sock.settimeout(self.left(4))
                sock.connect(addr)
                break
            except OSError as exc:
                sock.close()
                last = exc
        else:
            raise last
        info.update(IP=addr[0], Family=6 if family == socket.AF_INET6 else 4)
        self.done()
        self.enter(key + '_tls')
        probe = self

        class TracedTLS(ssl.SSLContext):
            def wrap_socket(self, *args, **kwargs):
                secure = super().wrap_socket(*args, **kwargs)
                info.update(TLS=secure.version(), SNI=host)
                probe.done()
                probe.enter(key + '_ws')
                return secure

        tls = TracedTLS(ssl.PROTOCOL_TLS_CLIENT)
        tls.load_default_certs()
        url = f'wss://{host}:{port}{path}?' + ('v=8' if voice else 'v=10&encoding=json')
        ws = connect(url, sock=sock, ssl=tls, proxy=None, ping_interval=None, close_timeout=2,
                     open_timeout=self.left(), max_size=8 << 20, compression=None)
        self.done()
        return Socket(ws, voice, self.report)

    def event(self, voice=False):
        while True:
            delay = self.left(.2)
            if voice:
                event = self.main.poll(0)
                if event:
                    _, data, name = event
                    if name in ('VOICE_SERVER_UPDATE', 'VOICE_STATE_UPDATE') and data.get('guild_id') == self.guild:
                        if name == 'VOICE_SERVER_UPDATE':
                            raise Failure('VOICE_SERVER_CHANGED')
                        if data['user_id'] == self.uid:
                            require(data.get('channel_id') == self.channel, 'RTC_DISCONNECTED')
                        elif data.get('channel_id') == self.channel:
                            raise Failure('BOT_CHANNEL_BUSY')
            result = (self.voice if voice else self.main).poll(delay)
            if result:
                if voice and result[0] == 25:
                    self.external = result[1]
                return result
            if voice:
                return None, None, None

    def join(self):
        self.main = self.connect('gateway.discord.gg', 443, False)
        self.enter('authorization')
        require(self.event()[0] == 10, 'GATEWAY_WS_FAILURE')
        self.main.send(2, dict(token=self.cfg['Token'], intents=129,
                               properties=dict(os='linux', browser='VpnGuard', device='VpnGuard')))
        self.identified_at = time.monotonic()
        while True:
            _, ready, name = self.event()
            if name == 'READY':
                require(ready['user']['id'] == self.uid and ready['user'].get('bot'), 'BOT_AUTH_FAILED')
                break
        self.done()
        self.enter('gateway_ready')
        require(any(g['id'] == self.guild for g in ready['guilds']), 'BOT_CONFIG_ERROR')
        while True:
            _, guild, name = self.event()
            if name == 'GUILD_CREATE' and guild['id'] == self.guild:
                break
        self.done()
        self.enter('permissions')
        check_channel(guild, self.uid, self.channel)
        self.done()
        self.enter('voice_state')
        self.state(self.channel)
        self.joined = True
        self.done()
        self.enter('voice_server')
        session = server = None
        while not (session and server):
            _, data, name = self.event()
            if name not in ('VOICE_SERVER_UPDATE', 'VOICE_STATE_UPDATE') or data['guild_id'] != self.guild:
                continue
            if name == 'VOICE_SERVER_UPDATE':
                # Null revokes a previously assigned endpoint until Discord replaces it.
                server = data if data.get('endpoint') is not None else None
            elif name == 'VOICE_STATE_UPDATE' and data['user_id'] == self.uid:
                require(data.get('channel_id') == self.channel, 'BOT_PERMISSION_ERROR')
                session = data['session_id']
        host, port, path = endpoint(server['endpoint'], self.report)
        self.report['Routed'] = path != '/'
        self.report['Host'] = host
        self.done()
        self.voice = self.connect(host, port, True, path)
        self.enter('voice_identify')
        self.voice.send(0, dict(server_id=self.guild, user_id=self.uid, session_id=session,
                                token=server['token'], max_dave_protocol_version=1))
        self.done()
        self.enter('voice_ready')
        ready = None
        while not ready or self.voice.next is None:
            op, data, _ = self.event(True)
            if op == 2:
                ready = data
        ip = ipaddress.ip_address(ready['ip'])
        require(ip.is_global and 0 < ready['port'] <= 65535 and 0 < ready['ssrc'] < 2**32,
                'VOICE_READY_INVALID')
        self.report.update(IP=str(ip), Family=ip.version, Port=ready['port'])
        self.ssrc = ready['ssrc']
        self.done()
        self.enter('udp_discovery')
        self.udp = socket.socket(socket.AF_INET6 if ip.version == 6 else socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.connect((str(ip), ready['port']))
        self.mapping = addr, port = self.discover()
        self.done()
        self.enter('select_protocol')
        mode = next((m for m in MODES if m in ready['modes']), None)
        require(mode, 'SELECT_PROTOCOL_FAILURE')
        self.voice.send(1, dict(protocol='udp', data=dict(address=addr, port=port, mode=mode)))
        self.done()
        self.enter('session_description')
        while True:
            op, data, _ = self.event(True)
            if op == 4:
                break
        require(data['mode'] == mode and len(bytes(data['secret_key'])) == 32, 'SELECT_PROTOCOL_FAILURE')
        self.report['Mode'] = mode
        self.done()
        self.enter('dave')
        require(data.get('dave_protocol_version') == 1, 'DAVE_NEGOTIATION_FAILURE')
        import davey
        self.dave = davey.DaveSession(1, int(self.uid), int(self.channel))
        self.voice.ws.send(b'\x1a' + self.dave.get_serialized_key_package())
        while not self.external:
            self.event(True)
        self.dave.set_external_sender(self.external)
        # A dedicated empty channel has no peer to create a multi-member MLS group.
        require(self.dave.epoch == 0, 'DAVE_NEGOTIATION_FAILURE')
        self.report['DAVE'] = 'v1 · SOLO_PENDING'
        self.done()
        self.enter('rtc_connected')
        while not (self.main.acks and self.voice.acks):
            self.monitor()
        self.report['ConnectedMS'] = round((time.monotonic() - self.start) * 1000)
        self.done()

    def discover(self):
        # The connected socket filters the peer. Discovery has no nonce:
        # queued replies from a previous check cannot prove a fresh mapping.
        end = time.monotonic() + self.left(6)
        if self.report['Sent']:
            self.udp.setblocking(False)
            for _ in range(512):
                try:
                    self.udp.recv(2048)
                except BlockingIOError:
                    break
                self.report['Stale'] += 1
            else:
                self.report['Cause'] = 'UDP_PACKET_LIMIT'
                raise Failure('UDP_DISCOVERY_INVALID')
        self.udp.settimeout(self.left(6))
        self.udp.send(struct.pack('!HHI66x', 1, 70, self.ssrc))
        self.report['Sent'] += 1
        invalid = unrelated = ''
        for _ in range(512):
            try:
                remaining = min(self.left(6), end - time.monotonic())
                if remaining <= 0:
                    raise TimeoutError
                self.udp.settimeout(remaining)
                data = self.udp.recv(2048)
            except TimeoutError:
                if not (invalid or unrelated):
                    raise
                self.report['Cause'] = invalid or unrelated
                raise Failure('UDP_DISCOVERY_INVALID' if invalid else 'UDP_DISCOVERY_UNRELATED') from None
            try:
                result = discovery_response(data, self.ssrc)
            except InvalidDiscovery as exc:
                if exc.reason in ('UDP_OTHER', 'UDP_SSRC'):
                    unrelated = exc.reason
                    self.report['Unrelated'] += 1
                else:
                    invalid = exc.reason
                    self.report['Malformed'] += 1
                self.report['LastDrop'] = exc.reason
                continue
            self.report['Bytes'] = len(data)
            self.report['Received'] += 1
            return result
        self.report['Cause'] = 'UDP_PACKET_LIMIT'
        raise Failure('UDP_DISCOVERY_INVALID')

    def monitor(self):
        op, data, _ = self.event(True)
        if op == 11 and any(user != self.uid for user in data['user_ids']):
            raise Failure('BOT_CHANNEL_BUSY')
        if op in (21, 22, 24, 25, 27, 29, 30, 31):
            raise Failure('DAVE_NEGOTIATION_FAILURE')
        require(op not in (2, 4, 9), 'RTC_DISCONNECTED')

    def check_mapping(self):
        try:
            mapping = self.discover()
        except TimeoutError:
            self.report['Cause'] = 'UDP_RECHECK_TIMEOUT'
            raise
        if mapping != self.mapping:
            self.report['Cause'] = 'UDP_MAPPING_CHANGED'
            raise Failure('RTC_UNSTABLE')

    def stable(self):
        self.enter('stability')
        finish = self.then + self.cfg['Duration']
        self.deadline = finish + 9
        try:
            refresh = self.then + 20
            while time.monotonic() < finish:
                self.monitor()
                if refresh < finish - 5 and time.monotonic() >= refresh:
                    self.check_mapping()
                    refresh += 20
            # Verify the same UDP mapping at the end of the observation window.
            self.check_mapping()
            while self.voice.pending is not None or self.main.pending is not None:
                self.monitor()
            self.monitor()
        finally:
            self.report['StableMS'] = round((time.monotonic() - self.then) * 1000)
        self.done()

    def state(self, channel):
        self.main.send(4, dict(guild_id=self.guild, channel_id=channel, self_mute=True, self_deaf=True))

    def fail(self, exc):
        step = self.step['Name'] if self.step else ''
        code = 'TEST_ENVIRONMENT_ERROR'
        if isinstance(exc, Failure):
            code = exc.args[0]
        elif getattr(exc, 'rcvd', None):
            close = exc.rcvd.code
            self.report['Close'] = close
            code = {4008: 'DISCORD_RATE_LIMIT', 4017: 'DAVE_NEGOTIATION_FAILURE',
                    4014: 'BOT_PERMISSION_ERROR', 4004: 'DISCORD_SESSION_INVALID'}.get(close, 'RTC_DISCONNECTED')
            if not self.voice and close == 4004:
                code = 'BOT_AUTH_FAILED'
        elif hasattr(exc, 'response'):
            response = exc.response
            code = ERROR.get(step, code)
            try:
                http_status(response.status_code, response.headers.get('Retry-After'), self.report)
            except Failure as err:
                code = err.args[0]
        elif type(exc).__name__ in ('ConnectionClosedError', 'ConnectionClosedOK'):
            code = 'RTC_DISCONNECTED'
        elif isinstance(exc, OSError):
            code = ERROR.get(step, code)
            if step == 'stability' and isinstance(exc, TimeoutError) and not self.report.get('Cause'):
                self.report['Cause'] = 'STABILITY_TIMEOUT'
            if isinstance(exc, socket.gaierror):
                code = 'VOICE_DNS_FAILURE' if step.startswith('voice_') else 'GATEWAY_DNS_FAILURE'
            elif isinstance(exc, ssl.SSLError):
                self.report['TLSFailure'] = 'certificate' if isinstance(exc, ssl.SSLCertVerificationError) else 'handshake'
            elif exc.errno == errno.ECONNRESET:
                code = 'VOICE_TCP_RESET' if step.startswith('voice_') else 'GATEWAY_RESET'
            elif step in ('udp_discovery', 'stability'):
                if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH):
                    code = 'UDP_ROUTE_FAILURE'
                elif exc.errno == errno.ECONNREFUSED:
                    code = 'UDP_ICMP_ERROR'
                elif not isinstance(exc, TimeoutError):
                    code = 'UNKNOWN_FAILURE'
        elif step == 'dave':
            code = 'DAVE_NEGOTIATION_FAILURE'
        if self.step:
            self.done('FAIL')
        self.report.update(Code=code, Status='FAIL', Failed=step)

    def run(self):
        try:
            self.validate()
            self.join()
            self.stable()
            self.report['Status'] = 'PASS'
        except Exception as exc:
            self.fail(exc)
        finally:
            if self.joined:
                self.enter('disconnect')
                try:
                    self.state(None)
                    self.done()
                except Exception:
                    self.done('FAIL')
                    if self.report['Status'] == 'PASS':
                        self.report.update(Status='ERROR', Code='RTC_DISCONNECTED')
            self.enter('cleanup')
            for stream in (self.udp, self.voice and self.voice.ws, self.main and self.main.ws):
                if stream:
                    try:
                        stream.close()
                    except Exception:
                        self.report.update(Status='ERROR', Code='TEST_ENVIRONMENT_ERROR')
            self.done()
            if self.identified_at is not None:
                self.report['IdentifyAgeMS'] = int((time.monotonic() - self.identified_at) * 1000)
            self.report['TotalMS'] = round((time.monotonic() - self.start) * 1000)
        return self.report


if __name__ == '__main__':
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    print(json.dumps(Probe(json.load(sys.stdin)).run()))
