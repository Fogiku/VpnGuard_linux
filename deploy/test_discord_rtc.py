"""Loopback transport + synthetic protocol events, never contact Discord."""
import importlib.util
import json
import socket
import struct
import threading
import unittest
from unittest.mock import patch, Mock

from discord_rtc import Probe, Failure, Socket, endpoint, discovery_response, check_channel, http_status, MODES


def guild():
    return dict(id='1', channels=[dict(id='2', type=2, permission_overwrites=[])],
                members=[dict(user=dict(id='3'), roles=[])], voice_states=[],
                roles=[dict(id='1', permissions=str(1024 + 1048576))])


class RTC(unittest.TestCase):
    def setUp(self):
        self.probe = Probe(dict(Guild='1', Channel='2', Token='synthetic', Timeout=10, Duration=0))

    def test_validate(self):
        self.assertEqual(endpoint('test.discord.media:2048'), ('test.discord.media', 2048, '/'))
        for value, expected in [
                ('test.discord.media', ('test.discord.media', 443, '/')),
                ('voice.discord.gg:443/', ('voice.discord.gg', 443, '/')),
                ('WSS://TEST.discord.media.:2087/123456789/', ('test.discord.media', 2087, '/123456789/')),
                ('seas.discord.media:443/123456789012345678', ('seas.discord.media', 443, '/123456789012345678'))]:
            self.assertEqual(endpoint(value), expected)
        for bad in ['localhost', 'discord.media.example.org', 'user@host.discord.gg', 'host.discord.media/foo']:
            with self.assertRaises(Failure):
                endpoint(bad)
        for value, cause in [
                (None, 'ENDPOINT_FORMAT'), ('', 'ENDPOINT_FORMAT'),
                ('ws://test.discord.media', 'ENDPOINT_SCHEME'),
                ('test.discord.media:65536', 'ENDPOINT_PORT'), ('test.discord.media:bad', 'ENDPOINT_PORT'),
                ('test.discord.media:0', 'ENDPOINT_PORT'), ('test.discord.media:', 'ENDPOINT_PORT'),
                ('test.discord.media.example.com', 'ENDPOINT_HOST'), ('127.0.0.1', 'ENDPOINT_HOST'),
                ('test..discord.media', 'ENDPOINT_HOST'), ('-host.discord.media', 'ENDPOINT_HOST'),
                ('test.discord.media/123?token=private', 'ENDPOINT_FORMAT'),
                ('test.discord.media/123#x', 'ENDPOINT_FORMAT'), ('test.discord.media/%2f', 'ENDPOINT_FORMAT'),
                ('test.discord.media/1\n', 'ENDPOINT_FORMAT'), ('test.discord.media//123', 'ENDPOINT_PATH'),
                ('test.discord.media/1/2', 'ENDPOINT_PATH'), ('test.discord.media/../1', 'ENDPOINT_PATH'),
                ('test.discord.media/18446744073709551616', 'ENDPOINT_PATH')]:
            report = {}
            with self.assertRaisesRegex(Failure, 'VOICE_SERVER_INVALID'):
                endpoint(value, report)
            self.assertEqual(report, {'Cause': cause})
        room = guild()
        check_channel(room, '3', '2')
        room['channels'][0]['permission_overwrites'] = [dict(id='1', deny='1024', allow='0')]
        with self.assertRaisesRegex(Failure, 'BOT_PERMISSION_ERROR'):
            check_channel(room, '3', '2')
        room['voice_states'].append(dict(channel_id='2'))
        with self.assertRaisesRegex(Failure, 'BOT_CHANNEL_BUSY'):
            check_channel(room, '3', '2')
        with self.assertRaisesRegex(Failure, 'BOT_CONFIG_ERROR'):
            check_channel(room, '3', '8')

    def test_no_secret_no_fake_success(self):
        for status, expected in [(401, 'BOT_AUTH_FAILED'), (403, 'BOT_PERMISSION_ERROR'),
                                 (429, 'DISCORD_RATE_LIMIT'), (503, 'DISCORD_SERVICE_ERROR')]:
            with patch('http.client.HTTPSConnection') as conn:
                response = conn.return_value.getresponse.return_value
                response.status = status
                response.getheader.return_value = '120'
                out = self.probe.run()
                self.assertEqual(out['Code'], expected)
                self.assertNotIn('synthetic', json.dumps(out))
                self.assertEqual(out['Steps'][1]['Status'], 'SKIPPED')
        with patch('http.client.HTTPSConnection', side_effect=TimeoutError):
            self.assertEqual(self.probe.run()['Code'], 'GATEWAY_TIMEOUT')
        with self.assertRaisesRegex(Failure, 'DISCORD_RATE_LIMIT'):
            http_status(429, '3600.2', self.probe.report)
        self.assertEqual(self.probe.report['Retry'], 3601)

    def test_real_udp_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
            srv.bind(('127.0.0.1', 0))
            srv.settimeout(3)
            client.connect(srv.getsockname())
            self.probe.udp, self.probe.ssrc = client, 123
            seen = []
            def respond():
                msg, addr = srv.recvfrom(1024)
                seen.append(msg)
                srv.sendto(struct.pack('!HHI64sH', 2, 70, 123, b'127.0.0.1', addr[1]), addr)
            t = threading.Thread(target=respond)
            t.start()
            self.assertEqual(self.probe.discover(), client.getsockname())
            t.join()
            self.assertEqual(seen, [struct.pack('!HHI66x', 1, 70, 123)])
            for bad in (seen[0], b'', struct.pack('!HHI64sH', 2, 70, 124, b'127.0.0.1', 44)):
                with self.assertRaises(Failure):
                    discovery_response(bad, 123)

    @unittest.skipUnless(importlib.util.find_spec('davey'), 'optional voice dependency')
    def test_solo_connection(self):
        import davey
        sender = b'\x40\x41' + davey.generate_p256_keypair().public + b'\x00\x01\x08' + bytes(8)
        def msg(op, d, name=''):
            return json.dumps(dict(op=op, d=d, t=name))
        hello = dict(heartbeat_interval=41000)
        api = Mock()
        api.status = 200
        api.read.return_value = b'{"id":"3","bot":true}'
        def stream(voice, events):
            ws = Mock()
            result = Socket(ws, voice, self.probe.report)
            def receive(timeout):
                if not events:
                    raise TimeoutError
                nxt = events.pop(0)
                return nxt if nxt else msg(6, result.pending)
            ws.recv.side_effect = receive
            return result
        main = stream(False, [msg(10, hello), msg(11, None),
                             msg(0, dict(user=dict(id='3', bot=True), guilds=[dict(id='1')]), 'READY'),
                             msg(0, guild(), 'GUILD_CREATE'),
                             msg(0, dict(guild_id='1', endpoint='old.discord.media', token='revoked'), 'VOICE_SERVER_UPDATE'),
                             msg(0, dict(guild_id='1', endpoint=None), 'VOICE_SERVER_UPDATE'),
                             msg(0, dict(guild_id='1', user_id='3', channel_id='2', session_id='opaque'), 'VOICE_STATE_UPDATE'),
                             msg(0, dict(guild_id='1', endpoint='test.discord.media', token='ephemeral'), 'VOICE_SERVER_UPDATE')])
        voice = stream(True, [msg(8, hello), None, msg(2, dict(ip='8.8.8.8', port=50000, ssrc=123, modes=MODES)),
                              b'\x00\x01\x19' + sender,
                              msg(4, dict(mode=MODES[0], secret_key=list(range(32)), dave_protocol_version=1))])
        with patch('http.client.HTTPSConnection') as conn, patch.object(Probe, 'connect', side_effect=[main, voice]), \
             patch('socket.socket') as udp:
            conn.return_value.getresponse.return_value = api
            packet = struct.pack('!HHI64sH', 2, 70, 123, b'127.0.0.1', 10001)
            udp.return_value.recv.side_effect = [packet, BlockingIOError, packet]
            r = self.probe.run()
            self.assertEqual(r['Status'], 'PASS', r)
            self.assertEqual([s['Name'] for s in r['Steps'] if s['Status'] != 'PASS'],
                             [p+'_'+s for p in ('gateway', 'voice') for s in ('dns','tcp','tls','ws')])
            self.assertEqual(r['Host'], 'test.discord.media')
            self.assertFalse(r['Routed'])
            self.assertEqual(r['Received'], 2)
            self.assertEqual(r['Audio'], 'NOT_TESTED')
            self.assertIsNone(json.loads(main.ws.send.call_args.args[0])['d']['channel_id'])
            for marker in ('synthetic', 'opaque', 'ephemeral', 'secret_key'):
                self.assertNotIn(marker, json.dumps(r))

    @unittest.skipUnless(importlib.util.find_spec('websockets') and importlib.util.find_spec('davey'),
                         'optional RTC dependencies')
    def test_solo_tls_gateways_and_udp_loopback(self):
        import davey
        import ssl
        import subprocess
        import tempfile
        from pathlib import Path
        from websockets.sync.server import serve
        from websockets.exceptions import ConnectionClosed

        sender = b'\x40\x41' + davey.generate_p256_keypair().public + b'\x00\x01\x08' + bytes(8)
        seen = []
        left = threading.Event()
        def gateway(ws):
            def send(op, data, name=None):
                ws.send(json.dumps(dict(op=op, d=data, t=name)))
            voice = 'v=8' in ws.request.path
            if voice:
                seen.append(ws.request.path)
            send(8 if voice else 10, dict(heartbeat_interval=1500))
            try:
                for raw in ws:
                    if isinstance(raw, bytes):
                        seen.append(('key', raw[0]))
                        continue
                    event = json.loads(raw)
                    op, data = event['op'], event['d']
                    if voice and op == 0:
                        send(2, dict(ip='127.0.0.1', port=udp.getsockname()[1], ssrc=17, modes=MODES))
                    elif voice and op == 1:
                        send(4, dict(mode=MODES[0], secret_key=list(range(32)), dave_protocol_version=1))
                        ws.send(b'\x00\x01\x19' + sender)
                    elif voice and op == 3:
                        send(6, dict(t=data['t']))
                    elif not voice and op == 1:
                        send(11, None)
                    elif not voice and op == 2:
                        send(0, dict(user=dict(id='3', bot=True), guilds=[dict(id='1')]), 'READY')
                        send(0, guild(), 'GUILD_CREATE')
                    elif op == 4 and data['channel_id']:
                        send(0, dict(guild_id='1', user_id='3', channel_id='2', session_id='opaque'), 'VOICE_STATE_UPDATE')
                        send(0, dict(guild_id='1', endpoint='test.discord.media:443/123456789012345678', token='ephemeral'), 'VOICE_SERVER_UPDATE')
                    elif op == 4:
                        left.set()
            except ConnectionClosed:
                pass

        def respond():
            for _ in range(2):
                packet, addr = udp.recvfrom(1024)
                seen.append(len(packet))
                if len([v for v in seen if v == 74]) == 2:
                    udp.sendto(b'other', addr)
                    udp.sendto(struct.pack('!HHI64sH', 2, 70, 18, b'127.0.0.1', addr[1]), addr)
                    udp.sendto(b'\x00\x02short', addr)
                udp.sendto(struct.pack('!HHI64sH', 2, 70, 17, b'127.0.0.1', addr[1]), addr)

        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            cert, key = str(Path(tmp)/'cert.pem'), str(Path(tmp)/'key.pem')
            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                            '-subj','/CN=test','-addext','subjectAltName=DNS:gateway.discord.gg,DNS:test.discord.media',
                            '-keyout',key,'-out',cert],check=True,capture_output=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            # Keep post-handshake TLS tickets out of the synchronous WS fixture.
            ctx.num_tickets = 0
            ctx.load_cert_chain(cert,key)
            udp.bind(('127.0.0.1', 0))
            udp.settimeout(12)
            with serve(gateway,'127.0.0.1',0,ssl=ctx) as server:
                target = server.socket.getsockname()
                getaddrinfo = socket.getaddrinfo
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                responder = threading.Thread(target=respond, daemon=True)
                responder.start()
                self.probe.cfg['Duration'] = 1.7
                try:
                    with patch('http.client.HTTPSConnection') as conn, \
                         patch('socket.getaddrinfo', side_effect=lambda *a, **k: getaddrinfo(*target, type=socket.SOCK_STREAM)), \
                         patch('ipaddress.IPv4Address.is_global', True), patch.dict('os.environ', {'SSL_CERT_FILE':cert}):
                        api = conn.return_value.getresponse.return_value
                        api.status = 200
                        api.read.return_value = b'{"id":"3","bot":true}'
                        r = self.probe.run()
                    # The listener and WebSocket handlers run on different threads.
                    # Closing the connection does not join the handler reading op 4.
                    if r['Status'] == 'PASS':
                        self.assertTrue(left.wait(timeout=3), 'gateway did not receive disconnect')
                finally:
                    server.shutdown()
                    thread.join()
                self.assertEqual(r['Status'], 'PASS', r)
                self.assertGreaterEqual(r['VoiceACK'], 2)
                self.assertTrue(all(s['Status']=='PASS' for s in r['Steps']))
                self.assertIn('/123456789012345678?v=8', seen)
                self.assertTrue(r['Routed'])
                self.assertEqual(r['Host'], 'test.discord.media')
                self.assertEqual(r['Voice']['SNI'], 'test.discord.media')
                self.assertNotIn('123456789012345678', json.dumps(r))
                self.assertIn(('key',26), seen)
                self.assertEqual(seen.count(74), 2)
                self.assertEqual((r['Unrelated'], r['Malformed'], r['Received']), (2, 1, 2))

    def test_discovery_recheck_diagnostics(self):
        def reply(ssrc=123, ip=b'127.0.0.1', port=9000):
            return struct.pack('!HHI64sH', 2, 70, ssrc, ip, port)
        for data, reason, code in [
                (b'other', 'UDP_OTHER', 'UDP_DISCOVERY_UNRELATED'),
                (reply(321), 'UDP_SSRC', 'UDP_DISCOVERY_UNRELATED'),
                (b'\x00\x02bad', 'UDP_LENGTH', 'UDP_DISCOVERY_INVALID'),
                (reply(ip=b'bad'), 'UDP_ADDRESS', 'UDP_DISCOVERY_INVALID'),
                (reply(port=0), 'UDP_PORT', 'UDP_DISCOVERY_INVALID')]:
            with self.subTest(reason=reason):
                p = Probe(self.probe.cfg)
                p.udp, p.ssrc = Mock(), 123
                p.report.update(Sent=1, Received=1)
                p.udp.recv.side_effect = [reply(), BlockingIOError, data, TimeoutError]
                with self.assertRaisesRegex(Failure, code):
                    p.check_mapping()
                self.assertEqual(p.report['Cause'], reason)
                self.assertEqual((p.report['Stale'], p.report['Sent'], p.report['Received']), (1, 2, 1))
                self.assertEqual(p.udp.send.call_count, 1)

    def test_fixed_deadline_and_packet_limit(self):
        p = self.probe
        p.udp, p.ssrc = Mock(), 123
        p.udp.recv.return_value = b'other'
        with patch('discord_rtc.time.monotonic', side_effect=[p.start+i*0.25 for i in range(40)]):
            with self.assertRaisesRegex(Failure, 'UDP_DISCOVERY_UNRELATED'):
                p.discover()
        self.assertLess(p.udp.recv.call_count, 15)
        self.assertEqual(p.udp.send.call_count, 1)
        p = Probe(self.probe.cfg)
        p.udp, p.ssrc = Mock(), 123
        p.udp.recv.return_value = b'other'
        with self.assertRaisesRegex(Failure, 'UDP_DISCOVERY_INVALID'):
            p.discover()
        self.assertEqual(p.report['Cause'], 'UDP_PACKET_LIMIT')
        self.assertEqual(p.udp.recv.call_count, 512)
        self.assertEqual(p.report['Received'], 0)

    def test_separate_heartbeat_mapping_and_recheck(self):
        voice = Socket(Mock(), True, self.probe.report)
        voice.period = 30
        voice.heartbeat()
        with self.assertRaisesRegex(Failure, 'RTC_UNSTABLE'):
            voice.heartbeat()
        self.assertEqual(self.probe.report['Cause'], 'VOICE_HEARTBEAT')
        self.probe.mapping = ('127.0.0.1', 10101)
        with patch.object(Probe, 'discover', return_value=('127.0.0.1', 10102)):
            with self.assertRaisesRegex(Failure, 'RTC_UNSTABLE'):
                self.probe.check_mapping()
        self.assertEqual(self.probe.report['Cause'], 'UDP_MAPPING_CHANGED')
        with patch.object(Probe, 'discover', side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                self.probe.check_mapping()
        self.assertEqual(self.probe.report['Cause'], 'UDP_RECHECK_TIMEOUT')

    def test_queue_and_lua_diagnostics(self):
        from reserve_pool_probe import rtc_coverage
        args = ['--payload=discord_ip_discovery']
        for final, packets, calls, expected in (
                ((0,0,9),0,0,'NFQUEUE_NOT_MATCHED'),
                ((0,0,8),2,2,'NFQUEUE_NOT_MATCHED'),
                ((0,0,9),2,0,'PROFILE_NOT_MATCHED'),
                ((1,0,9),2,1,'TEST_ENVIRONMENT_ERROR'),
                ((0,0,9),2,1,'UDP_DISCOVERY_TIMEOUT')):
            report = dict(Status='FAIL', Code='UDP_DISCOVERY_TIMEOUT', Sent=2)
            rtc_coverage(report,args,(0,0,7),final,None,packets,calls)
            self.assertEqual(report['Code'],expected)
            if expected != 'UDP_DISCOVERY_TIMEOUT':
                self.assertEqual(report['ObservedCode'],'UDP_DISCOVERY_TIMEOUT')
                self.assertEqual(report['Status'],'ERROR')
        report = dict(Status='PASS', Sent=2)
        rtc_coverage(report,[],(0,0,0xffffffff),(0,0,1),None,2,0)
        self.assertEqual(report['Queue'],'VERIFIED')
        self.assertEqual(report['Profile'],'NO_UDP_PROFILE')
        self.assertEqual(report['Status'],'PASS')
