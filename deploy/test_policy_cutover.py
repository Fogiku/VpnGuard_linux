"""Forward established connections in a disposable Linux network namespace."""
import json
import os
import socket
import subprocess
import sys
import time
import unittest

from flow_snapshot import InstalledClassifier, reconcile_policy, snapshot, uncertain_dns, retain_pin, flow_identity, correct_fallback


def run(*args, data=None):
    return subprocess.check_output(args, input=data, text=True, timeout=8)


class PolicyCutoverTest(unittest.TestCase):
    def test_pin_admission(self):
        self.assertTrue(retain_pin({17}, 17, (18, 'automatic')))
        self.assertFalse(retain_pin({17}, 17, (31, 'revoked')))
        self.assertFalse(retain_pin({17}, 17, (20, 'local management bypass')))
        self.assertFalse(retain_pin(set(), 17, (18, 'manual')))
        self.assertFalse(retain_pin({18}, 17, (18, 'removed')))
        self.assertFalse(retain_pin({17}, 0, (18, 'unpinned')))

    def test_dpi_fallback_requires_confirmed_transition(self):
        candidate = {'until': time.time()+30, 'services': {'voice': True}}
        req = {'dpiFlows': {'key': candidate}, 'fallbackRules': {'all': True},
               'correctionRules': {'call': 'voice', 'music': 'audio'}}

        def check(key='key', pin=2, old=(2, 'all'), desired=(3, 'call'), reply=True):
            return correct_fallback(req, key, pin, old, desired, {'seenReply': reply})

        self.assertTrue(check())
        self.assertFalse(check(key='reused'))
        self.assertFalse(check(old=(2, 'personal')))
        self.assertFalse(check(pin=1))
        self.assertFalse(check(reply=False))
        self.assertFalse(check(desired=(2, 'call')))
        self.assertFalse(check(desired=(3, 'music')))
        self.assertFalse(check(desired=None))
        candidate['until'] = time.time()-1
        self.assertFalse(check())

    def test_dns_protection_respects_priority_and_membership(self):
        classifier = InstalledClassifier([{'set': {'name': 'c_profile', 'elem': ['10.0.0.2']}}])
        request = {'unresolved': {'dns': ['example.test']},
                   'order': {'personal': 0, 'dns': 1, 'fallback': 2},
                   'dnsMembers': {'dns': 'c_profile'}}
        self.assertTrue(uncertain_dns(request, classifier, '10.0.0.2', 'dns', 'fallback'))
        self.assertFalse(uncertain_dns(request, classifier, '10.0.0.2', 'dns', 'personal'))
        self.assertFalse(uncertain_dns(request, classifier, '10.0.0.3', 'dns', 'fallback'))

    def test_reverse_path_requires_admission_evidence(self):
        classifier = InstalledClassifier([])
        classifier.chains = {
            'classify': [{'expr': [{'jump': {'target': 'lan_verify'}}]},
                         {'expr': [{'jump': {'target': 'lan_access'}}]},
                         {'expr': [{'mangle': {'key': {'meta': {'key': 'mark'}}, 'value': 2}},
                                   {'return': None}], 'comment': 'profile'}],
            'lan_verify': [{'expr': [{'match': {'left': {'fib': {'result': 'type'}},
                                                'op': '==', 'right': 'local'}}, {'drop': None}]}],
        }
        self.assertIsNone(classifier.decide({}, 'lan'))
        self.assertEqual(classifier.decide({'verifiedIngress': True}, 'lan'), (2, 'profile'))
        classifier.chains['lan_access'] = [{'expr': [{'drop': None}], 'comment': 'denied'}]
        self.assertEqual(classifier.decide({'verifiedIngress': True}, 'lan'), (31, 'denied'))

    @unittest.skipUnless(os.environ.get('VPNGUARD_TEST_POLICY_CUTOVER') == '1', 'requires disposable Linux netns')
    def test_selective_nat_cutover(self):
        self.assertNotEqual(os.readlink('/proc/self/ns/net'), os.readlink('/proc/1/ns/net'))
        self.assertEqual(socket.if_nameindex(), [(1, 'lo')])
        run('ip', 'link', 'set', 'lo', 'up')
        run('sysctl', '-qw', 'net.ipv4.ip_forward=1')
        run('sysctl', '-qw', 'net.ipv4.conf.all.rp_filter=0')
        peers = {}
        for i, iface in enumerate(('wgtest', 'exit_a', 'exit_b'), 1):
            proc = subprocess.Popen(['unshare', '-n', 'sh', '-c', 'echo ready; exec sleep 120'], stdout=subprocess.PIPE)
            self.addCleanup(proc.stdout.close)
            self.addCleanup(proc.wait)
            self.addCleanup(proc.terminate)
            self.assertEqual(proc.stdout.readline(), b'ready\n')
            peers[iface] = ['nsenter', '-t', str(proc.pid), '-n']
            run('ip', 'link', 'add', iface, 'type', 'veth', 'peer', 'name', 'peer0', 'netns', str(proc.pid))
            run('ip', 'addr', 'add', f'10.123.{i}.1/24', 'dev', iface)
            run('ip', 'link', 'set', iface, 'up')
            run('sysctl', '-qw', f'net.ipv4.conf.{iface}.rp_filter=0')
            enter = peers[iface]
            run(*enter, 'ip', 'link', 'set', 'lo', 'up')
            run(*enter, 'ip', 'addr', 'add', f'10.123.{i}.2/24', 'dev', 'peer0')
            run(*enter, 'ip', 'link', 'set', 'peer0', 'up')
            run(*enter, 'ip', 'route', 'add', 'default', 'via', f'10.123.{i}.1')
            if i == 1:
                run(*enter, 'ip', 'addr', 'add', '10.123.1.3/32', 'dev', 'peer0')
            if i > 1:
                run(*enter, 'ip', 'addr', 'add', '198.51.100.9/32', 'dev', 'lo')
                run('ip', 'rule', 'add', 'fwmark', str(i), 'table', str(100+i))
                run('ip', 'route', 'add', 'default', 'via', f'10.123.{i}.2', 'table', str(100+i))
                server = subprocess.Popen(enter + [sys.executable, '-uc', ECHO, iface], stdout=subprocess.PIPE)
                self.addCleanup(server.stdout.close)
                self.addCleanup(server.wait)
                self.addCleanup(server.terminate)
                self.assertEqual(server.stdout.readline(), b'ready\n')
        client = subprocess.Popen(peers['wgtest'] + [sys.executable, '-uc', CLIENT], stdin=subprocess.PIPE,
                                  stdout=subprocess.PIPE, text=True)
        self.addCleanup(client.stdin.close)
        self.addCleanup(client.stdout.close)
        self.addCleanup(client.wait)
        self.addCleanup(client.terminate)

        def ask(op):
            client.stdin.write(op+'\n')
            client.stdin.flush()
            return client.stdout.readline().strip()

        scope = {'sources': {'10.123.1.2/32': 'wgtest', '10.123.1.3/32':'wgtest'}, 'local': ['10.123.1.1','10.123.2.1','10.123.3.1']}
        def policy(mark):
            run('nft', '-f', '-', data=RULES.replace('$MARK', str(mark)).replace('$PIN',str(mark << 16)))

        policy(2)
        self.assertEqual(ask('probe'), 'exit_a exit_a exit_a exit_a')
        # Check the real nft counters against one selected forwarded tuple.
        # Direct and zapret may share the same interface, so check the mark too.
        import session_path
        from unittest.mock import patch
        media = next(r for r in snapshot()['rows'] if r['source']=='10.123.1.2' and r['destinationPort']==443)
        for mark in (2, 3):
            with patch.object(session_path, 'time') as clock:
                clock.sleep.side_effect = lambda _: ask('probe')
                observed = session_path.run(dict(media, zapretMark=mark))
            self.assertEqual(len(observed['samples']), 6)
            for interval in observed['samples']:
                self.assertEqual(interval['zapretPackets'], int(mark == 2))
                self.assertEqual({(p['interface'], p['direction'], p['packets']) for p in interval['paths']},
                                 {('exit_a', 'original', 1), ('exit_a', 'reply', 1)})
                self.assertTrue(all(p['bytes'] > 0 for p in interval['paths']))
        self.assertNotIn('vg_session_', run('nft', 'list', 'tables'))
        original = {r['destinationPort']: r['conntrackId'] for r in snapshot()['rows'] if r['source']=='10.123.1.2'}
        peer_id = next(r['conntrackId'] for r in snapshot()['rows'] if r['source']=='10.123.1.3')
        planned = RULES.replace('$MARK', '3').replace('$PIN', str(3 << 16))
        auto = dict(scope, preservePins=[2, 3])
        before = reconcile_policy(dict(auto, prospective=planned))
        self.assertFalse(before['fence'])
        policy(3)
        self.assertEqual(reconcile_policy(auto, before)['removed'], 0)
        self.assertEqual(ask('probe'), 'exit_a exit_a exit_a exit_a')
        policy(2)
        before = reconcile_policy(dict(scope, prospective=planned))
        policy(3)
        run('nft', 'flush', 'chain', 'inet', 'vpnguard', 'classify')
        with self.assertRaisesRegex(ValueError, 'классификатор'):
            reconcile_policy(scope, before)
        policy(3)
        with self.assertRaisesRegex(ValueError, 'FIB'):
            reconcile_policy(dict(scope, expected={'3': 'exit_a'}), before)
        self.assertIn(original[443], {r['conntrackId'] for r in snapshot()['rows']})
        partial = reconcile_policy(dict(scope, unresolved={'media': ['example.test']}), before)
        self.assertEqual(partial['removed'], 1)  # Same matched rule, only the exit changed.
        self.assertEqual(ask('probe'), 'exit_b exit_a exit_a exit_a')
        before = reconcile_policy(scope)
        policy(2)
        self.assertEqual(reconcile_policy(scope, before)['removed'], 1)
        self.assertEqual(ask('probe'), 'exit_a exit_a exit_a exit_a')
        before = reconcile_policy(scope)
        policy(3)
        scope['expected'] = {'2': 'exit_a', '3': 'exit_b'}
        report = reconcile_policy(scope, before)
        self.assertEqual(report, {'removed':1,'expired':0,'unknown':0,'rules':{'media':1},
                                  'interfaces': {'media': ['exit_b']}})
        self.assertFalse(any(r['source']=='10.123.1.2' and r['destinationPort']==443 for r in snapshot()['rows']))
        self.assertEqual(ask('probe'), 'exit_b exit_a exit_a exit_a')
        after = {r['destinationPort']:r['conntrackId'] for r in snapshot()['rows'] if r['source']=='10.123.1.2'}
        self.assertIn(443, after)
        for port in (8443, 8080):
            self.assertEqual(original[port], after[port])
        self.assertEqual(reconcile_policy(scope,reconcile_policy(scope))['removed'],0)
        before = reconcile_policy(scope)
        policy(2)
        self.assertEqual(reconcile_policy(scope,before)['removed'],1)
        self.assertEqual(ask('probe'), 'exit_a exit_a exit_a exit_a')
        self.assertEqual(peer_id,next(r['conntrackId'] for r in snapshot()['rows'] if r['source']=='10.123.1.3'))

        # Only the classified 8443 flow used the old fallback. A 443 flow
        # with the same pin matched an explicit rule, and must stay put.
        policy(2)
        self.assertEqual(ask('probe'), 'exit_a exit_a exit_a exit_a')
        current = [r for r in snapshot()['rows'] if r['source'] == '10.123.1.2'
                   and r['destinationPort'] in (8443, 443)]
        self.assertEqual(len(current), 2)
        candidates = {flow_identity(r): {'until': time.time()+40, 'services': {'voice': True}}
                      for r in current}
        correction = dict(auto, fallbackRules={'fallback': True},
                          correctionRules={'media': 'voice'}, dpiFlows=candidates)
        until = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(time.time()+40))
        stage = planned.replace('udp dport 443', f'ct state new udp dport {{ 443, 8443 }} meta time < "{until}"')
        before = reconcile_policy(dict(correction, prospective=stage))
        self.assertEqual(len(before['fence']), 1)
        self.assertEqual(before['fence'][0][4], '8443')
        run('nft', '-f', '-', data=stage)
        self.assertEqual(reconcile_policy(correction, before)['rules'], {'media': 1})
        self.assertEqual(ask('probe'), 'exit_a exit_b exit_a exit_a')
        remaining = {r['conntrackId'] for r in snapshot()['rows']}
        self.assertIn(peer_id, remaining)
        self.assertIn(original[8080], remaining)

        before = reconcile_policy(scope)
        policy(2)
        self.assertEqual(reconcile_policy(scope, before)['removed'], 1)
        self.assertEqual(ask('probe'), 'exit_a exit_a exit_a exit_a')

        # A new unpinned NAT binding appeared after the first snapshot. Its
        # reply destination identifies the old egress even without a mark.
        def unpinned(mark):
            script = RULES.replace('$MARK', str(mark)).replace(' ct mark set $PIN', '')
            script = script.replace('udp dport 443', 'udp dport { 443, 9444, 9445 }')
            run('nft', '-f', '-', data=script)
        unpinned(2)
        before = reconcile_policy(scope)
        self.assertEqual(ask('late'), 'exit_a')
        unpinned(3)
        self.assertEqual(ask('fresh'), 'exit_b')
        concurrent = {r['destinationPort']: r['conntrackId'] for r in snapshot()['rows']}
        report = reconcile_policy(scope, before)
        remaining = {r['destinationPort']: r['conntrackId'] for r in snapshot()['rows']}
        self.assertEqual(report['unknown'], 0)
        self.assertEqual(report['rules'], {'media': 2})
        self.assertNotIn(9444, remaining, report)
        self.assertEqual(remaining[9445], concurrent[9445])
        self.assertEqual(ask('late'), 'exit_b')
        self.assertEqual(ask('probe'), 'exit_b exit_a exit_a exit_a')
        self.assertEqual(remaining[8080], original[8080])

        # A failed apply was rolled back before any unpinned NAT changed.
        unpinned(2)
        rollback = reconcile_policy(scope)
        unpinned(3)
        self.assertEqual(reconcile_policy(scope, rollback)['removed'], 0)
        self.assertIn(concurrent[9445], {r['conntrackId'] for r in snapshot()['rows']})


RULES = '''table inet vpnguard
delete table inet vpnguard
table inet vpnguard {
 set clients { type ipv4_addr; elements = { 10.123.1.2 } }
 chain classify {
 type filter hook prerouting priority mangle; policy accept;
 iifname != "wgtest" return
 ct mark & 0x00ff0000 { 0x00020000, 0x00030000 } meta mark set (ct mark & 0x00ff0000) >> 16 return
 ip saddr @clients ip daddr 198.51.100.0/24 udp dport 443 counter meta mark set $MARK ct mark set $PIN return comment "media"
 ip saddr 10.123.1.3 counter meta mark set 2 ct mark set 131072 return comment "other-profile"
 ip saddr @clients counter meta mark set 2 ct mark set 131072 return comment "fallback"
 }
 chain nat {
 type nat hook postrouting priority srcnat; policy accept;
 oifname { "exit_a", "exit_b" } masquerade
 }
}
'''

ECHO = """import socket,selectors,sys
sel=selectors.DefaultSelector()
for port in (443,8443,8080,9444,9445):
    udp=port!=8080
    s=socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM)
    s.bind(('198.51.100.9',port))
    if not udp: s.listen()
    sel.register(s,1,'udp' if udp else 'accept')
print('ready')
while True:
    for key,_ in sel.select():
        s=key.fileobj
        if key.data=='udp':
            _,peer=s.recvfrom(1024)
            s.sendto(sys.argv[1].encode(),peer)
        elif key.data=='accept': sel.register(s.accept()[0],1,'tcp')
        elif s.recv(16): s.sendall(sys.argv[1].encode())
        else: sel.unregister(s); s.close()
"""
CLIENT = """import socket,sys
sockets=[]
concurrent={}
for command in sys.stdin:
    name = command.strip()
    if name in ('late', 'fresh'):
        if name not in concurrent:
            s = socket.socket(type=socket.SOCK_DGRAM)
            s.settimeout(3)
            s.connect(('198.51.100.9', 9444 if name == 'late' else 9445))
            concurrent[name] = s
        concurrent[name].send(b'x')
        print(concurrent[name].recv(128).decode(), flush=True)
        continue
    if not sockets:
        for i,port in enumerate((443,8443,8080,443)):
            s=socket.socket(type=socket.SOCK_STREAM if port==8080 else socket.SOCK_DGRAM)
            s.bind((\x2710.123.1.3\x27 if i==3 else \x2710.123.1.2\x27,0))
            s.settimeout(3)
            s.connect(('198.51.100.9',port))
            sockets.append(s)
    answers=[]
    for s in sockets: s.send(b'x'); answers.append(s.recv(128).decode())
    print(' '.join(answers),flush=True)
"""
