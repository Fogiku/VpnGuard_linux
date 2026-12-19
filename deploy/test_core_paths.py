import socket
import unittest
from unittest.mock import patch

import core_paths as paths
import flow_snapshot as flow


class TestCorePaths(unittest.TestCase):
    def test_header_bounds(self):
        data = bytearray(48)
        data[0], data[8], data[9] = 0x45, 50, 6
        data[24:28] = b'1234'
        self.assertEqual(paths.header(data, 0x0800)[2][-4:], b'1234')
        data[6] = 0x20
        self.assertIsNone(paths.header(data, 0x0800))
        data[0] = 0x60
        self.assertIsNone(paths.header(data, 0x86dd))
        data[6] = 17
        self.assertEqual(paths.header(data, 0x86dd)[0][2], 17)
        self.assertIsNone(paths.header(data[:47], 0x86dd))

    def test_pairs_require_order_hop_and_stamp(self):
        observed = [(0, False, 'lan', 50, b'a'), (.1, True, 'wan', 49, b'a'),
                    (.2, True, 'wan', 49, b'a'), (.3, False, 'lan', 50, b'b'),
                    (.4, True, 'wan', 50, b'b'), (.41, True, 'wan', 49, b'c'),
                    (.7, True, 'wan', 49, b'b'), (.8, False, 'lan', 50, b'b')]
        self.assertEqual(paths.pairs({1:observed}, 1, 1), {('lan','wan'):1})

    def test_nat_asymmetric_return_and_zones(self):
        src, dst, nat = [socket.inet_aton(x) for x in ('10.1.1.2','192.0.2.1','192.0.2.2')]
        a, b = (src,dst,17,b'aa',b'bb'), (dst,nat,17,b'bb',b'cc')
        hdr = {a:[(0,False,'lan',64,b'1')], paths.reverse(b):[(.05,True,'wan',63,b'1')],
               b:[(.1,False,'wan2',51,b'2')], paths.reverse(a):[(.15,True,'lan',50,b'2')]}
        def sample(entries):
            with patch.object(paths, 'headers', return_value=(hdr,dict(durationMs=5000,drops=3,capped=False))), \
                    patch.object(paths, 'connections', side_effect=[(entries,False),([],True)]):
                return paths.measure(['lan'], flow.attributes, None, lambda: None)
        entry = (a,b,20<<16,0)
        data = sample([entry])
        row, = data['rows']
        self.assertEqual((row['tx'],row['rx'],row['asymmetric'],row['pin']), (1,0,1,20))
        self.assertEqual(data['unavailable'], [6])
        self.assertFalse(sample([entry, (a,b,0,1)])['rows'])
        self.assertFalse(sample([(a,b,0,1)])['rows'])

    def test_both_families_fit_bounded_sample(self):
        def entries(version, size):
            length = 4 if version == 4 else 16
            rows = []
            for n in range(size):
                key = (bytes([n+1])*length, b'a'*length, 17, b'aa', b'bb')
                rows.append((key, paths.reverse(key), 0, 0))
            return rows

        for v4, v6, expected in [(64, 1, 63), (64, 64, 32), (1, 64, 1), (64, 0, 64)]:
            with self.subTest(v4=v4, v6=v6), patch.object(paths, 'headers', return_value=({}, {})), \
                    patch.object(paths, 'connections', side_effect=[(entries(4,v4),False),(entries(6,v6),False)]), \
                    patch.object(paths, 'pairs', return_value={('lan','wan'):1}):
                data = paths.measure(['lan'], None, None, lambda: None)
                self.assertEqual(len(data['rows']), 64)
                self.assertEqual(sum('.' in r['source'] for r in data['rows']), expected)
                self.assertEqual(data['truncated'], v4+v6 > 64)

    def test_socket_drain_and_statistics(self):
        with patch.object(paths.socket, 'socket') as create, patch.object(paths.select, 'select', return_value=([], [], [])), \
                patch.object(paths.time, 'monotonic', return_value=1):
            sock = create.return_value.__enter__.return_value
            sock.getsockopt.side_effect = [425984, 4194304, paths.struct.pack('=II', 4, 3)]
            sock.recvfrom.side_effect = [(bytes(12), ('lo', 0, 0)), BlockingIOError()]
            _, stats = paths.headers()
            sock.setblocking.assert_called_once_with(False)
            self.assertEqual(stats, dict(capped=False, headersRead=1, drops=3, socketPackets=4,
                                         receiveBufferBytes=4194304, durationMs=0, socketFilter=True))

    def test_denied_buffer_override_and_queue_windows(self):
        with patch.object(paths.socket,'socket') as create, patch.object(paths.select,'select',return_value=([],[],[])):
            sock = create.return_value.__enter__.return_value
            sock.getsockopt.side_effect = [425984, paths.struct.pack('=II', 0, 0)]
            sock.setsockopt.side_effect = [None, PermissionError(), None]
            sock.recvfrom.side_effect = BlockingIOError()
            samples = iter((1, 2))
            _, stats = paths.headers(queues=(lambda: next(samples), lambda num,a,b: (num,a,b)))
            self.assertEqual(stats['receiveBufferBytes'],425984)
            self.assertEqual(stats['queue208'], (208,1,2))
            self.assertEqual(stats['queue200'], (200,1,2))

    def test_stun_requires_selected_client_udp_port_and_resolved_target(self):
        def entry(source='10.1.1.2',target='192.0.2.9',proto=17,port=3478):
            key = (socket.inet_aton(source),socket.inet_aton(target),proto,b'aa',port.to_bytes(2,'big'))
            return key,paths.reverse(key),0,0
        data = [entry(),entry(source='10.1.1.3'),entry(target='192.0.2.8'),entry(proto=6),entry(port=3477)]
        with patch.object(paths,'headers',return_value=({},{})), patch.object(paths,'connections',return_value=(data,False)), \
                patch.object(paths,'pairs',return_value={('lan','wan'):1}):
            for targets,num in ((None,0),(['192.0.2.9'],1)):
                sample = paths.measure(['lan'],None,None,lambda:None,['10.1.1.2'],targets)
                self.assertEqual(len(sample['rows']),num)
