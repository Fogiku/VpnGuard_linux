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
            with patch.object(paths, 'headers', return_value=(hdr,5000,3,False)), \
                    patch.object(paths, 'connections', side_effect=[(entries,False),([],True)]):
                return paths.measure(['lan'], flow.attributes, None, lambda: None)
        entry = (a,b,20<<16,0)
        data = sample([entry])
        row, = data['rows']
        self.assertEqual((row['tx'],row['rx'],row['asymmetric'],row['pin']), (1,0,1,20))
        self.assertEqual(data['unavailable'], [6])
        self.assertFalse(sample([entry, (a,b,0,1)])['rows'])
        self.assertFalse(sample([(a,b,0,1)])['rows'])
