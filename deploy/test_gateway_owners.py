import unittest
from flow_snapshot import label_gateway_sockets


class GatewayOwners(unittest.TestCase):
    def test_scoped_listener_and_connected_socket(self):
        listing = ('udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:(("resolver",pid=1,fd=2))\n'
                   'tcp ESTAB 0 0 10.1.1.1:32820 10.2.2.2:443 users:(("agent",pid=2,fd=3))')
        rows = [dict(protocol='udp', source='127.0.0.1', sourcePort=1024, destination=dst, destinationPort=53)
                for dst in ('127.0.0.53', '8.8.8.8')]
        rows.append(dict(protocol='tcp', source='10.1.1.1', sourcePort=32820, destination='10.2.2.2', destinationPort=443))
        label_gateway_sockets(rows, listing)
        self.assertEqual((rows[0]['gatewayProcess'], rows[0]['gatewayRole']), ('resolver', 'listener'))
        self.assertNotIn('gatewayProcess', rows[1])
        self.assertEqual(rows[2]['gatewayProcess'], 'agent')
