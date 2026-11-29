import unittest
from reserve_pool_probe import sample_ok


class ReservePlaybackTests(unittest.TestCase):
    def test_requires_control_websocket_and_observed_media(self):
        sample = dict(control_http=204, discord_gateway='hello', playback='playing',
                      continuous_seconds=5, media_network={'peers': [{'protocol': 'h2'}]})
        self.assertTrue(sample_ok(sample))
        for field, value in [('control_http', 403), ('discord_gateway', 'timeout'),
                             ('playback', 'unconfirmed'), ('continuous_seconds', 4.9),
                             ('media_network', {'peers': []})]:
            with self.subTest(field=field):
                self.assertFalse(sample_ok(dict(sample, **{field: value})))
