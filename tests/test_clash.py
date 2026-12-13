"""Synthetic fixtures only. Never inspect the host's proxy settings."""
import unittest
from unittest.mock import mock_open, patch
from channelguard import clash


class ClashHandoff(unittest.TestCase):
    def test_invalid_listener_does_not_probe(self):
        with patch('pathlib.Path.open', mock_open(read_data='mixed-port: 65536\n')), \
                patch.object(clash, 'probe_proxy') as probe:
            self.assertIsNone(clash.inspect()[0])
            probe.assert_not_called()

    def test_unavailable_config_is_optional(self):
        with patch('pathlib.Path.open', side_effect=FileNotFoundError):
            self.assertIsNone(clash.inspect()[0])

    def test_only_ready_local_channel_matches(self):
        node = dict(type='socks5', server='127.0.0.1', port=1080)
        valid = dict(node=node)
        others = [
            dict(node=dict(node, server='192.0.2.1')),
            dict(node=dict(node, username='example')),
            dict(node=node, interface='example'),
            dict(node=node, discovery=dict(readiness='offline')),
        ]
        self.assertIs(clash.match_channel(others + [valid], 1080), valid)
        self.assertIsNone(clash.match_channel([valid], 1081))
