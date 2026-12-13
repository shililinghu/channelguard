import unittest
from types import SimpleNamespace
from unittest.mock import patch
from channelguard.integrations import OpenClawIntegration
from channelguard import wsl_helper


class IntegrationTests(unittest.TestCase):
    def test_service_restart_waits_for_node_and_inherited_environment(self):
        with patch.object(wsl_helper,'inspect',side_effect=[RuntimeError('Unexpected gateway runtime'),{'proxy_configured':False},{'proxy_configured':True}]),patch.object(wsl_helper.time,'sleep') as sleep:
            self.assertTrue(wsl_helper.wait_ready()['proxy_configured'])
            self.assertEqual(sleep.call_count,2)

    def test_wsl_address_accepts_powershell_scalar_array_and_wrapped_array(self):
        state=dict(host='192.0.2.1',peer='192.0.2.102')
        for addresses in ('192.0.2.1',['192.0.2.1'],{'value':['192.0.2.1'],'Count':1}):
            with self.subTest(addresses=addresses):
                integration=OpenClawIntegration(SimpleNamespace(data={}),SimpleNamespace(active={}))
                with patch('channelguard.integrations.wsl_call',return_value=state),patch('channelguard.integrations.ProxyBridge') as bridge:
                    bridge.return_value.port=12345
                    integration.prepare({'id':'direct'},{'configs':[{'InterfaceAlias':'vEthernet (WSL)','IPv4':addresses}]})
                    self.assertEqual(bridge.call_args.args[:3],('192.0.2.1',0,'192.0.2.102'))

    def test_restore_refreshes_changed_peer_without_restarting_gateway(self):
        channel={'id':'direct'}
        network={'configs':[{'InterfaceAlias':'vEthernet (WSL)','IPv4':'192.0.2.1'}]}
        store=SimpleNamespace(data={'integrations':{'openclaw':{'port':7536}}})
        integration=OpenClawIntegration(store,SimpleNamespace(active={}))
        boot=dict(host='192.0.2.1',peer='192.0.2.102',proxy_host='192.0.2.1',proxy_port=7536)
        reboot={**boot,'peer':'192.0.2.103'}
        with patch('channelguard.integrations.wsl_running',return_value=True),patch('channelguard.integrations.wsl_call',side_effect=[boot,reboot]),patch('channelguard.integrations.ProxyBridge') as bridge,patch.object(integration,'configure') as configure:
            bridge.return_value.host=boot['host']
            bridge.return_value.port=7536
            self.assertIsNone(integration.restore(channel,network))
            self.assertIsNone(integration.restore(channel,network))
            self.assertEqual(bridge.call_count,2)
            self.assertEqual(bridge.call_args.args[:3],(reboot['host'],7536,reboot['peer']))
            configure.assert_not_called()

    def test_restore_resynchronizes_stale_gateway_environment(self):
        channel={'id':'direct'}
        network={'configs':[{'InterfaceAlias':'vEthernet (WSL)','IPv4':'198.51.100.1'}]}
        integration=OpenClawIntegration(SimpleNamespace(data={}),SimpleNamespace(active={}))
        state=dict(host='198.51.100.1',peer='198.51.100.33',proxy_host='192.0.2.1',proxy_port=7536)
        with patch('channelguard.integrations.wsl_running',return_value=True),patch('channelguard.integrations.wsl_call',return_value=state),patch('channelguard.integrations.ProxyBridge') as bridge,patch.object(integration,'configure') as configure:
            bridge.return_value.port=7536
            integration.restore(channel,network)
            configure.assert_called_once_with(channel,network,'Ubuntu',state=state)

    def test_restore_does_not_start_stopped_wsl(self):
        integration=OpenClawIntegration(SimpleNamespace(data={}),SimpleNamespace(active={}))
        with patch('channelguard.integrations.wsl_running',return_value=False),patch('channelguard.integrations.wsl_call') as call:
            self.assertIsNone(integration.restore({'id':'direct'},{}))
            call.assert_not_called()

    def test_matching_lan_address_cannot_open_wsl_listener(self):
        integration=OpenClawIntegration(SimpleNamespace(data={}),SimpleNamespace(active={}))
        with patch('channelguard.integrations.wsl_call',return_value=dict(host='203.0.113.3',peer='203.0.113.4')),patch('channelguard.integrations.ProxyBridge') as bridge:
            with self.assertRaises(RuntimeError):
                integration.prepare({'id':'direct'},{'configs':[{'InterfaceAlias':'Wi-Fi','IPv4':'203.0.113.3'}]})
            bridge.assert_not_called()
