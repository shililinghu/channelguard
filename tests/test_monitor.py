import copy
import unittest
from channelguard.monitor import fingerprint,binding,environment_patch
from channelguard.storage import new_channel


def network(vpn=True):
    adapters=[{'Name':'WiFi','InterfaceDescription':'Intel Wi-Fi','Status':'Up','Guid':'one','Hardware':True}]
    configs=[{'InterfaceAlias':'WiFi','IPv4':['192.0.2.3'],'Gateway':['192.0.2.1']}]
    routes=[{'InterfaceAlias':'WiFi','DestinationPrefix':'0.0.0.0/0','NextHop':'192.0.2.1','RouteMetric':0}]
    if vpn:
        adapters.append({'Name':'newVPN','InterfaceDescription':'WireGuard VPN','Status':'Up','Guid':'two','Hardware':False})
        configs.append({'InterfaceAlias':'newVPN','IPv4':['198.51.100.2'],'Gateway':[]})
        routes.append({'InterfaceAlias':'newVPN','DestinationPrefix':'0.0.0.0/1','NextHop':'198.51.100.1','RouteMetric':0})
    return dict(adapters=adapters,configs=configs,routes=routes)


class MonitorTests(unittest.TestCase):
    def test_fingerprint_ignores_order_and_own_listener_but_detects_new_gateway(self):
        a=network();b=copy.deepcopy(a)
        b['adapters'].reverse();b['listeners']=[{'port':33333}]
        b['adapters'][0]['LinkSpeed']='10 Gbps'
        self.assertEqual(fingerprint(a),fingerprint(b))
        b['configs'][0]['Gateway']=['192.0.2.2']
        self.assertNotEqual(fingerprint(a),fingerprint(b))

    def test_missing_vpn_never_rebinds_to_wifi_or_system(self):
        c=new_channel();c.update(interface='oldVPN',network_role='vpn')
        self.assertIsNone(binding(c,network(False))[0])
        self.assertEqual(binding(c,network())[0],'newVPN')

    def test_multiple_vpns_require_choice(self):
        info=network();info['adapters'].append(dict(info['adapters'][1],Name='otherVPN',Guid='third'))
        info['configs'].append(dict(info['configs'][1],InterfaceAlias='otherVPN'))
        info['routes'].append(dict(info['routes'][1],InterfaceAlias='otherVPN'))
        c=new_channel();c.update(network_role='vpn',interface='old')
        self.assertIsNone(binding(c,info)[0])
        c['interface']='newVPN'
        self.assertEqual(binding(c,info)[0],'newVPN')

    def test_observed_environment_keeps_unknown_language_and_rejects_bad_timezone(self):
        self.assertEqual(environment_patch({'country':'US','timezone':'America/New_York'}),
            {'expected_country':'US','locale':'en-US','timezone':'America/New_York'})
        self.assertEqual(environment_patch({'country':'ZZ'}),{'expected_country':'ZZ'})
        with self.assertRaises(Exception):environment_patch({'timezone':'MadeUp/Nowhere'})

class StartupRecoveryTests(unittest.TestCase):
    def test_retries_an_inactive_wifi_channel_when_adapter_and_engine_are_ready(self):
        from types import SimpleNamespace
        from unittest.mock import Mock,patch
        from channelguard.monitor import restore_channel
        engine=SimpleNamespace(active={},start=Mock(side_effect=[RuntimeError('busy'),{}]))
        channel={'id':'wifi','network_role':'direct','interface':'WLAN 2',
                 'discovery':{'managed':True,'readiness':'offline'}}
        with patch('channelguard.monitor.binding',side_effect=[(None,'network pending'),('WLAN 2',None),('WLAN 2',None)]):
            self.assertTrue(restore_channel(engine,channel,{})['paused'])
            engine.start.assert_not_called()
            self.assertTrue(restore_channel(engine,channel,{})['paused'])
            self.assertTrue(restore_channel(engine,channel,{})['started'])
        self.assertEqual(engine.start.call_count,2)
        self.assertEqual(engine.start.call_args.args[0]['discovery']['readiness'],'ready')
        self.assertEqual(channel['discovery']['readiness'],'offline')
