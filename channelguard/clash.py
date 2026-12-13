"""Local Clash Verge handoff. Only read the public listener settings."""
import os
import re
from pathlib import Path
import psutil
from .presets import probe_proxy

def inspect():
    path=Path(os.environ['APPDATA'])/'io.github.clash-verge-rev.clash-verge-rev'/'clash-verge.yaml'
    settings={}
    try:
        with path.open(encoding='utf-8-sig') as stream:
            for line in stream:
                match=re.fullmatch(r'(mode|mixed-port):\s*([a-zA-Z0-9]+)\s*',line)
                if match:settings[match[1]]=match[2]
                if len(settings)==2:break
        port=int(settings['mixed-port'])
        if not 0<port<65536:raise ValueError()
    except (OSError,KeyError,ValueError):
        return None,'未找到混合端口'
    try:
        owners={c.pid for c in psutil.net_connections('tcp') if c.status=='LISTEN' and c.laddr.ip in ('127.0.0.1','0.0.0.0') and c.laddr.port==port}
        if len(owners)!=1 or None in owners or psutil.Process(owners.pop()).name().lower() not in ('verge-mihomo.exe','verge-mihomo-alpha.exe'):
            return None,f'未发现 Clash 监听 · {port}'
    except (OSError,psutil.Error):
        return None,'无法确认端口归属'
    probe=probe_proxy('127.0.0.1',port)
    if probe.get('state')!='ready' or probe.get('protocol')!='socks5':
        return None,'SOCKS5 需要认证或不可用'
    mode={'rule':'规则','global':'全局','direct':'直连'}.get(settings.get('mode','').lower(),'自定义')
    return port,f'本机握手通过   /   {mode}模式'

def match_channel(channels,port):
    for c in channels:
        node=c.get('node') or {}
        if (port and node.get('server')=='127.0.0.1' and node.get('port')==port
                and node.get('type')=='socks5' and not node.get('username') and not c.get('interface')
                and c.get('discovery',{}).get('readiness','ready')=='ready'):
            return c
