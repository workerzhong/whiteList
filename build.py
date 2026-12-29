"""Build a single-node routing policy from independently validated upstream snapshots."""

import re
from http.client import HTTPException
from pathlib import Path
from urllib.request import urlopen

URL = 'https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/master/sr_top500_whitelist_ad.conf'
DOMAIN = re.compile(r'[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+')

def upstream(data):
    section = ''
    ads = set()
    for raw in data.splitlines():
        line = raw.split('#')[0].strip()
        if line.startswith('['):
            section = line.lower()
        if section != '[rule]':
            continue
        parts = [p.strip() for p in line.split(',')]
        if len(parts) != 3:
            continue
        kind, name, action = parts
        action = action.upper()
        if kind == 'DOMAIN-SUFFIX' and action == 'REJECT' and DOMAIN.fullmatch(name):
            ads.add(f'DOMAIN-SUFFIX,{name.lower()},REJECT')
    return sorted(ads)

def read_rules(path):
    for raw in Path(path).read_text().splitlines():
        rule = raw.split('#')[0].strip().removeprefix('- ')
        if not rule:
            continue
        if rule.startswith(('IP-CIDR,','IP-CIDR6,')):
            rule = rule.removesuffix(',no-resolve')
        if not re.fullmatch(r'(DOMAIN(-SUFFIX|-KEYWORD)?|IP-CIDR6?|GEOIP),[A-Za-z0-9_./:-]+,(DIRECT|PROXY|REJECT)', rule):
            raise ValueError(rule)
        yield rule

RAW = 'https://raw.githubusercontent.com/'
SERVICES = {'openai':'openai.com', 'anthropic':'claude.ai', 'google-deepmind':'gemini.google.com',
            'google':'google.com', 'telegram':'telegram.org'}
SOURCES = {'johnshall': URL, 'china': RAW+'felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf',
           'apple': RAW+'felixonmars/dnsmasq-china-list/master/apple.china.conf',
           **{k: RAW+'v2fly/domain-list-community/master/data/'+k for k in SERVICES}}
LAN = {'192.168.0.0/16','172.16.0.0/12','10.0.0.0/8','127.0.0.0/8','::1/128','fe80::/10','fc00::/7'}

def parse(name, text):
    if name == 'johnshall':
        return upstream(text)
    rules = set()
    for line in text.splitlines():
        parts = line.split('#')[0].lower().split()
        if not parts:
            continue
        if name in ('china','apple'):
            if not parts[0].startswith('server=/'):
                continue
            domain = parts[0].split('/')[1]
            kind, action = 'DOMAIN-SUFFIX', 'DIRECT'
        else:
            if {'@cn','@ads','@telemetry'} & set(parts):
                continue
            domain = parts[0].removeprefix('full:')
            kind = 'DOMAIN' if parts[0].startswith('full:') else 'DOMAIN-SUFFIX'
            action = 'PROXY'
        if DOMAIN.fullmatch(domain):
            rules.add(f'{kind},{domain},{action}')
    return sorted(rules)

def validate(name, rules, old):
    if name == 'johnshall':
        if not 35000 <= len(rules) <= 130000 or not all(r.endswith(',REJECT') for r in rules):
            raise ValueError('invalid ad list')
    elif name == 'apple':
        domains = {r.split(',')[1] for r in rules}
        required = {'apps.apple.com','appldnld.apple.com','swcdn.apple.com'}
        broad = {'apple.com','icloud.com','mzstatic.com','cdn-apple.com'}
        if not 100 <= len(domains) <= 500 or not required <= domains or broad & domains:
            raise ValueError('invalid Apple CDN list')
    elif name == 'china':
        if not 70000 <= len(rules) <= 200000 or 'DOMAIN-SUFFIX,baidu.com,DIRECT' not in rules:
            raise ValueError('invalid domestic list')
    elif not 5 <= len(rules) <= 2500 or not any(r.endswith(','+SERVICES[name]+',PROXY') for r in rules):
        raise ValueError('missing service domains')
    if old and not .8*len(old) <= len(rules) <= 1.5*len(old):
        raise ValueError('abnormal size change')

def download(url):
    with urlopen(url,timeout=25) as response:
        raw = response.read(16*1024*1024)
        if len(raw) == 16*1024*1024:
            raise ValueError('oversize response')
        return raw.decode('utf-8-sig')

def refresh(name, path, fetch=download):
    old = list(read_rules(path)) if path.exists() else []
    if name == 'johnshall':
        old = [r for r in old if r.endswith(',REJECT')]
    try:
        rules = parse(name, fetch(SOURCES[name]))
        validate(name, rules, old)
    except (OSError, ValueError, EOFError, HTTPException) as exc:
        if not old:
            raise
        validate(name, old, [])
        print(f'::warning::{name} using snapshot ({type(exc).__name__})')
        return old, '沿用快照'
    path.write_text('\n'.join(rules)+'\n')
    return rules, '更新成功'

class Policy:
    def __init__(self):
        self.seen = {}
        self.conflicts = []
        self.keywords = []

    def add(self, rules, custom=False):
        result = []
        for rule in rules:
            kind, target, action = rule.split(',')
            key = (kind,target)
            matches = [self.seen.get(key)]
            if kind in ('DOMAIN','DOMAIN-SUFFIX'):
                labels = target.split('.')
                for i in range(len(labels)):
                    matches.append(self.seen.get(('DOMAIN-SUFFIX','.'.join(labels[i:]))))
                matches.extend(entry for keyword, entry in self.keywords if keyword in target)
            prior = min((m for m in matches if m),default=None)
            if prior:
                if custom:
                    raise ValueError(f'Unreachable custom rule {rule} after {prior[1]}')
                if prior[2] != action:
                    self.conflicts.append((rule,prior[1]))
                continue
            entry = (len(self.seen),rule,action)
            self.seen[key] = entry
            if kind == 'DOMAIN-KEYWORD':
                self.keywords.append((target,entry))
            result.append(rule)
        return result

# Shadowrocket network settings from Johnshall's sr_top500_whitelist_ad.conf.
SHADOWROCKET_GENERAL = """[General]
ipv6 = false
bypass-system = true
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, fe80::/10, fc00::/7, localhost, *.local, *.lan, *.internal, e.crashlytics.com, captive.apple.com, sequoia.apple.com, seed-sequoia.siri.apple.com, *.ls.apple.com
bypass-tun = 10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,233.252.0.0/24,224.0.0.0/4,255.255.255.255/32,::1/128,::ffff:0:0/96,::ffff:0:0:0/96,64:ff9b::/96,64:ff9b:1::/48,100::/64,2001::/32,2001:20::/28,2001:db8::/32,2002::/16,3fff::/20,5f00::/16,fc00::/7,fe80::/10,ff00::/8
dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
"""


def build(data, report):
    policy = Policy()
    lan = [f"IP-CIDR{'6' if ':' in cidr else ''},{cidr},DIRECT" for cidr in sorted(LAN)]
    flat, panel, providers = [], [], []
    external = []
    def add(entries, provider=None, custom=False):
        accepted = policy.add(entries, custom)
        accepted = [r+',no-resolve' if r.startswith(('IP-CIDR,','IP-CIDR6,')) else r for r in accepted]
        flat.extend(accepted)
        if not provider:
            panel.extend(accepted)
            external.extend(accepted)
            return
        action = accepted[0].split(',')[2]
        assert all(r.startswith('DOMAIN-SUFFIX,') and r.endswith(','+action) for r in accepted)
        domains = ['.'+r.split(',')[1] for r in accepted]
        payload = ''.join('- +'+d+'\n' for d in domains)
        Path(f'public/{provider}.list').write_text('\n'.join(domains)+'\n')
        external.append(f'DOMAIN-SET,{RAW}workerzhong/whiteList/main/public/{provider}.list,{action}')
        Path(f'public/{provider}.yaml').write_text('payload:\n'+payload)
        providers.append(f"""  wl-{provider}:
    type: http
    behavior: domain
    url: {RAW}workerzhong/whiteList/main/public/{provider}.yaml
    path: ./ruleset/wl-{provider}.yaml
    interval: 86400
""")
        panel.append(f'RULE-SET,wl-{provider},{action}')
    add(read_rules('custom.list'),custom=True)
    add(lan)
    add(data['johnshall'],'ads')
    services = set(r for name in SERVICES for r in data[name])
    add(sorted(services,key=lambda r:(r.split(',')[1].count('.'),r)))
    # Explicit service exceptions must precede parent suffixes.
    add(['DOMAIN-SUFFIX,play.itunes.apple.com,PROXY',
         'DOMAIN-SUFFIX,bag.itunes.apple.com,PROXY',
         'DOMAIN-SUFFIX,news.iadsdk.apple.com,PROXY',
         'DOMAIN-SUFFIX,itunes.apple.com,DIRECT',
         'DOMAIN-SUFFIX,iadsdk.apple.com,DIRECT'])
    add(sorted(data['apple'],key=lambda r:(r.count('.'),r)))
    add(['DOMAIN-SUFFIX,cn,DIRECT'])
    add(sorted(set(data['china']),key=lambda r:(r.count('.'),r)), 'direct')
    add(['GEOIP,CN,DIRECT'])
    Path('dist').mkdir(exist_ok=True)
    for name, header, entries in [('panel','rule-providers:\n'+''.join(providers),panel),('white','',flat)]:
        text = header+'rules:\n'+''.join('- '+r+'\n' for r in entries)+'- MATCH,PROXY\n'
        Path(f'dist/{name}.yaml').write_text(text)
    for name, entries in [('white-full',flat), ('white',external)]:
        mobile = [r.replace('IP-CIDR6,','IP-CIDR,') for r in entries]
        Path(f'dist/{name}.conf').write_text(SHADOWROCKET_GENERAL + '\n[Rule]\n'+'\n'.join(mobile)+'\nFINAL,PROXY\n')
    report += [f'合计 {len(flat)+1} 条，含默认代理。',f'检测到 {len(policy.conflicts)} 条目标已被更高优先级的不同策略覆盖。以下按先命中规则和跳过规则列出。']
    report += [f'- 保留 `{winner}`，跳过 `{skipped}`' for skipped,winner in policy.conflicts]
    Path('report.md').write_text('\n\n'.join(report)+'\n')
    print('\n'.join(report[:len(SOURCES)+3]))

if __name__ == '__main__':
    from concurrent.futures import ThreadPoolExecutor
    data, report = {}, ['# 分流更新报告']
    with ThreadPoolExecutor(4) as pool:
        jobs = {k:pool.submit(refresh,k,Path('sources',k+'.list')) for k in SOURCES}
        for name, job in jobs.items():
            data[name], status = job.result()
            report.append(f'{name} · {len(data[name])} 条 · {status}')
    build(data,report)
