"""Build a single-node routing policy from independently validated upstream snapshots."""

import re
from http.client import HTTPException
from pathlib import Path
from urllib.request import urlopen

URL = 'https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/master/sr_top500_whitelist_ad.conf'
DOMAIN = re.compile(r'[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+')

def upstream(data):
    section = ''
    groups = {'DIRECT': [], 'REJECT': []}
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
        if kind == 'DOMAIN-SUFFIX' and action in groups and DOMAIN.fullmatch(name):
            groups[action].append(f'{kind},{name.lower()},{action}')
    for action, low, high in [('DIRECT', 100, 1500), ('REJECT', 35000, 130000)]:
        if not low <= len(set(groups[action])) <= high:
            raise ValueError(f'Unexpected {action} count')
    return groups

def read_rules(path):
    for raw in Path(path).read_text().splitlines():
        rule = raw.split('#')[0].strip().removeprefix('- ')
        if not rule:
            continue
        if not re.fullmatch(r'(DOMAIN(-SUFFIX|-KEYWORD)?|IP-CIDR6?|GEOIP),[A-Za-z0-9_./:-]+,(DIRECT|PROXY|REJECT)', rule):
            raise ValueError(rule)
        yield rule

RAW = 'https://raw.githubusercontent.com/'
SERVICES = {'openai':'openai.com', 'anthropic':'claude.ai', 'google-deepmind':'gemini.google.com',
            'google':'google.com', 'telegram':'telegram.org'}
SOURCES = {'johnshall': URL, 'china': RAW+'felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf',
           **{k: RAW+'v2fly/domain-list-community/master/data/'+k for k in SERVICES}}
LAN = {'192.168.0.0/16','172.16.0.0/12','10.0.0.0/8','127.0.0.0/8','::1/128','fe80::/10','fc00::/7'}

def parse(name, text):
    if name == 'johnshall':
        groups = upstream(text)
        return sorted(set(groups['REJECT'])) + sorted(set(groups['DIRECT']))
    rules = set()
    for line in text.splitlines():
        parts = line.split('#')[0].lower().split()
        if not parts:
            continue
        if name == 'china':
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
        for action, floor in [('REJECT',35000),('DIRECT',100)]:
            count = sum(r.endswith(','+action) for r in rules)
            prev = sum(r.endswith(','+action) for r in old)
            if count < max(floor, prev*.8):
                raise ValueError('unexpected drop in '+action)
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
            prior = self.seen.get(key)
            if kind in ('DOMAIN','DOMAIN-SUFFIX'):
                labels = target.split('.')
                for i in range(len(labels)):
                    prior = prior or self.seen.get(('DOMAIN-SUFFIX','.'.join(labels[i:])))
                for keyword, decision in self.keywords:
                    if keyword in target:
                        prior = prior or decision
            if prior:
                if prior != action:
                    self.conflicts.append((target,prior,action))
                if not custom:
                    continue
                if key in self.seen:
                    raise ValueError('duplicate custom rule '+target)
            self.seen[key] = action
            if kind == 'DOMAIN-KEYWORD':
                self.keywords.append((target,action))
            result.append(rule)
        return result

def build(data, report):
    policy = Policy()
    base = list(read_rules('base.list'))
    lan = [r for r in base if r.split(',')[1] in LAN]
    geo = ['GEOIP,CN,DIRECT']
    rest = [r for r in base if r not in lan+geo]
    flat, panel, providers = [], [], []
    def add(entries, provider=None, custom=False):
        accepted = policy.add(entries, custom)
        flat.extend(accepted)
        if not provider:
            panel.extend(accepted)
            return
        action = accepted[0].split(',')[2]
        assert all(r.startswith('DOMAIN-SUFFIX,') and r.endswith(','+action) for r in accepted)
        payload = ''.join('- +.'+r.split(',')[1]+'\n' for r in accepted)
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
    add([r for r in data['johnshall'] if r.endswith(',REJECT')],'ads')
    add(r for r in rest if r.endswith(',REJECT'))
    services = set(r for name in SERVICES for r in data[name])
    add(sorted(services,key=lambda r:(r.split(',')[1].count('.'),r)))
    add(r for r in rest if not r.endswith(',REJECT'))
    direct = data['china']+[r for r in data['johnshall'] if r.endswith(',DIRECT')]
    add(sorted(set(direct),key=lambda r:(r.count('.'),r)), 'direct')
    add(geo)
    Path('dist').mkdir(exist_ok=True)
    for name, header, entries in [('panel','rule-providers:\n'+''.join(providers),panel),('white','',flat)]:
        text = header+'rules:\n'+''.join('- '+r+'\n' for r in entries)+'- MATCH,PROXY\n'
        Path(f'dist/{name}.yaml').write_text(text)
    mobile = [r.replace('IP-CIDR6,','IP-CIDR,') for r in flat]
    Path('dist/white.conf').write_text('[General]\nipv6 = false\n\n[Rule]\n'+'\n'.join(mobile)+'\nFINAL,PROXY\n')
    report += [f'合计 {len(flat)+1} 条，含默认代理。',f'检测到 {len(policy.conflicts)} 条目标已被更高优先级的不同策略覆盖。以下最多列出 30 条。']
    report += [f'- {d} 保留 {a}，跳过 {b}' for d,a,b in policy.conflicts[:30]]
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
