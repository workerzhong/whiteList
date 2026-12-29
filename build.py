"""Build both clients from the original policy and optional upstream domains."""

import re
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

def build(groups):
    base = list(read_rules('base.list'))
    custom = list(read_rules('custom.list'))
    pos = base.index('DOMAIN-SUFFIX,cn,DIRECT')
    base[pos:pos] = groups['DIRECT']
    base = groups['REJECT'] + base
    rules = {}
    for rule in custom + base:
        key, action = rule.rsplit(',', 1)
        rules.setdefault(key, action)
    result = [f'{k},{v}' for k,v in rules.items()]
    sr = [s.replace('IP-CIDR6,', 'IP-CIDR,') for s in result]
    files = {
        'white.yaml': ['allow-lan: false','ipv6: false','log-level: info','mixed-port: 7890','mode: rule','rules:'] + ['- '+s for s in result] + ['- MATCH,PROXY'],
        'white.conf': ['[General]', 'ipv6 = false', '', '[Rule]'] + sr + ['FINAL,PROXY']
    }
    Path('dist').mkdir(exist_ok=True)
    for name, lines in files.items():
        path = Path('dist') / name
        tmp = path.with_suffix('.tmp')
        tmp.write_text('\n'.join(lines)+'\n')
        tmp.replace(path)
    ads = [r for r in result[len(custom):] if r.startswith('DOMAIN-SUFFIX,') and r.endswith(',REJECT')]
    assert len(ads)>35000 and result[len(custom):len(custom)+len(ads)] == ads
    for name, entries in [('ads', ads), ('direct',groups['DIRECT'])]:
        payload = dict.fromkeys(r.split(',')[1] for r in entries)
        Path(f'public/{name}.yaml').write_text('payload:\n'+''.join('- +.'+d+'\n' for d in payload))
    panel = """rule-providers:
  wl-ads:
    type: http
    behavior: domain
    url: https://raw.githubusercontent.com/workerzhong/whiteList/main/public/ads.yaml
    path: ./ruleset/wl-ads.yaml
    interval: 86400
rules:
"""
    lines = custom + ['RULE-SET,wl-ads,REJECT'] + result[len(custom)+len(ads):] + ['MATCH,PROXY']
    panel += ''.join('- '+r+'\n' for r in lines)
    assert len(panel.encode()) < 2**21
    Path('dist/panel.yaml').write_text(panel)
    print(len(result)+1, 'rules per client')

if __name__ == '__main__':
    with urlopen(URL, timeout=60) as response:
        build(upstream(response.read().decode('utf-8-sig')))
