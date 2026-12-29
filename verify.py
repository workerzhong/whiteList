from pathlib import Path
from build import read_rules

rules = Path('dist/white.yaml').read_text().splitlines()[1:]
assert rules.pop() == '- MATCH,PROXY'
rules = [r.removeprefix('- ') for r in rules]
mobile = Path('dist/white.conf').read_text().split('[Rule]\n')[1].splitlines()
assert mobile.pop() == 'FINAL,PROXY'
assert mobile == [r.replace('IP-CIDR6,', 'IP-CIDR,') for r in rules]
assert len(rules) > 500
assert len(set(tuple(r.split(',')[:2]) for r in rules)) == len(rules)
custom = list(read_rules('custom.list'))
assert rules[:len(custom)] == [r+',no-resolve' if r.startswith(('IP-CIDR,','IP-CIDR6,')) else r for r in custom]
assert 'GEOIP,CN,DIRECT' in rules
assert 'IP-CIDR,192.168.0.0/16,DIRECT,no-resolve' in rules
assert all(r.endswith(',no-resolve') for r in rules if r.startswith('IP-CIDR'))
assert not any(r.startswith('IP-CIDR') and ',REJECT,' in r for r in rules[len(custom):])
print('Verified custom priority, unique keys, fallback and client parity')
panel = Path('dist/panel.yaml').read_text().split('\nrules:\n')[1].splitlines()
assert Path('dist/panel.yaml').stat().st_size < 2**21
header, body = Path('dist/white.conf').read_text().split('[Rule]\n')
assert header.startswith('[General]\n')
settings = dict(line.split(' = ', 1) for line in header.strip().splitlines()[1:])
assert settings['ipv6'] == 'false' and settings['bypass-system'] == 'true'
assert settings['dns-server'] == 'https://dns.alidns.com/dns-query, https://doh.pub/dns-query'
assert '*.local' in settings['skip-proxy'].split(', ')
assert '100.64.0.0/10' in settings['bypass-tun'].split(',')
assert 'DOMAIN-SET,' not in body and 'RULE-SET,' not in body
assert not any(r.endswith(',REJECT') for r in rules[len(custom):])
ref = '- RULE-SET,wl-direct,DIRECT'
if ref in panel:
    i = panel.index(ref)
    payload = Path('public/direct.yaml').read_text().splitlines()[1:]
    assert payload and all(s.startswith('- +.') for s in payload)
    panel[i:i+1] = ['- DOMAIN-SUFFIX,'+s[4:]+',DIRECT' for s in payload]
assert panel == ['- '+s for s in rules+['MATCH,PROXY']]
print('Verified inline Shadowrocket rules and expanded panel order')
