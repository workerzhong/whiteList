from pathlib import Path
from build import read_rules, DOMAIN

rules = Path('dist/white.yaml').read_text().splitlines()[1:]
assert rules.pop() == '- MATCH,PROXY'
rules = [r.removeprefix('- ') for r in rules]
mobile = Path('dist/white-full.conf').read_text().split('[Rule]\n')[1].splitlines()
assert mobile.pop() == 'FINAL,PROXY'
assert mobile == [r.replace('IP-CIDR6,', 'IP-CIDR,') for r in rules]
assert len(rules) > 35000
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
assert header == Path('dist/white-full.conf').read_text().split('[Rule]\n')[0]
settings = dict(line.split(' = ', 1) for line in header.strip().splitlines()[1:])
assert settings['ipv6'] == 'false' and settings['bypass-system'] == 'true'
assert settings['dns-server'] == 'https://dns.alidns.com/dns-query, https://doh.pub/dns-query'
assert '*.local' in settings['skip-proxy'].split(', ')
assert '100.64.0.0/10' in settings['bypass-tun'].split(',')
expanded = body.splitlines()
assert expanded.pop() == 'FINAL,PROXY'
assert sum(line.startswith('DOMAIN-SET,') for line in expanded) == 2
for name, action, minimum in [('ads','REJECT',35000),('direct','DIRECT',60000)]:
    i = panel.index(f'- RULE-SET,wl-{name},{action}')
    payload = Path(f'public/{name}.yaml').read_text().splitlines()[1:]
    assert len(payload) >= minimum and all(s.startswith('- +.') for s in payload)
    ref = f'DOMAIN-SET,https://raw.githubusercontent.com/workerzhong/whiteList/main/public/{name}.list,{action}'
    assert expanded.count(ref) == 1, ref
    j = expanded.index(ref)
    values = Path(f'public/{name}.list').read_text().splitlines()
    assert values == [s[3:] for s in payload], name
    assert len(set(values)) == len(values) >= minimum
    assert all(d.startswith('.') and DOMAIN.fullmatch(d[1:]) for d in values)
    expanded[j:j+1] = [f'DOMAIN-SUFFIX,{d[1:]},{action}' for d in values]
    panel[i:i+1] = ['- DOMAIN-SUFFIX,'+s[4:]+','+action for s in payload]
assert panel == ['- '+s for s in rules+['MATCH,PROXY']]
print('Verified provider expansion and panel size')
assert expanded == mobile, 'Shadowrocket DOMAIN-SET expansion differs from full configuration'
print('Verified expanded domain sets and full rule order')
