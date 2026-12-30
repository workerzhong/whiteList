from pathlib import Path
import json
from build import read_rules, selected_rules, Policy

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
panel = Path('dist/panel.yaml').read_text().splitlines()
assert panel.pop(0) == 'rules:'
assert Path('dist/panel.yaml').stat().st_size < 2**21
header, body = Path('dist/white.conf').read_text().split('[Rule]\n')
assert header.startswith('[General]\n')
settings = dict(line.split(' = ', 1) for line in header.strip().splitlines()[1:])
assert settings['ipv6'] == 'false' and settings['bypass-system'] == 'true'
assert settings['dns-server'] == 'https://dns.alidns.com/dns-query, https://doh.pub/dns-query'
assert settings['dns-direct-fallback-proxy'] == 'true'
assert '*.local' in settings['skip-proxy'].split(', ')
assert '100.64.0.0/10' in settings['bypass-tun'].split(',')
assert 'DOMAIN-SET,' not in body and 'RULE-SET,' not in body
state = json.loads(Path('sources/audit.json').read_text())
policy = Policy()
policy.add(custom, custom=True)
approved = policy.add(selected_rules(state))
assert [r for r in rules[len(custom):] if r.endswith(',REJECT')] == [
    r for r in approved if r.endswith(',REJECT')]
assert all(r in rules for r in approved)
for rule in approved:
    kind, host, action = rule.split(',')
    assert kind == 'DOMAIN'
    first = next(r for r in rules if r.startswith('DOMAIN,'+host+',') or
                 (r.startswith('DOMAIN-SUFFIX,') and ('.'+host).endswith('.'+r.split(',')[1])))
    assert first == rule
assert '*.ls.apple.com' not in settings['skip-proxy']
assert not any(r.startswith(('RULE-SET,','DOMAIN-SET,')) for r in rules)
assert not {'DOMAIN-KEYWORD,aws,PROXY','DOMAIN-KEYWORD,amazon,PROXY'}.intersection(rules)
assert not any('DOMAIN-SUFFIX,'+d+',DIRECT' in rules[len(custom):]
               for d in ('cnn.com','forms.gle','netlify.app','canva.com','blog.google'))
assert 'DOMAIN-SUFFIX,cn,DIRECT' in rules and rules[-1] == 'GEOIP,CN,DIRECT'
assert panel == ['- '+s for s in rules+['MATCH,PROXY']]
print('Verified both inline configurations and DNS bypass exclusions')
