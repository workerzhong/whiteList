"""Build a single-node routing policy from independently validated upstream snapshots."""

import io
import re
import tarfile
from http.client import HTTPException
from pathlib import Path
from urllib.request import urlopen

URL = 'https://raw.githubusercontent.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/master/sr_top500_whitelist.conf'
DOMAIN = re.compile(r'[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)+')

def upstream(data):
    rules = []
    section = ''
    for raw in data.splitlines():
        line = raw.split('#')[0].strip()
        if line.startswith('['):
            section = line
        if section != '[Rule]' or not line or line.startswith(('[','RULE-SET,')):
            continue
        if line.upper() == 'FINAL,PROXY':
            return rules
        kind, target, action = line.split(',')
        if kind == 'IP-CIDR' and ':' in target:
            kind = 'IP-CIDR6'
        rule = f'{kind},{target},{action.upper()}'
        if not re.fullmatch(r'(DOMAIN(-SUFFIX|-KEYWORD)?|IP-CIDR6?|GEOIP),[A-Za-z0-9_./:-]+,(DIRECT|PROXY)', rule):
            raise ValueError(rule)
        rules.append(rule)
    raise ValueError('missing FINAL,PROXY')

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

# 每个分类指定一个必需域名。标记为整域的规则必须保留后缀语义。
DIRECT = {
    # 短视频、社区、音视频
    'douyin':'douyin.com', 'bytedance':'snssdk.com', 'xiaohongshu':'xiaohongshu.com',
    'sina':'weibo.com', 'zhihu':'zhihu.com', 'bilibili':'bilibili.com',
    'bilibili-cdn':'bilivideo.com', 'kuaishou':'kuaishou.com', 'iqiyi':'iqiyi.com',
    'youku':'youku.com',
    # 微信、搜索、电商、外卖和出行
    'tencent':'qq.com', 'baidu':'baidu.com', 'alibaba':'taobao.com', 'jd':'jd.com',
    'pinduoduo':'pinduoduo.com', 'meituan':'meituan.com', 'eleme':'ele.me',
    'amap':'amap.com', 'didi':'didichuxing.com', 'ctrip':'ctrip.com',
    # 办公与 AI
    'dingtalk':'dingtalk.com', 'feishu':'feishu.net', 'deepseek':'deepseek.com',
    'doubao':'doubao.com',
}
PROXY = {
    'openai':'openai.com', 'anthropic':'claude.ai', 'google-deepmind':'gemini.google.com',
    'google':'google.com', 'telegram':'telegram.org', 'twitter':'x.com',
    'youtube':'youtube.com', 'tiktok':'tiktok.com', 'instagram':'instagram.com',
    'facebook':'facebook.com', 'messenger':'messenger.com', 'threads':'threads.net',
    'whatsapp':'whatsapp.com', 'discord':'discord.com', 'reddit':'reddit.com',
    'pinterest':'pinterest.com', 'github':'github.com', 'github-copilot':'githubcopilot.com',
    'netflix':'netflix.com', 'spotify':'spotify.com', 'notion':'notion.so',
    'dropbox':'dropbox.com', 'perplexity':'perplexity.ai',
}
# 跨业务分类只接受列明的域名，避免引入云平台、海外业务或相似拼写域名。
LIMITED = {
    'bytedance': 'snssdk.com byteimg.com bytedance.com pstatp.com',
    'tencent': 'qq.com servicewechat.com tenpay.com gtimg.com idqqimg.com weixin.com',
    'alibaba': 'taobao.com taobaocdn.com alipay.com alipayobjects.com tmall.com',
    'baidu': 'baidu.com baidustatic.com baiduapp.com baiducontent.com',
    'jd': 'jd.com 360buyimg.com jdcdn.com',
    'sina': 'weibo.com sinaimg.com weibo.cn',
    'facebook': 'facebook.com facebook.net fbcdn.net fb.com',
    'instagram': 'instagram.com cdninstagram.com ig.me igcdn.com',
}
SERVICES = {**PROXY, **DIRECT}
V2_ARCHIVE = 'https://codeload.github.com/v2fly/domain-list-community/tar.gz/refs/heads/master'
SOURCES = ('johnshall', *SERVICES)
LAN = {'192.168.0.0/16','172.16.0.0/12','10.0.0.0/8','127.0.0.0/8','::1/128','fe80::/10','fc00::/7'}

def parse(name, text):
    if name == 'johnshall':
        return upstream(text)
    rules = set()
    direct = name in DIRECT
    excluded = {'@ads','@telemetry','@!cn' if direct else '@cn'}
    allowed = LIMITED.get(name,'').split()
    for line in text.splitlines():
        parts = line.split('#')[0].lower().split()
        if not parts:
            continue
        if excluded.intersection(parts[1:]):
            continue
        domain = parts[0].removeprefix('full:')
        kind = 'DOMAIN' if parts[0].startswith('full:') else 'DOMAIN-SUFFIX'
        if allowed and domain not in allowed:
            continue
        action = 'DIRECT' if direct else 'PROXY'
        if DOMAIN.fullmatch(domain):
            rules.add(f'{kind},{domain},{action}')
    return sorted(rules)

def filter_whitelist(rules):
    """Drop the trailing Top500 block, keeping the China suffix and GEOIP."""
    end = rules.index('GEOIP,CN,DIRECT')
    start = end
    while start and rules[start-1].startswith('DOMAIN-SUFFIX,') and rules[start-1].endswith(',DIRECT'):
        start -= 1
    if 'DOMAIN-SUFFIX,cn,DIRECT' not in rules[start:end] or start == 0:
        raise ValueError('unexpected Johnshall direct block')
    kept = rules[:start] + ['DOMAIN-SUFFIX,cn,DIRECT'] + rules[end:]
    return [r for r in kept if r.lower() not in {
        'domain-keyword,amazon,proxy', 'domain-keyword,aws,proxy'}]

def validate(name, rules, old):
    if name == 'johnshall':
        required = {'DOMAIN-SUFFIX,cn,DIRECT','GEOIP,CN,DIRECT',
                    'DOMAIN-SUFFIX,play.itunes.apple.com,PROXY'}
        if not 500 <= len(rules) <= 2000 or not required.issubset(rules) or any(r.endswith(',REJECT') for r in rules):
            raise ValueError('invalid whitelist')
        filtered = filter_whitelist(rules)
        if len(rules) - len(filtered) < 100:
            raise ValueError('unexpected Top500 block size')
    else:
        action = 'DIRECT' if name in DIRECT else 'PROXY'
        required = f'DOMAIN-SUFFIX,{SERVICES[name]},{action}'
        if not 1 <= len(rules) <= 2500 or required not in rules or any(
                not r.endswith(','+action) or not r.startswith(('DOMAIN,','DOMAIN-SUFFIX,'))
                for r in rules):
            raise ValueError('missing service domains or wrong action')
    if old and not .8*len(old) <= len(rules) <= 1.5*len(old):
        raise ValueError('abnormal size change')

def download(url):
    with urlopen(url,timeout=25) as response:
        raw = response.read(16*1024*1024)
        if len(raw) == 16*1024*1024:
            raise ValueError('oversize response')
        return raw

def load_categories():
    # 仅从一次下载中读取指定文件。各分类独立校验、独立回退。
    data = {}
    wanted = {'domain-list-community-master/data/'+k: k for k in SERVICES}
    try:
        with tarfile.open(fileobj=io.BytesIO(download(V2_ARCHIVE)),mode='r:gz') as archive:
            for member in archive:
                if member.name in wanted and member.isfile() and member.size <= 1024*1024:
                    data[wanted[member.name]] = archive.extractfile(member).read()
    except (OSError, ValueError, EOFError, HTTPException, tarfile.TarError) as exc:
        print(f'::warning::V2Fly archive unavailable ({type(exc).__name__})')
        return {}
    return data

def refresh(name, path, fetch):
    old = list(read_rules(path)) if path.exists() else []
    try:
        rules = parse(name, fetch(name))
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

# Shadowrocket network settings from Johnshall's sr_top500_whitelist.conf.
SHADOWROCKET_GENERAL = """[General]
ipv6 = false
bypass-system = true
skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, fe80::/10, fc00::/7, localhost, *.local, *.lan, *.internal, e.crashlytics.com, captive.apple.com, sequoia.apple.com, seed-sequoia.siri.apple.com
bypass-tun = 10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.0.2.0/24,192.88.99.0/24,192.168.0.0/16,198.18.0.0/15,198.51.100.0/24,203.0.113.0/24,233.252.0.0/24,224.0.0.0/4,255.255.255.255/32,::1/128,::ffff:0:0/96,::ffff:0:0:0/96,64:ff9b::/96,64:ff9b:1::/48,100::/64,2001::/32,2001:20::/28,2001:db8::/32,2002::/16,3fff::/20,5f00::/16,fc00::/7,fe80::/10,ff00::/8
dns-server = https://dns.alidns.com/dns-query, https://doh.pub/dns-query
dns-direct-fallback-proxy = true
"""


def build(data, report):
    policy = Policy()
    lan = [f"IP-CIDR{'6' if ':' in cidr else ''},{cidr},DIRECT" for cidr in sorted(LAN)]
    flat = []
    def add(entries, custom=False):
        for rule in policy.add(entries, custom):
            flat.append(rule+',no-resolve' if rule.startswith(('IP-CIDR,','IP-CIDR6,')) else rule)

    add(read_rules('custom.list'),custom=True)
    add(lan)
    for categories in (PROXY, DIRECT):
        services = set(r for name in categories for r in data[name])
        add(sorted(services,key=lambda r:(r.split(',')[1].count('.'),r)))
    # Preserve existing Apple exceptions before the upstream parent domains.
    add(['DOMAIN-SUFFIX,play.itunes.apple.com,PROXY',
         'DOMAIN-SUFFIX,bag.itunes.apple.com,PROXY',
         'DOMAIN-SUFFIX,news.iadsdk.apple.com,PROXY'])
    add(filter_whitelist(data['johnshall']))
    Path('dist').mkdir(exist_ok=True)
    inline = 'rules:\n'+''.join('- '+r+'\n' for r in flat)+'- MATCH,PROXY\n'
    for name in ('panel','white'):
        Path(f'dist/{name}.yaml').write_text(inline)
    mobile = [r.replace('IP-CIDR6,','IP-CIDR,') for r in flat]
    Path('dist/white.conf').write_text(SHADOWROCKET_GENERAL + '\n[Rule]\n'+'\n'.join(mobile)+'\nFINAL,PROXY\n')
    report += [f'合计 {len(flat)+1} 条，含默认代理。',f'检测到 {len(policy.conflicts)} 条目标已被更高优先级的不同策略覆盖。以下按先命中规则和跳过规则列出。']
    report += [f'- 保留 `{winner}`，跳过 `{skipped}`' for skipped,winner in policy.conflicts]
    Path('report.md').write_text('\n\n'.join(report)+'\n')
    print('\n'.join(report[:len(SOURCES)+3]))

if __name__ == '__main__':
    categories = load_categories()
    def fetch(name):
        if name == 'johnshall':
            return download(URL).decode('utf-8-sig')
        if name not in categories:
            raise ValueError('missing category')
        return categories[name].decode('utf-8-sig')

    data, report = {}, ['# 分流更新报告']
    for name in SOURCES:
        data[name], status = refresh(name,Path('sources',name+'.list'),fetch)
        report.append(f'{name} · {len(data[name])} 条 · {status}')
    build(data,report)
