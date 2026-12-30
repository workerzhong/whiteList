"""Build a single-node routing policy from independently validated upstream snapshots."""

import io
import json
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
# 只展开明确允许的一级引用，独立验证和保存快照。
INCLUDE_PARENTS = {'npmjs':'github', 'google-play':'google'}
PROXY.update({'npmjs':'npmjs.org', 'google-play':'googleplay.com'})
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

# 只使用上游域名，不导入 DNS 地址、正则、通配符或广告列表例外语法。
APPLE_URL = 'https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/apple.china.conf'
ADS_URL = 'https://raw.githubusercontent.com/Cats-Team/AdRules/main/dns.txt'
APPLE_ASSETS = {
    'appldnld.g.aaplimg.com', 'cds-cdn.v.aaplimg.com', 'cdsassets.apple.com',
    'devimages-cdn.apple.com', 'osxapps.itunes.g.aaplimg.com', 'publicassets.cdn-apple.com',
}
APPROVED_ADS = {
    'sina': {'ad.us.sinaimg.cn', 'adbox.sina.com.cn'},
    'tencent': {'adping.qq.com', 'adsclick.qq.com'},
    'amap': {'optimus-ads.amap.com'},
}

def check_size(count, previous):
    if previous and not (previous - max(1, previous // 5) <= count <= previous + max(2, previous // 2)):
        raise ValueError('abnormal size change')

def includes(text):
    lines = (raw.partition('#')[0].strip() for raw in text.splitlines())
    return {line[8:] for line in lines if line.startswith('include:')}

def tagged(text):
    for line in text.lower().splitlines():
        fields = line.partition('#')[0].split()
        if fields:
            domain = fields[0].removeprefix('full:')
            if DOMAIN.fullmatch(domain):
                yield domain, set(fields[1:])

def apple_hosts(text):
    hosts = {m[1] for line in text.splitlines()
             if (m := re.fullmatch(r'server=/([a-z0-9.-]+)/[0-9.]+',line))}
    if len(hosts) < 100 or not {'swcdn.apple.com','is1-ssl.mzstatic.com'} <= hosts:
        raise ValueError('invalid Apple list')
    return hosts

def ad_hosts(text):
    hosts = {line[2:-1] for line in text.splitlines()
             if line.startswith('||') and line.endswith('^') and DOMAIN.fullmatch(line[2:-1])}
    if len(hosts) < 50000 or not text.startswith('[Adblock Plus'):
        raise ValueError('invalid AdRules list')
    return hosts

def reviewed_ads(candidates):
    return {host for name, allowed in APPROVED_ADS.items()
            for host in allowed.intersection(candidates.get(name, []))}

def record_status(state, name, failed, report):
    counts = state.setdefault('failures', {})
    if not failed:
        counts.pop(name,None)
        return
    counts[name] = counts.get(name,0) + 1
    if counts[name] >= 2:
        msg = f'{name} 已连续 {counts[name]} 次沿用快照'
        report.insert(1, '**警告** ' + msg)
        print('::warning::'+msg)

def auxiliary(name, url, parser, state, report):
    old = state.get(name)
    try:
        hosts = parser(download(url).decode('utf-8-sig'))
        check_size(len(hosts), old['count'] if old else 0)
        # 广告只保存与 V2Fly 交叉命中的部分，不复制整个上游列表。
        state[name] = {'count':len(hosts)}
        if name == 'apple':
            state[name]['hosts'] = sorted(hosts)
        record_status(state,name,False,report)
        return hosts
    except (OSError, ValueError, EOFError, HTTPException) as exc:
        if not old:
            raise
        print(f'::warning::{name} using snapshot ({type(exc).__name__})')
        record_status(state,name,True,report)
        return None

def selected_rules(state):
    assets = APPLE_ASSETS.intersection(state['apple']['hosts'])
    reject = reviewed_ads(state['candidates'])
    return sorted([f'DOMAIN,{d},DIRECT' for d in assets]+[f'DOMAIN,{d},REJECT' for d in reject])

def candidate_update(old, v2, ads):
    # None 表示来源不可用，空集合表示确认已撤销。
    if v2 is not None and ads is not None:
        return sorted(v2 & ads)
    return sorted(d for d in old if (v2 is None or d in v2) and (ads is None or d in ads))

def check_tags(categories, baseline):
    # 写入普通分流快照前检查。按分类计数，缺失分类不参与本轮比较。
    counts = {}
    for name, raw in categories.items():
        try:
            entries = tagged(raw.decode('utf-8-sig'))
            counts[name] = len({d for d,t in entries if '@ads' in t})
        except UnicodeError:
            continue
    total = sum(counts.values())
    previous = sum(baseline.get(n,0) for n in counts)
    if len(counts)*10 < len(SERVICES)*9 or total < 100:
        raise ValueError(f'有效分类 {len(counts)}/{len(SERVICES)}，广告标签 {total} 条，未达下限')
    if previous and not .8*previous <= total <= 1.5*previous:
        raise ValueError(f"广告标签数异常，{previous} → {total}")
    return counts

def check_include(name, categories, failed):
    parent = INCLUDE_PARENTS[name]
    if parent in failed or parent not in categories:
        raise ValueError(f'{parent} 获取或校验失败，无法确认引用')
    refs = includes(categories[parent].decode('utf-8-sig'))
    if name not in refs:
        tagged_ref = any(r.split()[:1] == [name] for r in refs)
        reason = '引用已附带条件' if tagged_ref else '引用已移除'
        raise ValueError(f'{parent} 对 {name} 的{reason}，请人工确认')

def recent_changes(state, changes, success):
    history = state.setdefault('recent_changes', [])
    if success and (changes or history):
        history.append(changes)
        del history[:-6]
        while history and not history[0]:
            history.pop(0)
    return history

def audit(categories, failed, state, report):
    apple = auxiliary('apple',APPLE_URL,apple_hosts,state,report)
    ads = auxiliary('adrules',ADS_URL,ad_hosts,state,report)
    limited = state.setdefault('limited',{})
    candidates = state.setdefault('candidates',{})
    changes, skipped = [], []
    for name in SERVICES:
        if name in failed:
            candidates[name] = candidate_update(candidates.get(name, []),None,ads)
            continue
        text = categories[name].decode('utf-8-sig')
        entries = list(tagged(text))
        v2 = {d for d,t in entries if '@ads' in t}
        candidates[name] = candidate_update(candidates.get(name, []),v2,ads)
        if name in LIMITED and not failed.intersection(LIMITED):
            excluded = {d for d,t in entries if not t.intersection({'@ads','@telemetry'})}
            excluded -= set(LIMITED[name].split())
            if name in limited:
                for d in sorted(excluded - set(limited[name])):
                    changes.append(f'{name} / {d}')
            limited[name] = sorted(excluded)
        for ref in sorted(includes(text)):
            if ref not in SERVICES and re.fullmatch('[a-z0-9!.-]+',ref):
                skipped.append(f'{name} → {ref}')
    assets = APPLE_ASSETS.intersection(state['apple']['hosts'])
    reject = reviewed_ads(candidates)
    report += ['## 上游审计',
               f'Apple 精选资源 {len(assets)} 个。AdRules 与 V2Fly 双源审核通过 {len(reject)} 个。']
    for name, result in [('apple',apple),('adrules',ads)]:
        if result is None:
            report.append(f'{name} 本次沿用快照。')
    missing = (APPLE_ASSETS - assets) | (set().union(*APPROVED_ADS.values()) - reject)
    if missing:
        report.append('未通过本次来源核对的精选域名（不生成对应规则）\n\n'+'、'.join(sorted(missing)))
    history = recent_changes(state,changes,not failed.intersection(LIMITED))
    for age, batch in enumerate(reversed(history)):
        if batch:
            report.append(f'受限分类新增但未导入（距最近完整检查 {age} 轮，共 {len(batch)} 个）\n\n'
                          +'、'.join(batch[:50]))
    report.append('未单独接入的引用（不自动展开）\n\n'+'、'.join(skipped))
    return selected_rules(state)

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
        if len(old) >= 10:
            retained = len(set(old).intersection(rules))
            if retained * 10 < len(old) * 7:
                raise ValueError(f'旧规则留存 {retained}/{len(old)}，低于 70%')
    check_size(len(rules),len(old))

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

def refresh(name, path, fetch, report=None):
    old = list(read_rules(path)) if path.exists() else []
    try:
        rules = parse(name, fetch(name))
        validate(name, rules, old)
    except (OSError, ValueError, EOFError, HTTPException) as exc:
        if not old:
            raise
        validate(name, old, [])
        reason = str(exc) if type(exc) is ValueError and name in SERVICES else type(exc).__name__
        msg = f'{name} 沿用快照，{reason}'
        if report is not None:
            report.insert(1, '**警告** '+msg)
        print('::warning::'+msg)
        return old, '沿用快照'
    path.write_text('\n'.join(rules)+'\n')
    return rules, '更新成功'

class Policy:
    def __init__(self):
        self.seen = {}
        self.conflicts = []
        self.keywords = []

    def first(self, kind, target):
        key = (kind,target)
        matches = [self.seen.get(key)]
        if kind in ('DOMAIN','DOMAIN-SUFFIX'):
            labels = target.split('.')
            for i in range(len(labels)):
                matches.append(self.seen.get(('DOMAIN-SUFFIX','.'.join(labels[i:]))))
            matches.extend(entry for keyword, entry in self.keywords if keyword in target)
        return min((m for m in matches if m),default=None)

    def add(self, rules, custom=False):
        result = []
        for rule in rules:
            kind, target, action = rule.split(',')
            key = (kind,target)
            prior = self.first(kind,target)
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


def build(data, report, extra, state):
    policy = Policy()
    lan = [f"IP-CIDR{'6' if ':' in cidr else ''},{cidr},DIRECT" for cidr in sorted(LAN)]
    flat = []
    def add(entries, custom=False):
        for rule in policy.add(entries, custom):
            flat.append(rule+',no-resolve' if rule.startswith(('IP-CIDR,','IP-CIDR6,')) else rule)

    add(read_rules('custom.list'),custom=True)
    add(lan)
    add(extra)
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
    overlaps = [(rule,policy.seen['DOMAIN-SUFFIX',host][1])
                for (kind,host),(_,rule,action) in policy.seen.items()
                if kind == 'DOMAIN' and ('DOMAIN-SUFFIX',host) in policy.seen
                and policy.seen['DOMAIN-SUFFIX',host][2] != action]
    report.append(f'精确主机与同名后缀策略不同共 {len(overlaps)} 处，子域仍可命中后缀。')
    report.extend(f'- `{a}` 优先于 `{b}`' for a,b in overlaps)
    pending = sorted({d for hosts in state['candidates'].values() for d in hosts
                      if (hit := policy.first('DOMAIN', d)) and hit[2]=='DIRECT'})
    report.append(f'双源广告候选中仍直连的域名共 {len(pending)} 个，仅供人工审核。')
    report.extend('、'.join(pending[i:i+12]) for i in range(0,len(pending),12))
    apple_proxy = sorted(d for d in state['apple']['hosts'] if (hit := policy.first('DOMAIN', d)) and hit[2]=='PROXY')
    report.append(f'Apple 加速列表中匹配代理的域名共 {len(apple_proxy)} 个，包含 CDN 别名。')
    report.append('、'.join(apple_proxy))
    Path('report.md').write_text('\n\n'.join(report)+'\n')
    print('\n'.join(report[:len(SOURCES)+3]))

def main():
    categories = load_categories()
    def fetch(name):
        if name == 'johnshall':
            return download(URL).decode('utf-8-sig')
        if name in INCLUDE_PARENTS:
            check_include(name,categories,failed)
        if name not in categories:
            raise ValueError('missing category')
        return categories[name].decode('utf-8-sig')

    state_path = Path('sources/audit.json')
    state = json.loads(state_path.read_text()) if state_path.exists() else {}
    failed = set()
    data, report = {}, ['# 分流更新报告']
    baseline = state.setdefault('ad_tag_counts',{})
    try:
        counts = check_tags(categories,baseline)
    except ValueError as exc:
        counts = {}
        reason = str(exc) if categories else '归档获取或解压失败'
        msg = f'V2Fly 预检失败，{reason}。保留原分类快照。'
        report.insert(1,'**警告** '+msg)
        print('::warning::'+msg)
    record_status(state,'v2fly-tags',not counts,report)
    for name in SOURCES:
        path = Path('sources',name+'.list')
        if name in SERVICES and not counts:
            data[name] = list(read_rules(path))
            validate(name,data[name],[])
            failed.add(name)
            continue
        data[name], status = refresh(name,path,fetch,report)
        if status == '沿用快照':
            failed.add(name)
        record_status(state,name,name in failed,report)
        report.append(f'{name} · {len(data[name])} 条 · {status}')
    baseline.update({k:v for k,v in counts.items() if k not in failed})
    extra = audit(categories,failed,state,report)
    build(data,report,extra,state)
    state_path.write_text(json.dumps(state,sort_keys=True,indent=2)+'\n')

if __name__ == '__main__':
    main()
