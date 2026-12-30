from unittest.mock import patch
import unittest
import build
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from build import refresh, read_rules, parse, Policy, filter_whitelist

class TestRules(unittest.TestCase):
    def test_ad_source_withdrawal(self):
        old = ['old.com']
        new = {'new.com'}
        self.assertEqual(build.candidate_update(old, None, None),old)
        self.assertEqual(build.candidate_update(old, new, None),[])
        self.assertEqual(build.candidate_update(old, None, new),[])
        self.assertEqual(build.candidate_update(old, set(), set(old)),[])
        self.assertEqual(build.candidate_update(old, new, new),['new.com'])

    def test_tag_preflight(self):
        data = {k:b'a.com @ads\nb.com @ads\nc.com @ads\nd.com @ads' for k in build.SERVICES}
        baseline = build.check_tags(data,{})
        data.pop('github')
        self.assertNotIn('github',build.check_tags(data,baseline))
        for replacement in (b'a.com @ad', b'a.com @ads\nb.com @ads\nc.com @ads'):
            with self.assertRaises(ValueError):
                build.check_tags(dict.fromkeys(data,replacement),baseline)

    def test_include_alerts(self):
        for text, failed, expected in [
            (b'github.com',set(),'已移除'),
            (b'include:npmjs @!cn',set(),'附带条件'),
            (b'include:npmjs',{'github'},'获取或校验失败')]:
            with self.assertRaisesRegex(ValueError,expected):
                build.check_include('npmjs',{'github':text},failed)
        build.check_include('npmjs',{'github':b'include:npmjs # comment'},set())

    def test_change_history(self):
        state = {}
        build.recent_changes(state,['jd / new.com'],True)
        for _ in range(5):
            build.recent_changes(state,[],True)
        self.assertEqual(len(build.recent_changes(state,[],False)),6)
        self.assertEqual(build.recent_changes(state,[],True),[])

    @patch('builtins.print')
    def test_retention(self, log):
        names = ['douyin.com']+[f'x{i}.example.org' for i in range(9)]
        with TemporaryDirectory() as folder:
            path = Path(folder,'douyin.list')
            original = '\n'.join(parse('douyin','\n'.join(names)))+'\n'
            path.write_text(original)
            for keep in (6,7):
                text = '\n'.join(names[:keep]+[f'y{i}.example.org' for i in range(10-keep)])
                report = ['report']
                _,status = refresh('douyin',path,lambda _: text,report)
                if keep == 6:
                    self.assertEqual(status,'沿用快照')
                    self.assertIn('6/10',report[1])
                    self.assertEqual(path.read_text(),original)
                else:
                    self.assertEqual(status,'更新成功')

    def test_apple_subdomain(self):
        p = Policy()
        host = 'appldnld.g.aaplimg.com'
        p.add([f'DOMAIN,{host},DIRECT',f'DOMAIN-SUFFIX,{host},PROXY'])
        self.assertEqual(p.first('DOMAIN',host)[2],'DIRECT')
        self.assertEqual(p.first('DOMAIN','sub.'+host)[2],'PROXY')

    def test_small_sources(self):
        for previous, now in [(2,4),(2,1),(3,2),(4,3),(100,80),(100,150)]:
            build.check_size(now, previous)
        for previous, now in [(2,5),(4,2),(100,79),(100,151)]:
            with self.assertRaises(ValueError):
                build.check_size(now, previous)
        with self.assertRaises(ValueError):
            build.validate('threads',['DOMAIN-SUFFIX,wrong.com,PROXY'],[])

    def test_includes(self):
        self.assertEqual(build.includes('include:npmjs # allowed\n# include:other'), {'npmjs'})
        self.assertNotIn('npmjs',build.includes('include:npmjs @cn'))
        self.assertNotIn('bytedance',build.INCLUDE_PARENTS.values())

    def test_review_gate(self):
        state = {'apple':{'hosts':['icloud.com','cdsassets.apple.com']},
                 'candidates':{'sina':['unknown.cn','adbox.sina.com.cn'],
                               'other':['adping.qq.com']}}
        self.assertEqual(build.selected_rules(state), [
            'DOMAIN,adbox.sina.com.cn,REJECT','DOMAIN,cdsassets.apple.com,DIRECT'])
        with self.assertRaises(ValueError):
            build.apple_hosts('server=/cdsassets.apple.com/1.2.3.4')
        with self.assertRaises(ValueError):
            build.ad_hosts('||adping.qq.com^')

    @patch('builtins.print')
    @patch('build.download', side_effect=TimeoutError)
    def test_offline_audit(self, download, log):
        state = json.loads(Path('sources/audit.json').read_text())
        expected = build.selected_rules(state)
        state['failures'] = {}
        for i in (1,2):
            report = ['report']
            self.assertEqual(build.audit({},set(build.SERVICES),state,report),expected)
            self.assertEqual(state['failures']['adrules'],i)
            self.assertEqual('连续' in report[1],i == 2)
        build.record_status(state,'adrules',False,report)
        self.assertNotIn('adrules',state['failures'])

    def test_app_filters(self):
        data = "a.com @cn\nb.com @!cn\nc.com @ads\nd.com @telemetry\ninclude:other\nregexp:foo"
        self.assertEqual(parse('douyin', data), ['DOMAIN-SUFFIX,a.com,DIRECT'])
        self.assertEqual(parse('twitter', data), ['DOMAIN-SUFFIX,b.com,PROXY'])
        self.assertEqual(parse('tencent', 'qq.com\nother.com'), ['DOMAIN-SUFFIX,qq.com,DIRECT'])

    @patch("builtins.print")
    def test_app_snapshot(self, log):
        with TemporaryDirectory() as folder:
            path = Path(folder, 'douyin.list')
            rules = parse('douyin', 'douyin.com')
            path.write_text(rules[0] + '\n')
            for invalid in ('other.com', 'douyin.com\na.com\nb.com\nc.com'):
                self.assertEqual(refresh('douyin', path, lambda _: invalid), (rules, '沿用快照'))
                self.assertEqual(path.read_text().splitlines(), rules)

    @patch("builtins.print")
    def test_fallback(self, log):
        with TemporaryDirectory() as folder:
            p = Path(folder,'telegram.list')
            def offline(url):
                raise TimeoutError()
            with self.assertRaises(TimeoutError):
                refresh('telegram',p,offline)
            original = Path('sources/telegram.list').read_text()
            p.write_text(original)
            for fetch in [offline, lambda _: '<html>', lambda _: 'telegram.org\na.com\nb.com\nc.com\nd.com']:
                rules, status = refresh('telegram',p,fetch)
                self.assertEqual(status,'沿用快照')
                self.assertEqual(rules,original.splitlines())
                self.assertEqual(p.read_text(),original)

    @patch('builtins.print')
    def test_whitelist_fallback(self, log):
        with TemporaryDirectory() as folder:
            p = Path(folder,'johnshall.list')
            old = Path('sources/johnshall.list').read_text()
            p.write_text(old)
            for bad in ('[Rule]\nFINAL,PROXY', '[Rule]\nDOMAIN,ad.example,Reject\nFINAL,PROXY'):
                self.assertEqual(refresh('johnshall',p,lambda _: bad), (old.splitlines(),'沿用快照'))
                self.assertEqual(p.read_text(),old)

    def test_unsupported(self):
        self.assertEqual(parse('google','google.cn @cn\ninclude:android\nregexp:^x\nfull:ai.example.com\ntracking.com @ads'), ['DOMAIN,ai.example.com,PROXY'])

    def test_inline_only(self):
        sample = '[Rule]\nDOMAIN-SUFFIX,cnn.com,Direct\nIP-CIDR,::1/128,DIRECT\nRULE-SET,url,Proxy\nFINAL,PROXY'
        self.assertEqual(parse('johnshall',sample), ['DOMAIN-SUFFIX,cnn.com,DIRECT','IP-CIDR6,::1/128,DIRECT'])
        with self.assertRaises(ValueError):
            parse('johnshall',sample.split('FINAL')[0])

    def test_filter_whitelist(self):
        apple = 'DOMAIN-SUFFIX,apps.apple.com,DIRECT'
        service = 'DOMAIN-SUFFIX,telegram.org,PROXY'
        end = ['DOMAIN-SUFFIX,cn,DIRECT','GEOIP,CN,DIRECT']
        base = [apple,'DOMAIN-KEYWORD,aws,PROXY','DOMAIN-KEYWORD,amazon,PROXY',service,
                'DOMAIN-SUFFIX,cnn.com,DIRECT','DOMAIN-SUFFIX,qq.com,DIRECT']
        self.assertEqual(filter_whitelist(base+end),[apple,service]+end)
        with self.assertRaises(ValueError):
            filter_whitelist(base+end[1:])

    def test_priority(self):
        p = Policy()
        p.add(['DOMAIN,api.example.com,DIRECT'],custom=True)
        self.assertEqual(p.add(['DOMAIN-SUFFIX,example.com,PROXY','DOMAIN-SUFFIX,a.example.com,DIRECT']), ['DOMAIN-SUFFIX,example.com,PROXY'])
        self.assertEqual(len(p.conflicts),1)

    def test_keyword_before_parent(self):
        p = Policy()
        p.add(['DOMAIN-KEYWORD,api,PROXY','DOMAIN-SUFFIX,example.com,DIRECT'])
        self.assertEqual(p.add(['DOMAIN,api.example.com,REJECT']),[])
        self.assertEqual(p.conflicts[0][1], 'DOMAIN-KEYWORD,api,PROXY')
        with self.assertRaisesRegex(ValueError,'Unreachable'):
            p.add(['DOMAIN,x.example.com,PROXY'],custom=True)

    def test_routes(self):
        rules = Path('dist/white.yaml').read_text().splitlines()[1+len(list(read_rules('custom.list'))):-1]
        custom = list(read_rules('custom.list'))
        def route(host):
            for line in ['- '+r for r in custom]+rules:
                kind,name,action = line[2:].split(',')[:3]
                if ((kind == 'DOMAIN' and name == host) or
                    (kind == 'DOMAIN-SUFFIX' and (name == host or host.endswith('.'+name))) or
                    (kind == 'DOMAIN-KEYWORD' and name in host)):
                    return action
        def check(host, expected):
            p = Policy()
            p.add(custom)
            if p.add(['DOMAIN,'+host+',PROXY']):
                self.assertEqual(route(host),expected,host)
        for host in ('chatgpt.com','api.openai.com','claude.ai','api.anthropic.com','gemini.google.com','www.google.com','api.telegram.org','play.itunes.apple.com','bag.itunes.apple.com','news.iadsdk.apple.com'):
            check(host,'PROXY')
        for host in ('www.example.cn','itunes.apple.com','iadsdk.apple.com','apps.apple.com','appldnld.apple.com','swcdn.apple.com'):
            check(host,'DIRECT')

        for host in ('www.example-aws.org','myamazon.example.org','cnn.com','forms.gle',
                     'canva.com','netlify.app','blog.google','notdouyin.com','notx.com'):
            check(host,None)
        for host in ('douyin.com','www.douyin.com','v.douyinvod.com','img.douyinpic.com',
                     'api.amemv.com','api.snssdk.com','www.qq.com','www.baidu.com','www.taobao.com',
                     'v.douyinstatic.com','sns.xiaohongshu.com','www.zhihu.com','api.bilibili.com',
                     'vod.bilivideo.com','mobile.alipay.com','www.meituan.com','music.163.com',
                     'api.deepseek.com','www.amap.com'):
            self.assertEqual(route(host),'DIRECT',host)
        for host in ('x.com','api.x.com','twitter.com','video.twimg.com','t.co','gspe1-ssl.ls.apple.com',
                     'www.youtube.com','r1.googlevideo.com','www.tiktok.com','i.instagram.com',
                     'web.whatsapp.com','cdn.discordapp.com','api.github.com','www.reddit.com',
                     'open.spotify.com','www.netflix.com','www.perplexity.ai'):
            self.assertEqual(route(host),'PROXY',host)
        for host in ('is1-ssl.mzstatic.com','icloud-content.com','icloud.cdn-apple.com',
                     'music.126.net','api.music.163.com'):
            check(host,'DIRECT')
        self.assertEqual(route('h-adashx.ut.taobao.com'),'REJECT')

if __name__ == '__main__':
    unittest.main()
