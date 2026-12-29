from unittest.mock import patch
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from build import refresh, read_rules, parse, Policy

class TestRules(unittest.TestCase):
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
    def test_apple_fallback(self, log):
        with TemporaryDirectory() as folder:
            p = Path(folder,'apple.list')
            old = Path('sources/apple.list').read_text()
            p.write_text(old)
            text = ''.join('server=/'+line.split(',')[1]+'/1.1.1.1\n' for line in old.splitlines())
            for invalid in (text+'server=/apple.com/1.1.1.1',text.replace('/swcdn.apple.com/','/missing.example/')):
                self.assertEqual(refresh('apple',p,lambda _: invalid), (old.splitlines(),'沿用快照'))
                self.assertEqual(p.read_text(),old)

    def test_unsupported(self):
        self.assertEqual(parse('google','google.cn @cn\ninclude:android\nregexp:^x\nfull:ai.example.com\ntracking.com @ads'), ['DOMAIN,ai.example.com,PROXY'])
        self.assertEqual(parse('china','server=/top/1.1.1.1\nserver=/example.org/1.1.1.1'),['DOMAIN-SUFFIX,example.org,DIRECT'])

    def test_ignore_old_direct(self):
        sample = '[Rule]\nDOMAIN-SUFFIX,cnn.com,DIRECT\nDOMAIN-SUFFIX,ad.example,Reject'
        self.assertEqual(parse('johnshall',sample), ['DOMAIN-SUFFIX,ad.example,REJECT'])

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

    def test_routes_without_custom(self):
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
        for host in ('www.baidu.com','www.qq.com','www.bilibili.com','www.example.cn','itunes.apple.com','iadsdk.apple.com','edrawsoft.com','lawsdata.com','apps.apple.com','appldnld.apple.com','swcdn.apple.com'):
            check(host,'DIRECT')

        for host in ('cnn.com','forms.gle','netlify.app','www.example-aws.org','myamazon.example.org'):
            check(host,None)

if __name__ == '__main__':
    unittest.main()
