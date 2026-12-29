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

    def test_unsupported(self):
        self.assertEqual(parse('google','google.cn @cn\ninclude:android\nregexp:^x\nfull:ai.example.com\ntracking.com @ads'), ['DOMAIN,ai.example.com,PROXY'])
        self.assertEqual(parse('china','server=/top/1.1.1.1\nserver=/example.org/1.1.1.1'),['DOMAIN-SUFFIX,example.org,DIRECT'])

    def test_priority(self):
        p = Policy()
        p.add(['DOMAIN,api.example.com,DIRECT'],custom=True)
        self.assertEqual(p.add(['DOMAIN-SUFFIX,example.com,PROXY','DOMAIN-SUFFIX,a.example.com,DIRECT']), ['DOMAIN-SUFFIX,example.com,PROXY'])
        self.assertEqual(len(p.conflicts),1)

    def test_routes_without_custom(self):
        rules = Path('dist/white.yaml').read_text().splitlines()[1+len(list(read_rules('custom.list'))):-1]
        def route(host):
            for line in rules:
                kind,name,action = line[2:].split(',')
                if ((kind == 'DOMAIN' and name == host) or
                    (kind == 'DOMAIN-SUFFIX' and (name == host or host.endswith('.'+name))) or
                    (kind == 'DOMAIN-KEYWORD' and name in host)):
                    return action
        for host in ('chatgpt.com','api.openai.com','claude.ai','api.anthropic.com','gemini.google.com','www.google.com','api.telegram.org'):
            self.assertEqual(route(host),'PROXY',host)
        for host in ('www.baidu.com','www.qq.com','www.bilibili.com','www.example.cn'):
            self.assertEqual(route(host),'DIRECT',host)

if __name__ == '__main__':
    unittest.main()
