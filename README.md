# 分流规则

两个客户端都使用内联规则，无需另行下载域名集。

- Shadowrocket 更新 [white.conf](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/white.conf)，选择配置分流。节点单独订阅。
- 3X-UI 的 Clash / Mihomo 全局路由使用 [panel.yaml](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/panel.yaml)。面板拉取新版后刷新 FlClash 节点订阅。如果旧配置仍显示 wl-direct，请先确认面板已更新。

## 维护与排查

Shadowrocket 已开启 `dns-direct-fallback-proxy = true`。直连域名解析失败时会尝试走代理，包括国内域名。解析成功后连接超时不会触发此设置。

[custom.list](custom.list) 保留个人例外和网易云音乐补充规则，按首条命中，子域名例外放在父域名前。用 # 添加说明。仓库公开，勿填写私人域名、服务器信息或订阅凭据。抖音及部分字节共享域名直连，X 的主站、接口、图片视频和短链走代理。规则按域名生效，其他应用使用相同域名也会被匹配。

Shadowrocket 沿用阿里、腾讯 DoH。skip-proxy 不包含 *.ls.apple.com，让 gspe1-ssl.ls.apple.com 可以命中个人代理规则。明确匹配域名不依赖 GEOIP 进行分流，直连建立连接仍可能需要 DNS。若抖音加载异常，切换模式前先查看请求记录中的实际主机名、策略及错误。

## 来源和优先级

按 custom.list、局域网、V2Fly 代理服务、V2Fly 直连服务、Apple 代理例外、过滤后的 Johnshall 规则依次匹配。IP 网段加 no-resolve。最后按 .cn 和 GEOIP CN 直连，其他走代理。广告拦截仅使用 custom.list 手动精选的规则，参考 V2Fly 的 @ads 标记。需要停用某条时，在行首添加 # 即可。

- [Moshel 和 Johnshall 白名单](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/blob/master/sr_top500_whitelist.conf) 沿用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)。快照保留上游规则，构建时过滤 GEOIP 前的连续直连后缀块，仅保留其中的 .cn，并过滤 aws、amazon 两条关键词。保留前段 Apple 和其他直连例外、具体域名代理规则。跳过外部规则集、重写和 MITM。
- [V2Fly](https://github.com/v2fly/domain-list-community/tree/master/data) 每次下载一次归档，提取 47 个分类。24 个直连（含抖音），23 个代理（含 X、TikTok）。跳过 include、正则、@ads 和 @telemetry，直连跳过 @!cn，代理跳过 @cn。字节、腾讯、阿里、百度、京东、新浪、Facebook 和 Instagram 仅同步 build.py 中 LIMITED 指定的域名，新增域名需手动审核。各分类独立校验关键域名和条数，异常时使用该分类快照。见 [MIT 许可](sources/LICENSE-V2Fly)。

GitHub Actions 在修改构建相关文件后和每日北京时间 09:37、21:37 计划构建。来源异常时沿用 sources 下的快照。见[更新报告](report.md)。

本地使用 Python 3.10+ 执行 `python3 build.py && python3 verify.py && python3 test_rules.py`。dist/white.yaml 仅用于本地校验。
