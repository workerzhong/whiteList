# 分流规则

- Shadowrocket 下载 [white.conf](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/white.conf)，选用配置分流，单独订阅节点。规则全部内联，旧用户请重新下载主配置。
- 3X-UI 的 Clash / Mihomo 全局路由填入 [panel.yaml](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/panel.yaml)。FlClash 更新节点订阅后使用新路由，直连规则集每 24 小时刷新。旧面板需替换整个配置，移除广告规则集引用。

## 来源和优先级

按首条命中处理。依次为 custom.list、局域网、V2Fly 指定服务代理、三个 Apple 代理例外、Johnshall 基础规则。未命中域名的国内地址可由 GEOIP CN 直连，最后默认代理。IP 网段添加 no-resolve。

- [Moshel 和 Johnshall 白名单](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever/blob/master/sr_top500_whitelist.conf) 沿用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)。提取内联分流，保留原版 amazon 和 aws 关键词代理，跳过外部 Apple News 规则集、URL 重写和 MITM。Shadowrocket 网络参数固定在 build.py，使用阿里和腾讯 DoH。
- [V2Fly](https://github.com/v2fly/domain-list-community/tree/master/data) 提取 OpenAI、Anthropic、Google DeepMind、Google、Telegram 域名，跳过 include、正则及 @cn、@ads、@telemetry。见 [MIT 许可](sources/LICENSE-V2Fly)。
- 不加载广告库。仅 custom.list 可添加 REJECT。具体子域名写在父域名前。仓库公开，请勿放入私人域名、服务器信息或订阅凭据。

## 更新与验证

GitHub Actions 在修改构建相关文件后及每日北京时间 09:37、21:37 计划构建。来源异常时沿用 sources 下的快照。见[更新报告](report.md)。

本地使用 Python 3.10+ 执行 `python3 build.py && python3 verify.py && python3 test_rules.py`。dist/white.yaml 仅用于本地校验。
