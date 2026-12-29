# 分流规则

- 3X-UI 的 Clash / Mihomo 全局路由填入 [panel.yaml](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/panel.yaml)。FlClash 继续使用原节点订阅，广告和国内域名规则每 24 小时刷新。
- Shadowrocket 在配置页下载 [white.conf](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/white.conf)，选用配置分流并自行设置定期更新。节点单独订阅。

修改 custom.list 添加优先匹配的公开规则。仓库公开，请勿放入私人域名、服务器信息或订阅凭据。GitHub Actions 在修改后和每日北京时间 09:37、21:37 计划构建，校验通过后才提交。公开仓库长期无活动时请检查 Actions 是否仍启用。

本地用 Python 3.10+ 执行 `python3 build.py && python3 verify.py && python3 test_rules.py`。dist/white.yaml 是本地校验中间文件。

规则基于 Moshel、Johnshall 的 [Shadowrocket 规则](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)，提取广告域名后缀，合并自定义分流并转换格式。规则沿用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)。

## 单节点分流

使用面板已有的 PROXY。按首条命中处理，依次为 custom.list、局域网、广告、指定服务代理、Apple 代理例外及父域名、Apple 国内 CDN、.cn、补充直连域名、GEOIP CN，最后走代理。手机端将两份外部规则集展开到同一个文件。切勿把完整的 dist/white.yaml 填入面板。

- [felixonmars](https://github.com/felixonmars/dnsmasq-china-list) 的 accelerated-domains.china.conf 提供国内域名，只收录多级域名，忽略 DNS 服务器地址及单独的顶级域。见 [许可](sources/LICENSE-felix)。
- [Apple 国内 CDN 清单](https://github.com/felixonmars/dnsmasq-china-list/blob/master/apple.china.conf) 单独更新，沿用 [felixonmars 许可](sources/LICENSE-felix)。只提取域名，保留 Apple 代理例外。若新增 apple.com、icloud.com、mzstatic.com 或 cdn-apple.com 整域直连，将沿用上次快照。
- [V2Fly](https://github.com/v2fly/domain-list-community/tree/master/data) 的 openai、anthropic、google-deepmind、google、telegram 提供强制代理条目。仅采用域名后缀和 full 精确匹配，不展开 include，不引入正则、标有 @cn、@ads 或 @telemetry 的条目。见 [MIT 许可](sources/LICENSE-V2Fly)。
- Johnshall 仅提供广告域名。局域网和自定义 IP-CIDR 规则自动添加 no-resolve，最后的 GEOIP CN 仍可触发解析。未命中的海外域名根据解析结果和默认代理分流。

## 更新与回退

[更新报告](report.md) 列出八份数据状态及冲突明细。sources 下的清单是最近通过检查的规范化快照。单个来源下载失败、缺少关键域名、条数下降超过 20% 或增加超过 50% 时沿用该源快照。首次缺少可用快照或最终校验失败时停止发布。冲突检查覆盖相同目标、先匹配的父域及关键词，不判断 DNS 解析结果和 CIDR 重叠。

自定义规则按顺序匹配，具体子域名应写在父域名前。若个人规则完全被之前的个人规则覆盖，构建会提示并停止发布。

修改 custom.list 后在 Actions 查看是否发布成功，再更新两端订阅或配置。需要回退时从已知正常的提交恢复规则和快照，并检查下一次定时任务是否会重复引入问题。

## Shadowrocket 并行测试

[white-test.conf](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/white-test.conf) 仅用于验证 DOMAIN-SET。只导入这一个测试配置，客户端另行下载 ads.list 和 direct.list。正式的 white.conf 仍是完整内联版。保留原配置，记录原来勾选的文件，出现问题时切回。

首次使用时保持联网，选中测试配置后在「测试规则」查看命中项，避免只看最终动作。以下样例以当前域名集为准。

- doubleclick.net 和 a.b.doubleclick.net 应命中 ads.list 并 REJECT。notdoubleclick.net 不应命中这条后缀。
- baidu.com 和 www.baidu.com 应命中 direct.list 并 DIRECT。若命中 GEOIP CN，不能证明域名集加载成功。
- 对比两版的配置页体积、启动耗时和更新体验。导入成功后可以离线重新打开「测试规则」检查缓存。文件大小无法直接反映隧道内存。
