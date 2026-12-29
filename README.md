# 分流规则

- 3X-UI 的 Clash / Mihomo 全局路由填入 [panel.yaml](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/panel.yaml)。FlClash 继续使用原节点订阅，广告规则每 24 小时刷新。
- Shadowrocket 在配置页下载 [white.conf](https://raw.githubusercontent.com/workerzhong/whiteList/main/dist/white.conf)，选用配置分流并自行设置定期更新。节点单独订阅。

修改 custom.list 添加优先匹配的公开规则。仓库公开，请勿放入私人域名、服务器信息或订阅凭据。base.list 保留基础分流规则。GitHub Actions 在修改后和每日北京时间 09:37、21:37 计划构建，校验通过后才提交。公开仓库长期无活动时请检查 Actions 是否仍启用。

本地用 Python 3.10+ 执行 `python3 build.py && python3 verify.py`。dist/white.yaml 是本地校验中间文件。

规则基于 Moshel、Johnshall 的 [Shadowrocket 规则](https://github.com/Johnshall/Shadowrocket-ADBlock-Rules-Forever)，提取广告与直连域名后缀，合并自定义分流并转换格式。规则沿用 [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)。
