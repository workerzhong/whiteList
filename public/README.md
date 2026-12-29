# Mihomo 域名规则集

- ads.yaml 用于 REJECT，来自 Johnshall 的广告域名。
- direct.yaml 用于 DIRECT，包含 felixonmars 国内域名，去除前面已匹配的条目。

两者均按 domain 格式生成，不能作为节点订阅。使用时请保留 [panel.yaml](../dist/panel.yaml) 的匹配顺序。详见[来源与许可](../README.md)。

同名 .list 文件供 Shadowrocket 测试版 DOMAIN-SET 使用，每行以点开头。客户端实际匹配与缓存行为需实机确认。
