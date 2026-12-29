# Mihomo 域名规则集

- ads.yaml 用于 REJECT，来自 Johnshall 的广告域名。
- direct.yaml 用于 DIRECT，包含 felixonmars 国内域名和 Johnshall 直连域名，去除前面已匹配的条目。

两者均按 domain 格式生成，不能作为节点订阅。使用时请保留 [panel.yaml](../dist/panel.yaml) 的匹配顺序。详见[来源与许可](../README.md)。
