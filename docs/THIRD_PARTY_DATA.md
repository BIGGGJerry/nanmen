# 第三方数据与许可

## DB-IP Lite（GEOIP / ASN 段表）

- 来源：https://db-ip.com（Lite 数据集，月度版本 2026-11）
- 许可：Creative Commons Attribution 4.0 International（CC BY 4.0）
- 用途：离线生成 `app/src/main/assets/geoip_v4.bin`（国家/地区）与 `asn_v4.bin`（ASN）IPv4 段表
- 生成脚本：`core/tools/build_geoip.py`
- 署名要求：应用内「关于/许可」页或随附文档需保留 “IP Geolocation by DB-IP (https://db-ip.com)”

当前限制：

- 仅编码 IPv4；IPv6 目标对 `GEOIP` 规则按不命中处理（文档与规则编辑器均已注明）。
- 国家/地区库含 246 个两位代码；ASN 库覆盖 Lite 数据集全部 IPv4 段。
- 两个库合计约 9 MB（APK 内压缩后更小），仅在配置出现 GEOIP 规则时按需加载。
