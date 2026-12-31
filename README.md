# DNS-Relay-Server

C 语言 UDP DNS 中继，包含本地解析表、缓存、上游转发及查询统计。此版本来自 5.0 源码目录。

Windows MinGW 构建示例：

```sh
gcc dnsrelay.c dns_parser.c dns_table.c cache_hash.c -o dnsrelay.exe -lws2_32
```

在工作目录放置 `dns_table.txt`，示例记录为 `example.test A 192.0.2.1`。启动前检查端口占用和上游配置，仅在隔离测试网络使用。
