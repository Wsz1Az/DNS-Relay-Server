# DNS-Relay-Server

[English](README.en.md)　·　`c`  ·  `dns`  ·  `udp`  ·  `sockets`  ·  `multithreading`

多线程 UDP 中继先查缓存和本地记录，再转发未命中的 DNS 请求。可从域名编码器开始阅读报文处理逻辑。

<img src="media/demo.gif" alt="实测输出回放 · 模块测试" width="820">

*实测输出回放 · 模块测试* · [静态截图](media/run.png)

## 快速开始

Windows 配合 MinGW GCC。先离线测试编码，再编译服务。仅在隔离网络内运行，检查端口和上游配置，准备 `dns_table.txt`。

```shell
python benchmark.py

gcc dnsrelay.c dns_parser.c dns_table.c cache_hash.c -o dnsrelay.exe -lws2_32
```

代码入口　[`dns_parser.c`](dns_parser.c)　·　[中文使用说明](GUIDE.zh-CN.md)

## 架构

```mermaid
flowchart LR
C[UDP client] <--> W[Worker threads]
W <--> P[DNS parser]
W <--> H[Cache]
W <--> T[Local table]
W <--> U[Upstream DNS]
```

## 业务流程

```mermaid
flowchart TD
A[Parse question] --> B{Cached?}
B -->|Yes| E[Respond]
B -->|No| D{Local record?}
D -->|Yes| E
D -->|No| F[Forward query] --> G{Reply?}
G -->|Yes| E
G -->|No| H[Timeout]
```

## 实验与边界

每批编码 docs.example.org 30,000 次，逐字节校验一个样本。包含 ctypes 开销，未测网络延迟。

**4 + 7 + 3 label bytes → 18 wire bytes · 0.238 µs/op**

在 Windows、Python 3.13 下运行 [benchmark.py](benchmark.py)，取 7 批平均单次耗时的中位数。GIF 依次展示同一次实验的输出。


## 项目背景

我在北京邮电大学本科期间参与开发了这个 DNS 中继服务器。

早期版本保存在本地。我于 2026 年 12 月整理并发布了代码和文档，仓库的提交记录从那时开始。
