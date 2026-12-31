# DNS-Relay-Server

[简体中文](README.md)　·　`c`  ·  `dns`  ·  `udp`  ·  `sockets`  ·  `multithreading`

A multithreaded UDP relay checks its cache and local records before forwarding DNS queries. Start with the name encoder to see how labels become wire bytes.

<img src="media/demo.gif" alt="Benchmark output replay · module test" width="820">

*Benchmark output replay · module test* · [Still frame](media/run.png)

## Quick start

Use MinGW GCC on Windows. Test the encoder offline and compile the relay. Prepare `dns_table.txt` and verify port and upstream settings before running on an isolated network.

```shell
python benchmark.py

gcc dnsrelay.c dns_parser.c dns_table.c cache_hash.c -o dnsrelay.exe -lws2_32
```

Source entry　[`dns_parser.c`](dns_parser.c)　·　[中文使用说明](GUIDE.zh-CN.md)

## Architecture

```mermaid
flowchart LR
C[UDP client] <--> W[Worker threads]
W <--> P[DNS parser]
W <--> H[Cache]
W <--> T[Local table]
W <--> U[Upstream DNS]
```

## Workflow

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

## Experiment and scope

Encode docs.example.org 30,000 times per batch and verify one sample byte for byte. Includes ctypes overhead. Network latency was not measured.

**4 + 7 + 3 label bytes → 18 wire bytes · 0.238 µs/op**

[benchmark.py](benchmark.py) ran on Windows with Python 3.13. Timing is the median of seven batch means. The animation reveals the captured results in order.


## Project background

I worked on this DNS relay as an undergraduate at Beijing University of Posts and Telecommunications (BUPT).

I kept early versions locally. The commit history begins in December 2026, when I organised the code and documentation and published them on GitHub.
