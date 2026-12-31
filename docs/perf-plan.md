# 性能优化台账（吞吐与延迟）

来源：两轮核心代码审查（2025-09）。状态分三类：**已采纳**（提交号）、
**已拒绝**（核实证据）、**暂缓**（条件与理由）。新建议先对照本表，
避免重复提出或回退已否决的方案。

基线：`tests/bench_multi.sh`，loopback TUN，16 recv 线程 × 8 客户端 × 4s，
24 核。各轮聚合吞吐在 10.7–13.8 Gbit/s 噪声带内，0 RcvbufErrors / 0 drops。

## 已采纳

| 项 | 提交 | 内容 |
|---|---|---|
| lwIP tx 空闲槽位图 | `be670f2` | O(128) 扫描 → O(1) ctz |
| lport_map O(1) 出包解析 | `be670f2` | 带 lport/rport/pcb 三重校验兜底 |
| DNS 下行 fast-path | `be670f2` | 原子 pending 计数，无查询时零锁 skip |
| HTTP 握手头续扫 | `be670f2` | 64KB 滴流头 O(n²) → O(n) |
| SO_RCVBUF 截断告警 | `be670f2` | net.core.rmem_max 静默截断时显式提示 |
| rate 表按源 IP 分片 | `e545f23` | 16 shard × 64 桶；per-source 预算语义不变 |
| **下行 sendmmsg 批处理 + per-reader 发送 fd** | `abb2b2e` | 每队列 64 槽批状态，flush 信号/批满时一次 sendmmsg；fd 按 qid % nfds 分摊 |
| https TCP_NODELAY | `abb2b2e` | Nagle 拖慢 TLS 握手 40–200ms/跳 |
| bridge_recv 预分配 | `abb2b2e` | 整链 buf_ensure 后 memcpy |
| C4 prof 计数器门控 | `af7308a` | g_pump_prof_on 一次性解析，add/fetch_add 全部门控 |
| C1 GSO 迟滞闩锁 | `af7308a` | 连续 IWAN_GSO_HYST=8 才重 arm；send_ctrl 清后恢复原 mss |
| C2(有界) TUN 写预算 | `af7308a` | max_ms=0 → PUMP_SEND_RETRY_MS=5ms；writev 批量不可行（TUN 一次一帧） |
| B2 readv 聚合 64KB | `af7308a` | 45×1460，每 256KB 上传轮次 ~45→~4；现已改用同批量的连续 recv，见下文 |
| E2 Happy Eyeballs | `af7308a` | v4/v6 双 lane 并行竞速（简化版） |
| E4 SSL_CTX 缓存 | `af7308a` | 按 CA 模式缓存两枚，登录路径复用 |
| F LTO 选项 | `af7308a` | IWAN_LTO 默认 OFF，-flto=auto 已验证 |

## 已拒绝（勿回退，证据见下）

| 项 | 拒绝理由 |
|---|---|
| rate 表按 recv 线程分表 | 同一源可开 N 条 flow 散布到 N 线程 → token-mismatch 探测预算放大 N 倍，削弱 F4 防线。已改用按 IP hash 分片（语义不变） |
| A4：TUN reader poll 100ms 加延迟 | **误报**：poll 事件驱动，POLLIN 到达立即返回；100ms 只是空闲超时与 AIMD busy 信号粒度，不给数据包加任何延迟 |
| B3：隧道 socket 无 POLLOUT | **过时**：`socks_send_stall_wait` 已实现 EAGAIN 时有界（1ms/预算）POLLOUT 等待 |
| io_uring SENDMSG | 已实测比 GSO+sendmmsg 慢 ~6%（socks.c 注释记录 617–635 vs 664–688 MB/s），且无 mixed-length 批的 sendmmsg 等价物 |
| SENDMSG_ZC / SO_ZEROCOPY | seg_compact() memmove 重传槽 + 重传原地重封，都与在途 zerocopy 通知冲突（结构性阻塞） |

## 暂缓（含重启条件）

| 项 | 内容 | 暂缓理由 | 重启条件 |
|---|---|---|---|
| B1/C3/#6 | 下行缓冲环形化（`buf_consume`/`rp_flush` 部分 drain 的 O(n) memmove + 倍增 realloc） | 慢读端本身低频且非 CPU 瓶颈；ring 化 buf_t 触及 6+ 调用点（buf_put/ensure/直接读 data+len），漏一处即静默数据错位 | `IWAN_PUMP_PROF` 显示慢客户端 drain 占到可测 CPU |
| C2 批量部分 | writev 批量 TUN 写 | **不可行**：TUN 一次调用一帧，多 iovec 会被内核拼成一帧被 gate 丢弃（已核实 tun_get_user 语义）；有界预算部分已落地（af7308a） | 无（已关闭） |
| E1 | 登录路径 async DNS | getaddrinfo 在同步函数里，真 async 需改调用方框架；收益（一次 DNS ~50ms）与风险不配 | 登录延迟实测 > 2s 且用户可感知 |
| E4 会话复用 | SSL_SESSION 复用 | 牵动会话生命周期与 wincrypt store 枚举；SSL_CTX 缓存已落地（af7308a），session 复用收益递减 | 同上 |
| D1/D2 | Windows：pump_win_single 批量 WSASend + SIO_UDP_NETSEGMENT；wintun ReceivePacket 攒批 | Windows 吞吐未实测为瓶颈；IOCP/批处理改动面大 | Windows 实测吞吐成为瓶颈 |
| E5 | gcm.c 每次解密新建 EVP_CIPHER_CTX | 仅登录一次性调用，非性能项 | 顺手项 |
| #5 进阶 | root 时 SO_RCVBUFFORCE 真正生效 | SOCKS 模式定位免 root，force 无效 | 无（保留最低成本版即可） |
| #3/#7 | DNS 线程池/缓存/合并；发送窗口不足一个 MSS 时的小额提交 | 线程创建 ~50µs vs DNS RTT 几十 ms；窗口边缘才见效 | 页面加载场景实测连接建立延迟分布 |

## 基准方法

- **前置条件（`IWAN_DEBUG_STRIP`，必读）**：`IWAN_DEBUG` / `IWAN_PUMP_PROF` /
  `IWAN_PROFILE` 在 `IWAN_DEBUG_STRIP=ON` 下**完全不被解析**（`src/common/util.c`
  的 `debug_enabled`、`profile.c` 的 `prof_init`、`proxy.c` 的 gate 整段被编译掉），
  而 `CMakeLists.txt:48-58` 对**所有非 Debug 构建类型**（含默认的 Release）把该选项
  默认置为 ON。因此"Release + `export IWAN_PROFILE=1`"这一曾被文档化的组合会**静默
  产出空数据**——实测：真 Release 服务端服务 3 个真实会话，输出中 `^\[prof\]` **0 行**。
  要采集阶段计数必须改用 `-DIWAN_DEBUG_STRIP=OFF`（保留优化）或 `Debug`：
  `cmake -B build -DCMAKE_BUILD_TYPE=Release -DIWAN_DEBUG_STRIP=OFF && cmake --build build -j$(nproc)`。
  `tests/bench.sh` / `tests/bench_multi.sh` 已内置构建类型自检：请求了诊断开关而
  `build/` 是 strip 构建时**直接报错退出并打印重配置命令**，不会静默跑出空结果。
  对照：同为诊断开关的 `IWAN_RXDBG` / `IWAN_FLOWDBG` **不受** strip 影响，Release
  下仍然生效。
- 聚合吞吐 / 丢包：`sudo ./tests/bench_multi.sh <threads> "<clients>"`（root，TUN）
- 阶段计数：`IWAN_PROFILE=1`（服务端）、`IWAN_PUMP_PROF=1`（TUN 泵，仅客户端 proxy 模式）；**需上面的 `IWAN_DEBUG_STRIP=OFF` 构建**
- 单轮噪声带 10.7–13.8 Gbit/s（8 客户端）；结论需多轮或用计数器
- `srv_ticks` 只统计 server 主线程的 /proc/<pid>/stat，**不**含 16 个 recv
  线程；严谨的 server CPU 对比需采样 /proc/<pid>/task/*/stat 或 strace -c

### 免 root 的 SOCKS 上传回归与 A/B

只测本地 SOCKS 上传，不测 OIDC 登录、物理网络、TUN 或 Wintun。无需校内账号。
普通构建保持不变；在原生 Linux、macOS 或 MinGW 环境中可直接测：

```sh
cmake -S . -B build-check -DBUILD_TESTING=ON
cmake --build build-check --target check-socks-upload
```

套接字用例走真实本机 TCP、生产流读取函数及进程内的假 TCP 对端。它将排在前面的
两个槽位释放、预先积压超过一个发送窗口的数据，再从套接字发送其余数据并半关闭；
逐字节检查回显。第二次加上 IPv6 和乱序，最后运行八连接公平性用例。
`IWAN_TEST_BENCH_BYTES=33554605` 可延长套接字用例（依然逐字节检查），输出的
MB/s 仅供参考，不作为 CI 门槛；跨架构、跨运行器的数据不能用来给操作系统排名。

**实际客户端入口的复测。** 在隔离的 Linux 测试机上用已有的
`iwan-server --no-tun` 镜像服务，测试流量只发给回环地址；注意服务端本身默认在
所有接口监听，不要暴露到公共网络。下面在同一 shell 中启动一组临时进程：

```sh
work=$(mktemp -d)
(umask 077
 openssl rand -hex 16 > "$work/pass"
 printf 'bench:%s\n' "$(cat "$work/pass")" > "$work/users")
IWAN_SRV_THREADS=1 ./bin/iwan-server --no-tun --port 16031 \
    --users "$work/users" --user "$(id -un)" > "$work/server.log" 2>&1 &
srv=$!
./bin/iwan-client socks --server 127.0.0.1 --port 16031 --user bench \
    --pass-file "$work/pass" --listen 127.0.0.1:11081 > "$work/client.log" 2>&1 &
cli=$!
# 等 server ready、SOCKS5 listening 后执行，避免将启动时间计入基准。
python3 tests/bench_socks_upload.py --bytes 16777377 --rounds 2 --rtts 100
python3 tests/bench_socks_upload.py --bytes 8388781 --rounds 2 --idle 15 --rtts 100
kill "$cli" "$srv"; wait "$cli"; wait "$srv"
rm -f "$work/pass" "$work/users" "$work/server.log" "$work/client.log"; rmdir "$work"
```

A/B 请固定服务端，用同一编译器和参数分别构建两个客户端，轮换 AB、BA；
每一侧每次用新客户端、两个传输样本。同一连接先测 4 字节请求/应答，再发送大块数据、
写半关闭，直到收到完整相同的数据和 EOF。吞吐为单向应用字节数除以回显耗时（十进制
MB/s，不将两个方向相加，不包括握手），RTT 不包括建连。

相对 `2ace6c2`，Linux x86-64、GCC 14.2 Release、BPF 关闭、同机单服务端接收线程的
一次交替测试如下。每版每个样本都完成完整性和 EOF 检查：

| 负载 | 每版传输次数 | 回显 MB/s 中位数（旧 → 新） | 4 字节 RTT p50 / p95（µs，旧 → 新） |
|---|---:|---|---|
| 单活动流，16,777,377 B | 18 | 320.6 → 354.4 | 46.7 / 95.8 → 41.1 / 91.5 |
| 单活动流 + 15 条空闲流，8,388,781 B | 16 | 264.3 → 323.9 | 65.0 / 115.2 → 52.3 / 124.5 |

RTT 栏取每次运行 200 个样本的 p50、p95，再分别取各运行的中位数。共享主机
调度会使数值波动，吞吐的逐对胜场分别为 5/9、5/8；**不能据此保证校园网加速或
尾延迟降低**。同一 Linux 构建下客户端 ELF 的 BSS 从 12,921,572 减至
8,781,764 字节（少 4,139,808 字节静态存储，不是 RSS 测量）。

## 后续：小包尾延迟、混载及 PCB 生命周期

基于第一轮 `ffccd05`，固定基线服务端，在同一 Linux 测试环境把 server、client
分别绑定 CPU 0、1，测试线程绑定 CPU 2–3。每次创建新会话、预热 100 个包，
每轮校验 4,000 个 4 字节 RTT 请求；7 对轮换 AB/BA。混载用一条长连接重复
8 MiB 完整回显，不让测试服务端的临时 64 四元组表成为瓶颈。以下为各轮分位数
的中位数（不是将所有 RTT 合并后的分位数），单位 µs：

| 负载 | upstream 2ace6c2 p50 / p95 / p99 | ffccd05 p50 / p95 / p99 |
|---|---:|---:|
| 单活动流 | 52.13 / 82.03 / 169.91 | 44.36 / 80.88 / 163.18 |
| 15 空闲 + 小包 | 67.05 / 102.80 / 193.04 | 57.89 / 92.52 / 186.36 |
| 15 空闲 + 小包 + bulk | 285.11 / 496.28 / 1077.08 | 276.24 / 492.77 / 1249.32 |

混载 bulk MB/s 为 302.41 → 314.53。尾部收益不一致。连接 churn 测试每轮在相同
混载中额外建立、发送小包并写半关闭 20 条短连接，两版均 140/140 成功，所有活动流
字节与 EOF 校验通过。测试服务端并非通用 TCP 服务，不能由此推断真实校园网或 TUN
的稳定性和吞吐。

握手延迟须单独报告。原 20 新连接/轮、7 对测试，新建连接的总 p95 为
1.100 → 1.294 ms；原样复测 11 对为 1.194 → 1.671 ms，均有尾部代价，
但将相同混载增加到 40 新连接/轮（11 对）时变为 1.149 → 0.985 ms，
方向翻转。三组所有新连接都完成握手、字节校验及半关闭（每版共 800 条）。
第二组额外分段计时，合并的 SOCKS CONNECT 请求到回复 p95
781 → 1030 µs，第三组则为 689 → 666 µs；这说明不能宣称该路径在所有
并发负载都降低（或升高）尾延迟。

以下新候选经隔离实验后**未合入**，保持生产路径不变：

- 跳过上次 poll 无就绪事件的空读：15 空闲流 p50 57.69 → 51.95 µs，但单流 p95
  83.19 → 89.48 µs，混载 p99 907.20 → 1059.24 µs。不接受为减少空读而增加尾延迟。
- PCB 双扫描活性索引：64 活槽的无 I/O 合成 200k 个 `ns_tick`，11 对中位
  621 → 82 ms；2 活槽却从 27 → 35 ms。只建 active-list 索引、对 TIME_WAIT/bound
  保留逐列表验的变体，64 槽 9 对中位 623 → 86 ms，2 槽 27 → 30 ms，
  真实入口混载的背景回显吞吐中位 336.81 → 311.95 MB/s。因此两个变体均未合入。
  纯 tick 微基准不代表真实连接延迟。

- CONNECT 成功回复提前到收到 SYN-ACK 的当轮（复用原本的输出错误与短写处理；
  已有 banner 时保持原次序）：第一版在 20/40 新连接混载中的 CONNECT 子阶段
  p95 601 → 476 和 689 → 584 µs，背景吞吐大致持平；但随后消除空调用的变体
  测试一次 bulk 超时。诊断复测使用较长 15s 超时，原生产基线也出现一次 bulk
  中途超时（新候选 10/10、基线 9/10 轮完成），剩余 9 对成功轮的 CONNECT p95
  679 → 533 µs、总握手 p95 1061 → 900 µs。现有 no-TUN 镜像的丢包和重传
  行为不能用于归因，因而暂不合入该候选。下一次须有可靠的丢包测试对端或真实
  可控网络才能复核完整性与混载尾部。

现在 `check-socks-upload` 另测试 IPv4/IPv6 TIME_WAIT PCB 静默释放并在下一次
connect 内重用同一池地址，身份相符但不在活动链表中的 PCB，同步 err 回调、
仍被引用及待回收的槽位不能立即重用，正常释放引用后可重用。16 条并发流
使用各自独立字节模式，并须完整收到数据、完成 FIN。另增加真实本机 SOCKS IPv4/IPv6 与 HTTP CONNECT 成功回复的逐字节验证，含早到的服务器 banner，确保应用数据不越过代理回复。运行方法同上一节。
