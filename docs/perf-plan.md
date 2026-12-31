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

> 版本说明：本节及后续小包/握手章节的旧数字来自首版合批输出（`ffccd05`）和
> 原有的 --no-tun 包镜像。它们不是最终修正版在可靠 TCP 对端上的测量。
> 后续发现对端背压时存在明显慢尾，因此最终版恢复上游每 MSS 输出节奏。
> 保留共享接收缓冲和连续读、输入压缩、稀疏流表优化。最终复测见文末。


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

## 可靠 TCP 对端验证及输出节奏修正

此前的 --no-tun 服务器是包镜像，不是 TCP 端点；它不能可靠模拟窗口、乱序或
实际重传行为。另在隔离的免 root Linux 本机实验中，保留原服务端认证、内层包
验证和隧道下行封装，只将测试模式的内层接收交给独立的 lwIP TCP listener，
由真实 TCP 状态机负责 ACK、接收窗口、重传和 FIN。仅监听回环，不使用校园网、
真实凭证、TUN、路由或系统配置。实验设施单独提供，不属于生产服务端或 CI
发布物。其两种合法测试应用有不同的背压策略：

- **TCP-A（受限应用）**：只有当 send-buffer 能容纳整条交付的 pbuf 时才回显，
  否则返回 ERR_MEM，等待 lwIP 的普通重试路径。真实 ACK/窗口/重传均有效。
- **TCP-B（ACK 驱动应用）**：使用有界 256KiB 应用队列，每次 ACK/轮询即尝试
  继续向 TCP send-buffer 写入；仅对已排入发送队列的字节返还接收窗口。
  另有相同 TCP-B 应用的固定流偏移丢包版本，可确保各客户端丢失同一逻辑字节。

对照均使用 GCC 14.2 Release，同一个本地测试服务端，独立进程并按组轮换
执行顺序；CPU 0/1 分别绑定服务端和客户端，测试线程绑定 CPU 2/3（非独占）。
TCP-A/B 无损混载固定每轮 8,388,781 B 完整回显、600 个 4B 请求、15 空闲流、
6 次新增连接。读取并比较所有活动流字节、检查写半关闭后的 EOF。以下三列的
MB/s 为单向回显应用字节/耗时的中位数，不是物理网络吞吐：

| 实际 TCP 测试对端与独立组 | 每版轮数 | 上游 2ace6c2 | 合批输出 be784d6 | 修正版每 MSS 输出 |
|---|---:|---:|---:|---:|
| TCP-A，无损，第一组 | 8 | 193.31 | 11.68 | — |
| TCP-A，无损，隔离输出节奏 | 6 | 94.54 | 7.13 | 220.13 |
| TCP-A，无损，独立复测 | 8 | 62.71 | — | 175.62 |
| TCP-B，无损 | 8 | 218.87 | 250.96 | 237.95 |
| TCP-B，无损，独立复测 | 6 | 216.54 | — | 175.69 |
| TCP-B，双向按全局第127个 payload 丢包 + 慢读 | 5 | 0.15 | 1.05 | 0.15 |
| TCP-B，双向固定流偏移丢包 + 慢读 | 6 | 0.15 | 0.51 | 0.14 |
| TCP-B，混载中有意断开局部流 | 5 | 216.64 | — | 194.90 |

“—”表示本组未测。每组均为相同固定负载，而非早先根据前景执行时间决定多少个
后台大块的测试。TCP-A 中首版 8 轮有 5 轮慢于20MB/s；隔离输出节奏的6轮
有4轮，修正版仍有2轮；独立复测修正版8轮有3轮。上游也可出现秒级慢尾。
因此修正降低该对端下的风险但并未消除所有慢尾，也不能单凭此确定慢尾属于
客户端具体哪一层。TCP-B 的无损结果没有此前的大幅慢尾，修正版两组相对上游
的吞吐方向不同，仍不能宣传普遍吞吐提速。

上述丢包组固定每轮 1,048,749 B，并在本地读端设置16KiB请求接收缓冲、
暂停读取120ms；第一种每127个数据包丢失的逻辑位置可随各客户端时序而变，
不能视为完全相同的字节损失。独立固定偏移组从每条 TCP 连接 SYN 序号计，
只选 bulk 长度的数据段，双向各在流偏移0、128KiB、512KiB处第一次丢包，
6轮×4种客户端（包括另试的每8段输出）全部记录双向实际丢3、重传恢复3。
有意断连组每轮20次正常重连、另4条有限流通过本地 RST 被故意放弃；
上游和修正版各100次正常重连、20次故意断连，其他活动流仍验证完整。

这些固定可靠对端的正式组中，修正版共44轮全部完整通过；没有将故意中止的流
计作完整传输。另一次独立诊断版曾有25s bulk 超时，并记录另一次发送队列非空
却 poll 等了247ms；第二次有界 drain 候选未解决慢尾，不合入。8段输出的
折中候选虽在固定偏移丢包中得到0.61MB/s，却在 TCP-A 独立复测中8轮有4轮慢于
20MB/s、中位98.81MB/s；也不合入。仅对生产输出节奏恢复上游语义，避免把某个
微基准或某一种对端上的收益以另一对端的秒级慢尾换取。代价是丢包组曾观察到的
合批收益不再保留：如表所示回到上游附近（这不是普遍实际 WAN 速度结论）。

**最终修正版在旧包镜像的重新测量**（不是复用第一版的数字）：

| 回环镜像负载 | 每版完整传输次数 | MB/s 中位数 上游 → 最终 | 4 B RTT p50 / p95 µs 上游 → 最终 |
|---|---:|---|---|
| 单活动流 16,777,377 B | 14 | 277.4 → 350.1 | 52.1 / 95.5 → 39.4 / 81.6 |
| 单活动流 +15空闲流 8,388,781 B | 14 | 303.6 → 341.5 | 50.2 / 99.6 → 44.8 / 88.7 |

两组均7对交替 AB/BA，修正版各领先5对，数据和 EOF 全部验证，不能与真实
TCP 对端的结果合并解释。Linux ELF BSS 仍为 8,781,764 字节，相对原上游减少
4,139,808 字节（非 RSS 测量）。

本次修正通过 Linux strict/Werror 构建、ASan+UBSan 本地用例（本机无法运行
LeakSanitizer，未改变 CI）、现有 IPv4/IPv6 丢一次/乱序及生命周期/并发/CONNECT
顺序回归，且改动源文件通过 Clang、MinGW x64/i686 strict 对象编译。原生
Windows/macOS 和真实 WAN 仍须独立实测。下一步需要可控真实 TCP 对端的更多
队列和 RTO 追踪，区分对端应用策略、UDP 内核/平台行为与发送调度，不能据现有
实验断言理论最优。
