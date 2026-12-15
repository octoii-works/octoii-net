# 维护一条跨设备连接

[项目首页](../README.md)说明用户可以做什么。[接入手册](../HANDBOOK.md)演示一次往返。本篇从故障入手，说明修改传输实现时需要守住的边界，以及怎样在发布前验证它们。

## 先确定故障影响了谁

同一台电脑可以同时运行终端客户端、图形客户端和一个对外服务。它们可能共用设备公钥，却没有共同的进程生命周期。排查问题时先分清下面四层。

| 范围 | 发生变化时应观察什么 |
| --- | --- |
| 设备在本应用中的批准记录 | Host 持久保存决定。普通换址不能解除撤销。重新批准必须绑定正确的设备和当前邀请 |
| 某个端点上的服务 | 停止接收新连接、取消旧准入和关闭已交付连接是不同动作。检查应用对每一项的处理 |
| 一条通往对端的路径 | 多个连接可以共享路径。关闭一个连接后，剩余连接仍须用自己的认证材料验证路径 |
| 一个操作使用的流 | 读取、写入、半关闭和取消各有方向。传输终止后由应用检查操作结果 |

当两个应用需要独立撤销时，优先隔离端点与授权记录。若还要在同一 Relay 上分别监听，必须考虑稳定监听权。为两个独立发布者使用不同的应用身份，或明确指定谁拥有监听入口。新建进程不会自动获得第二个监听位。

## 用三个故障检验设计

### 设备换了地址

用户选择的是原先批准的服务。过期候选可以丢弃，新的 IP 只能作为一次连接尝试的线索。目标身份不符时不能向对方交付操作。若路径只允许走指定接口，还需要验证实际收发接口、探测和重连。仅匹配 IP 前缀不能提供这种保证。

已经建立的连接可以在具备相应配置时切换路径。ICE 找到候选后要经过认证探测。检查两端的路径、切换计数和原流字节偏移。只看到一次低延迟回复不足以证明期间一直直连。

### 文件传输挤占了终端

先同时测没有传输时和持续传输时的终端回显。确保测量前后都有活跃发送者，服务端在采样期间实际收到文件字节。然后让接收方停读，比较共用连接与单独连接的表现。恢复读取后逐字节核对先前已提交的数据。

分别记录成功样本数、超时数、p50、p95、p99、最大值和有效吞吐。分位用最近秩，小样本的 p99 往往就是最大值。单独连接可以隔离连接级流控，但不能增加接入链路的可用带宽。

### Relay 重启了

稳定监听负责接收请求。draft2 拨号进程各自获得临时回程路由。Relay 根据认证会话标记来源，并将回程权限限制到联系过的监听租约。临时编号只在相应会话内有意义。接收端还须验证内层设备身份。

断开 Relay 时分别观察依赖中继的连接和已验证的直连。前者可能丢失，后者可以继续。重新登记后，旧回调、旧准入和旧包不得进入新会话。仍持有失去原中继的直连时，同一拨号端点对该目标新拨号可能返回 `NoRoute`。等旧连接结束后再建立新连接。

## 在本机验证

从仓库根目录串行执行。Zig 使用 0.17.1，Go 模块要求 1.26 或更新版本。依赖来源和摘要以 [deps.env](../experiments/release/deps.env) 为准。源码包消费者需要目标平台的 OpenSSL 头文件及配套的 ssl、crypto 两个库。

| 要验证的问题 | 命令 |
| --- | --- |
| 最小应用能否只依赖公开包 | `bash experiments/consumer/run.sh --minimal` |
| 错误、取消和资源所有权是否一致 | `bash experiments/consumer/run.sh --contract` |
| 核心与验收用例 | `zig build test --summary all` |
| 优化构建 | `zig build test -Doptimize=ReleaseSafe --summary all` |
| 配对邀请与正常访问是否隔离 | `zig build exp-pairing-isolation` |
| 流控和物理瓶颈分别产生什么影响 | `zig build exp-impairment -Doptimize=ReleaseSafe` |
| 中继切换与故障恢复 | `zig build exp-relay-switch`、`zig build exp-relay-recovery` |
| 同身份多进程 | `zig build exp-multi-process` |
| 反复创建、取消、撤销和销毁 | `bash experiments/soak/run.sh --mode short` |

配对实验使用真实回环 QUIC，但审批、票据交接和业务响应由测试程序模拟。Go Relay 测试使用独立进程。默认构建可能跳过需要 libjuice 的用例。启用 ICE 时把环境变量 `JUICE` 设为包含目标头文件和静态库的安装前缀。

```sh
zig build test -Doptimize=ReleaseSafe -Dlibjuice-prefix="$JUICE" --summary all
zig build exp-multi-process-impair -Doptimize=ReleaseSafe -Dlibjuice-prefix="$JUICE"
bash experiments/consumer/run.sh --ice --libjuice-prefix "$JUICE"
```

网络损伤实验模拟延迟、限速、丢包和黑洞。观察每个方向实际送出的 QUIC 包，分开统计探针与 STUN。模拟端口映射无法证明公网穿透成功。需要验证两台物理设备时，先记录两端系统、接口、地址族和网络限制，再记录首次可用时间、切网中断窗口、重连结果和其他设备是否受影响。

## 单独运行 Relay

最短的自测路径是 `zig build exp-relay-switch`。如需自己启动服务，先准备服务端证书链、私钥和允许列表。列表每行一个 64 位十六进制 Ed25519 公钥，包含监听方和拨号方。以下示例只监听本机。

```sh
cd relay
go vet ./...
go test -race -count=1 ./...
go build -o ./octoii-relay ./cmd/octoii-relay
./octoii-relay -listen 127.0.0.1:8443 -tls-cert server.pem -tls-key server.key -allow-file peers.txt
```

客户端的 `RelayConfig.address` 指向实际服务，`server_name` 必须与证书匹配，私有 CA 通过 `ca_file` 指定。默认路径为 `/relay`。双方仍需在端点绑定对端路由。重复稳定登记时先找出已有监听进程。遇到拒绝访问时分别核对 Relay 允许列表、端点路由和应用准入。

## 下一步如何取舍

每次只引入一个可独立验证的能力。下表是设计门槛，未通过前不要把目标写成公开保证。

| 问题 | 接受新实现的条件 |
| --- | --- |
| 宿主只有一个事件循环 | 独立应用能被唤醒，限量取出合并事件。队列满、撤销、旧句柄复用和取消竞态均不丢终态。宿主调用不等引擎锁、网络或回收。分开测宿主与内部空唤醒 |
| 内部逻辑重复 | 同步与事件调用复用同一条拨号、准入和回收路径。迁移前后运行相同的消费者与故障用例 |
| 用户限定网络 | 仅中继时不发直连探测。仅私网时在换网和唤醒后仍限制实际接口。平台无法兑现时明确拒绝 |
| 陌生设备从公网首次联系 | 阻断直连 UDP 后，单一稳定监听仍可接收有时效的定向配对。批准持久化之前执行入口保持关闭。丢回执、重启、再次撤销均不能复活旧授权 |
| 现有应用不想链接库 | 先让一个未修改的 TCP 客户端访问一个固定服务。验证本机调用者隔离、服务目标绑定和退压，再评估共享 Agent |

## 交付前的证据

Linux 宿主可以执行 `bash experiments/linux/run.sh --mode full --build-openssl --with-ice --with-soak`。Apple Silicon 也可执行 `bash experiments/linux/vz_arm64.sh --mode full`，它会准备依赖并在隔离的 ARM64 Linux 虚拟机内运行。默认取已提交快照。报告时区分虚拟机、裸机和仅交叉链接，不能用编译结果替代运行结果。

在干净提交上执行以下预演。输出目录必须在仓库外且为空。预演产生本地产物，不会发布版本。

```sh
out=$(mktemp -d)
bash experiments/release/rehearsal.sh --ref HEAD --out "$out"
bash experiments/release/rehearsal.sh --verify-bundle "$out" --ref HEAD
```

确认 Zig 包包含首页、接入手册、许可证和库源码，排除维护指南及实验。检查独立构建的产物摘要、包外消费者、Relay 冒烟测试和损坏包拒绝结果。摘要证明内容一致性，验证来源还需要可信渠道。
