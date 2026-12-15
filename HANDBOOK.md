# 从两台设备到一次有回执的请求

本手册使用同步 Zig 接口。先在一台机器上跑通两端，再决定应用如何保存身份、寻找对端和处理断线。示例中的请求只做回显。

## 把库接入程序

使用 Zig 0.17.1 和目标平台的 OpenSSL 3.5+ 开发文件。将解压后的包放在应用的 `vendor/octoii-net`，在应用的 `build.zig.zon` 的 `.dependencies` 中加入以下条目。

```zig
.octoii_net = .{ .path = "vendor/octoii-net" },
```

在应用的构建函数中，给已有的可执行目标 `exe` 增加导入。这里的 `target` 和 `optimize` 与应用保持一致。

```zig
const dep = b.dependency("octoii_net", .{
    .target = target,
    .optimize = optimize,
});
exe.root_module.addImport("octoii_net", dep.module("octoii_net"));
```

若依赖安装在自定义目录，在上面的参数中增加 `.@"openssl-prefix" = "/path/to/openssl"`。静态链接还需要 `.@"static-openssl" = true` 和对应目标的静态库。可选 ICE 用 `.@"libjuice-prefix"` 指向目标平台的 libjuice 安装目录。默认构建无需 libjuice。

## 在回环上完成一次往返

把以下程序保存为应用入口。两个端点都在本进程中，因此能直接交换预期公钥。真实部署必须从可信的配对记录取得这个值。

```zig
const std = @import("std");
const net = @import("octoii_net");

const service = "example.echo/v1";
const limit = net.IoOptions{ .timeout_ms = 3000 };

fn admit(ctx: ?*anyopaque, peer: net.PeerId, protocol: []const u8) net.AdmissionDecision {
    const expected: *const net.PeerId = @ptrCast(@alignCast(ctx.?));
    return if (peer.eql(expected.*) and std.mem.eql(u8, protocol, service))
        .admit
    else
        .deny;
}

fn expectByteAndEnd(stream: *net.Stream, expected: u8) !void {
    var buf: [1]u8 = undefined;
    if (try stream.readWithOptions(&buf, limit) != 1) return error.MissingByte;
    if (buf[0] != expected) return error.BadReply;
    if (try stream.readWithOptions(&buf, limit) != 0) return error.TrailingBytes;
}

pub fn main(init: std.process.Init) !void {
    var client = try net.Endpoint.init(.{ .identity = net.Identity.generate(init.io) });
    defer client.deinit();
    var allowed = client.peerId();
    var host = try net.Endpoint.init(.{
        .identity = net.Identity.generate(init.io),
        .listen_address = .{ .ip4 = .loopback(0) },
    });
    defer host.deinit();
    try host.registerProtocol(service, .{ .admission_fn = admit, .admission_ctx = &allowed });

    const expected = host.peerId();
    var storage: [net.PeerAddress.max_encoded_len]u8 = undefined;
    const ticket = try (try host.address()).encode(&storage);
    const dest = try net.PeerAddress.decode(ticket);
    if (!dest.peer_id.eql(expected)) return error.IdentityMismatch;

    var outgoing = try client.connectAddressWithOptions(dest, service, limit);
    defer outgoing.close();
    var incoming = try host.acceptConnectionWithOptions(service, limit);
    defer incoming.close();

    var request = try outgoing.openStream();
    defer request.close();
    try request.writeAllWithOptions("Q", limit);
    try request.finishWrite();

    var reply = try incoming.acceptStreamWithOptions(limit);
    defer reply.close();
    try expectByteAndEnd(&reply, 'Q');
    try reply.writeAllWithOptions("A", limit);
    try reply.finishWrite();
    try expectByteAndEnd(&request, 'A');
    std.debug.print("reply verified\n", .{});
}
```

注意调用顺序。请求方先写入首字节，接收方才等待新流。发送 FIN 只结束本方写入，反方向仍可传回结果。这里每个带选项的调用各有三秒时限。整个操作有总时限时，应用应传入剩余时间。

## 换成真实设备

**保留身份。** 示例每次启动都会生成新密钥。长期设备应由宿主保护私钥，并在重启时恢复同一身份。使用 `Identity.fromSeed` 时，种子必须保密。不要把种子、审批记录或配对口令放进地址票据。

**分享可达地址。** 换成明确的监听地址。回环地址永远指向接收方自己。通配绑定、无监听或合成的中继监听可能只导出身份。程序不会替你选择一块网卡发布。向外分享前确认地址确实适用于接收方所在的网络。

**区别地址与邀请。** `PeerAddress` 最多携带八个数值直连地址和一个 Relay 提示，可为每项指定 UTC 过期时间。用库的编解码函数读写 `octoii1_` 票据。解码值拥有自身数据。提示不能配置新的 Relay 或证书信任。配对邀请另设有效期、使用次数、目标和用户确认步骤。

**选择拨号入口。** 已登记的目标可用 `connect(peer_id, alpn)`。临时地址用 `connectAddress`，本次拨号不会写回登记。显式候选全部过期时，重新获取地址。只更新已有记录的地址用 `updatePeerCandidates`。显式成功的 `enrollPeer` 可以解除撤销，因此不能用来自动刷新地址。

**区别连接与准入。** 客户端完成握手时，服务端仍可能拒绝接入。向主机请求一个明确的服务响应，收到并验证后再显示“可用”。多个服务共用协议时还要核验具体服务，不能只看 ALPN。

## 处理拥塞、取消和退出

| 调用或结果 | 应用应采取的动作 |
| --- | --- |
| `writeWithOptions` 返回正数 | 按实际字节数推进偏移。此时对方可能尚未读取 |
| `writeAllWithOptions` 中途失败 | 前缀可能已提交。按请求编号核对进度，避免重复执行 |
| 非空缓冲区的读取返回 0 | 对端正常结束这个方向。空缓冲区的返回值不能证明 EOF |
| `resetWrite` 或 `stopRead` | 分别中止本地发送或停止接收。为应用错误码约定含义 |
| `Canceled` 或 `DeadlineExceeded` | 本次等待已结束。不能由此推断远端业务是否执行 |
| `ResourceExhausted` | 查看 `budgetSnapshot()`，限制并发并释放占用，避免立即循环重试 |
| `ConnectionLost` | 重新核对可达性。需要恢复会话时从应用确认过的进度继续 |
| `NoRoute` | 检查地址期限、目标身份和本地 Relay 绑定 |
| `IdentityMismatch` 或 `PeerRevoked` | 停止拨号并核对身份或审批记录，禁止自动改绑 |

通用做法是每个操作独占一条流。同一条流需要多个任务写入时，由应用串行化消息。流类别用于本地资源分配，不能保证网络带宽。遇到长时间停读的文件流时，可按需另建连接隔离流控。两条连接仍会竞争同一物理链路。

### 权限的作用范围

关闭一次邀请时，注销临时协议并主动结束已交付的配对连接。已经交付的普通连接仍由持有者负责。只撤销某项服务时，服务所有者应拒绝后续请求并关闭对应连接。

`revokePeer` 作用于当前 Endpoint 内该身份的所有协议。先持久保存应用拒绝决定，再逐个处理相关端点。若为未知设备建立撤销记录时收到 `OutOfMemory`，当前连接仍会清理，但后续重连保护可能未持久到端点状态中。保持应用拒绝并重试。重启前恢复拒绝记录。

### 所有权

每个返回的连接和流只交给一个负责关闭的所有者。复制 Zig 值不会创建新的所有权。关闭前协调并发任务，关闭后不再读取句柄元数据。先收尾流和连接，最后销毁端点。

`shutdown()` 会等待内部工作结束。避免从准入或连接回调中调用它或 `deinit()`。回调上下文必须活到相关工作全部结束。使用 `initWithRuntime` 时，借入的 I/O 和分配器应保持有效直到 `deinit()` 返回。同步 API 可能等待，不要直接放在要求持续响应的 UI 线程里。

## 经过中继或 VPN

Relay 和 ICE 属于实验性接口。两端需要配置可信服务地址、服务器证书名称和相应对端绑定。默认 draft1 使用稳定登记。多个同身份客户端同时拨号时，使用 draft2 的临时拨号角色和支持它的监听端。每个身份在同一个 Relay 上只有一个稳定监听位。

可选的 `negotiateIce` 使用已认证连接上的流协商候选。默认只测试 IPv4 回环。使用其他网络前要明确绑定地址、允许前缀和 STUN 设置。直连验证成功后可通过 `pathStatus()` 查看本层路径。换网时由宿主通知 `networkChanged()`。重连到 Relay 并不自动恢复丢失的业务操作。

直达 VPN 地址只能说明本组件把数据发给了该地址。无法据此判断 VPN 是否使用第三方中继，也不能据此承诺系统只会从指定接口发包。
