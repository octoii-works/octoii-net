const std = @import("std");
const builtin = @import("builtin");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const resolved_target = target.result;
    const is_native_target =
        resolved_target.os.tag == builtin.os.tag and
        resolved_target.cpu.arch == builtin.cpu.arch and
        resolved_target.abi == builtin.abi;

    const static_openssl = b.option(bool, "static-openssl", "Link static OpenSSL archives (libssl/libcrypto) from -Dopenssl-prefix") orelse false;
    const openssl_prefix = b.option(
        []const u8,
        "openssl-prefix",
        "Path prefix containing target OpenSSL 3.5+ include/ and lib/ (or lib64/); auto-detected only on native macOS",
    ) orelse if (is_native_target) detectOpenSslPrefix(b, resolved_target) else null;

    const translate_openssl = b.addTranslateC(.{
        .root_source_file = b.path("src/transport/c_openssl.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    if (openssl_prefix) |prefix| {
        translate_openssl.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ prefix, "include" }) });
    }
    const juice_prefix = b.option([]const u8, "libjuice-prefix", "Enable experimental ICE with target include/juice/juice.h and lib/libjuice.a");
    if (juice_prefix) |prefix| {
        translate_openssl.defineCMacro("OCTOII_WITH_ICE", "1");
        translate_openssl.defineCMacro("JUICE_STATIC", "1");
        translate_openssl.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ prefix, "include" }) });
    }
    const c_openssl_mod = translate_openssl.createModule();

    const mod = b.addModule("octoii_net", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "c_openssl", .module = c_openssl_mod },
        },
    });
    if (juice_prefix) |prefix| {
        const juice_lib_dir = resolveLibDir(b, prefix, &.{"libjuice.a"});
        mod.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ juice_lib_dir, "libjuice.a" }) });
        if (resolved_target.os.tag == .windows) {
            for ([_][]const u8{ "ws2_32", "iphlpapi", "bcrypt" }) |sys_lib| {
                mod.linkSystemLibrary(sys_lib, .{ .use_pkg_config = .no });
            }
        }
    }
    linkOpenSsl(b, mod, resolved_target, is_native_target, static_openssl, openssl_prefix);

    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const integration_test_mod = b.createModule(.{
        .root_source_file = b.path("tests/acceptance.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });

    const integration_tests = b.addTest(.{
        .root_module = integration_test_mod,
    });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step("test", "Run unit and RFC 0001/0004 acceptance tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_integration_tests.step);

    const check_step = b.step("check", "Compile and link SDK unit and acceptance tests without executing them");
    check_step.dependOn(&mod_tests.step);
    check_step.dependOn(&integration_tests.step);

    const internal_openssl_mod = b.createModule(.{
        .root_source_file = b.path("src/internal_openssl.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "c_openssl", .module = c_openssl_mod },
        },
    });
    linkOpenSsl(b, internal_openssl_mod, resolved_target, is_native_target, static_openssl, openssl_prefix);

    const path_mig_mod = b.createModule(.{
        .root_source_file = b.path("tests/path_migration_experiment.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "internal_openssl", .module = internal_openssl_mod },
        },
    });

    const path_mig_exe = b.addExecutable(.{
        .name = "exp-path-migration",
        .root_module = path_mig_mod,
    });
    const run_path_mig = b.addRunArtifact(path_mig_exe);
    const exp_path_mig_step = b.step(
        "exp-path-migration",
        "Run zero-fork OpenSSL QUIC DgramPair path migration experiment",
    );
    exp_path_mig_step.dependOn(&run_path_mig.step);

    const internal_probe_proto_mod = b.createModule(.{
        .root_source_file = b.path("src/internal_probe_proto.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "c_openssl", .module = c_openssl_mod },
        },
    });
    linkOpenSsl(b, internal_probe_proto_mod, resolved_target, is_native_target, static_openssl, openssl_prefix);

    const direct_probe_proto_mod = b.createModule(.{
        .root_source_file = b.path("experiments/direct_probe_proto.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "internal_probe_proto", .module = internal_probe_proto_mod },
        },
    });
    const direct_probe_proto_exe = b.addExecutable(.{
        .name = "exp-direct-probe-proto",
        .root_module = direct_probe_proto_mod,
    });
    const run_direct_probe_proto = b.addRunArtifact(direct_probe_proto_exe);
    b.step(
        "exp-direct-probe-proto",
        "Run 0.6.2 P0 ordinary Direct coalesced probe & capability/demux feasibility prototype",
    ).dependOn(&run_direct_probe_proto.step);

    const topology_mod = b.createModule(.{
        .root_source_file = b.path("experiments/topology.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });
    const topology_exe = b.addExecutable(.{
        .name = "exp-topology",
        .root_module = topology_mod,
    });
    const run_topology = b.addRunArtifact(topology_exe);
    const exp_topology_step = b.step(
        "exp-topology",
        "Compare single-connection vs separate bulk connection to the same peer and ALPN",
    );
    exp_topology_step.dependOn(&run_topology.step);

    const impairment_mod = b.createModule(.{
        .root_source_file = b.path("experiments/impairment.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });
    const impairment_tests = b.addTest(.{
        .root_module = impairment_mod,
    });
    const run_impairment_tests = b.addRunArtifact(impairment_tests);
    test_step.dependOn(&run_impairment_tests.step);

    const impairment_seed = b.option([]const u8, "impairment-seed", "Override impairment suite PRNG seed (decimal or 0x hex)");
    const impairment_only = b.option([]const u8, "impairment-only", "Filter impairment scenarios (e.g. baseline, combined, stalled, boundary)");
    const impairment_exe = b.addExecutable(.{
        .name = "exp-impairment",
        .root_module = impairment_mod,
    });
    const run_impairment = b.addRunArtifact(impairment_exe);
    if (impairment_seed) |seed| {
        run_impairment.addArgs(&.{ "--seed", seed });
    }
    if (impairment_only) |only| {
        run_impairment.addArgs(&.{ "--only", only });
    }
    const exp_impairment_step = b.step(
        "exp-impairment",
        "Run controlled user-space UDP network impairment suite (single vs separate bulk)",
    );
    exp_impairment_step.dependOn(&run_impairment.step);

    for ([_]struct { name: []const u8, source: []const u8, description: []const u8 }{
        .{ .name = "exp-relay-switch", .source = "experiments/relay/endpoints.zig", .description = "Exercise a QUIC stream across UDP and loopback WSS routes" },
        .{ .name = "exp-relay-recovery", .source = "experiments/relay/recovery.zig", .description = "Restart the relay and verify fresh admission and direct continuity" },
        .{ .name = "exp-auto-path", .source = "experiments/relay/automatic.zig", .description = "Verify authenticated UDP promotion, fallback, and recovery over a live QUIC stream" },
        .{ .name = "exp-relay-mesh", .source = "experiments/relay/mesh.zig", .description = "Exercise three simultaneous relay peers, mixed routes, and revocation" },
        .{ .name = "exp-relay-topology", .source = "experiments/relay/topology.zig", .description = "Verify same-peer same-ALPN primary and bulk connections across relay, path switch, and revocation" },
        .{ .name = "exp-relay-policy", .source = "experiments/relay/relay_policy.zig", .description = "Verify strict Relay-only PathPolicy against standalone octoii-relay with live UDP trap, reconnect, and async dials" },
    }) |experiment| {
        const endpoints = b.createModule(.{
            .root_source_file = b.path(experiment.source),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "octoii_net", .module = mod }},
        });
        const probe = b.addExecutable(.{ .name = experiment.name, .root_module = endpoints });
        const relay = b.addSystemCommand(&.{ "go", "test", "-count=1", "-v", "-run", "^TestStandalone$", ".", "-args", "-endpoints" });
        relay.setCwd(b.path("experiments/relay"));
        relay.addArtifactArg(probe);
        if (std.mem.eql(u8, experiment.name, "exp-relay-recovery") or std.mem.eql(u8, experiment.name, "exp-relay-policy")) relay.addArg("-restart-relay");
        if (std.mem.eql(u8, experiment.name, "exp-relay-mesh")) relay.addArg("-check-links");
        b.step(experiment.name, experiment.description).dependOn(&relay.step);
    }

    const managed_contacts_mod = b.createModule(.{
        .root_source_file = b.path("experiments/relay/managed_contacts.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = mod }},
    });
    const managed_contacts_exe = b.addExecutable(.{
        .name = "exp-relay-managed",
        .root_module = managed_contacts_mod,
    });
    const managed_contacts_run = b.addSystemCommand(&.{
        "go", "test", "-count=1", "-v", "-run", "^TestManagedContactsStandalone$", ".", "-args", "-managed-probe",
    });
    managed_contacts_run.setCwd(b.path("experiments/relay"));
    managed_contacts_run.addArtifactArg(managed_contacts_exe);
    b.step(
        "exp-relay-managed",
        "Verify F1 Host-managed contact permissions end-to-end against standalone octoii-relay",
    ).dependOn(&managed_contacts_run.step);

    const invite_pairing_mod = b.createModule(.{
        .root_source_file = b.path("experiments/relay/invite_pairing.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = mod }},
    });
    const invite_pairing_exe = b.addExecutable(.{
        .name = "exp-relay-invite",
        .root_module = invite_pairing_mod,
    });
    const invite_pairing_run = b.addSystemCommand(&.{
        "go", "test", "-count=1", "-v", "-run", "^TestManagedInvitePairingAndRepairStandalone$", ".", "-args", "-invite-probe",
    });
    invite_pairing_run.setCwd(b.path("experiments/relay"));
    invite_pairing_run.addArtifactArg(invite_pairing_exe);
    b.step(
        "exp-relay-invite",
        "Verify F2 single-use Relay invitations and targeted revocation repair end-to-end against standalone octoii-relay",
    ).dependOn(&invite_pairing_run.step);

    const worker_probe = b.addSystemCommand(&.{ "node", "experiments/cloudflare/test/sdk.mjs" });
    worker_probe.addArtifactArg(invite_pairing_exe);
    b.step(
        "exp-cloudflare-relay",
        "Run the public Zig pairing probe against a local Worker and SQLite Durable Objects",
    ).dependOn(&worker_probe.step);

    const origin_repair_mod = b.createModule(.{
        .root_source_file = b.path("experiments/relay/origin_direct_repair.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = mod }},
    });
    const origin_repair_exe = b.addExecutable(.{
        .name = "exp-origin-repair",
        .root_module = origin_repair_mod,
    });
    const origin_repair_run = b.addSystemCommand(&.{
        "go", "test", "-count=1", "-v", "-run", "^TestOriginAndDirectRepairStandalone$", ".", "-args", "-origin-repair-probe",
    });
    origin_repair_run.setCwd(b.path("experiments/relay"));
    origin_repair_run.addArtifactArg(origin_repair_exe);
    b.step(
        "exp-origin-repair",
        "Verify 0.6.0 mixed Direct+Relay admission origin, same-port Direct pairing/repair window, and non-blocking observation",
    ).dependOn(&origin_repair_run.step);

    const early_handover_mod = b.createModule(.{
        .root_source_file = b.path("experiments/relay/early_handover.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = mod }},
    });
    const early_handover_exe = b.addExecutable(.{
        .name = "exp-early-handover",
        .root_module = early_handover_mod,
    });
    const early_handover_run = b.addSystemCommand(&.{
        "go", "test", "-count=1", "-v", "-run", "^TestEarlyHandoverTwoProcessStandalone$", ".", "-args", "-early-handover-bin",
    });
    early_handover_run.setCwd(b.path("experiments/relay"));
    early_handover_run.addArtifactArg(early_handover_exe);
    b.step(
        "exp-early-handover",
        "Verify 0.6.1 two-process early handover across fixed Direct+Relay endpoints against standalone octoii-relay",
    ).dependOn(&early_handover_run.step);

    const if_disappear_mod = b.createModule(.{
        .root_source_file = b.path("experiments/relay/if_disappear.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = mod }},
    });
    const if_disappear_exe = b.addExecutable(.{
        .name = "exp-if-disappear",
        .root_module = if_disappear_mod,
    });
    b.step(
        "exp-if-disappear",
        "Build standalone OS interface disappearance & recreation probe binary",
    ).dependOn(&b.addInstallArtifact(if_disappear_exe, .{}).step);

    const e4_accept_mod = b.createModule(.{
        .root_source_file = b.path("experiments/e4/accept.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = mod }},
    });
    const e4_accept_exe = b.addExecutable(.{
        .name = "exp-e4-accept",
        .root_module = e4_accept_mod,
    });
    b.step(
        "exp-e4-accept",
        "Build standalone cross-device E4 Host/Client acceptance CLI (public API only)",
    ).dependOn(&b.addInstallArtifact(e4_accept_exe, .{}).step);

    const multi_proc_mod = b.createModule(.{
        .root_source_file = b.path("experiments/relay/multi_process.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{.{ .name = "octoii_net", .module = mod }},
    });
    const multi_proc_exe = b.addExecutable(.{ .name = "exp-multi-process-peer", .root_module = multi_proc_mod });
    const multi_proc_run = b.addSystemCommand(&.{
        "go", "test", "-count=1", "-v", "-run", "^TestMultiProcessSharedIdentity$", ".", "-args", "-peer",
    });
    multi_proc_run.setCwd(b.path("experiments/relay"));
    multi_proc_run.addArtifactArg(multi_proc_exe);
    b.step(
        "exp-multi-process",
        "Run true multi-process shared-identity direct UDP + standalone octoii-relay.v1 E2E suite",
    ).dependOn(&multi_proc_run.step);

    const multi_proc_impair_mod = b.createModule(.{
        .root_source_file = b.path("experiments/relay/multi_process_impair.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
            .{ .name = "impairment", .module = impairment_mod },
        },
    });
    const multi_proc_impair_exe = b.addExecutable(.{
        .name = "exp-multi-process-impair-peer",
        .root_module = multi_proc_impair_mod,
    });
    const multi_proc_impair_run = b.addSystemCommand(&.{
        "go", "test", "-count=1", "-v", "-run", "^TestMultiProcessImpairmentAndStress$", ".", "-args", "-impair-peer",
    });
    multi_proc_impair_run.setCwd(b.path("experiments/relay"));
    multi_proc_impair_run.addArtifactArg(multi_proc_impair_exe);
    b.step(
        "exp-multi-process-impair",
        "Run multi-process controlled weak-network impairment & concurrent stress suite (requires -Dlibjuice-prefix)",
    ).dependOn(&multi_proc_impair_run.step);

    const pairing_mod = b.createModule(.{
        .root_source_file = b.path("experiments/pairing/isolation.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });
    const pairing_exe = b.addExecutable(.{
        .name = "exp-pairing-isolation",
        .root_module = pairing_mod,
    });
    const run_pairing = b.addRunArtifact(pairing_exe);
    b.step(
        "exp-pairing-isolation",
        "Run dual-ALPN first-pairing, invitation closure, and same-identity re-pairing isolation suite",
    ).dependOn(&run_pairing.step);

    const el_bench_mod = b.createModule(.{
        .root_source_file = b.path("experiments/eventloop/baseline.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });
    el_bench_mod.addCSourceFile(.{ .file = b.path("experiments/eventloop/metrics.c") });
    const el_bench_exe = b.addExecutable(.{
        .name = "exp-eventloop-baseline",
        .root_module = el_bench_mod,
    });
    const run_el_bench = b.addRunArtifact(el_bench_exe);
    b.step(
        "exp-eventloop-baseline",
        "Measure direct Endpoint Reactor scheduling baseline (wakes, empty turns, deadlines, CPU, RSS, FD, threads)",
    ).dependOn(&run_el_bench.step);

    const el_relay_run = b.addSystemCommand(&.{
        "go", "test", "-count=1", "-v", "-run", "^TestEventLoopRelayBaseline$", ".", "-args", "-el-bench",
    });
    el_relay_run.setCwd(b.path("experiments/relay"));
    el_relay_run.addArtifactArg(el_bench_exe);
    if (juice_prefix != null) {
        el_relay_run.addArg("-el-ice");
    }
    b.step(
        "exp-eventloop-baseline-relay",
        "Measure Relay (and optional ICE) Endpoint Reactor scheduling baseline against standalone octoii-relay",
    ).dependOn(&el_relay_run.step);

    const host_loop_mod = b.createModule(.{
        .root_source_file = b.path("experiments/consumer/host_loop.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });
    const host_loop_exe = b.addExecutable(.{
        .name = "exp-host-loop",
        .root_module = host_loop_mod,
    });
    const run_host_loop = b.addRunArtifact(host_loop_exe);
    b.step(
        "exp-host-loop",
        "Run independent kqueue/epoll external consumer proving HostWaker + budgeted drainEvents + reliable rearm",
    ).dependOn(&run_host_loop.step);

    const sim_seed = b.option([]const u8, "sim-seed", "Fixed PRNG seed (decimal or 0x hex) for exp-sim deterministic replay");
    const sim_days = b.option([]const u8, "sim-days", "Virtual days (1..365, default 30) for exp-sim 30-day recovery scenario");
    const sim_scenario = b.option([]const u8, "sim-scenario", "Scenario selector for exp-sim (all, 30day, capacity, dial, admission-probe, contact-sync, invite)");
    const sim_mod = b.createModule(.{
        .root_source_file = b.path("src/sim_cli.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const sim_exe = b.addExecutable(.{
        .name = "exp-sim",
        .root_module = sim_mod,
    });
    const run_sim = b.addRunArtifact(sim_exe);
    if (sim_seed) |seed| {
        run_sim.addArgs(&.{ "--seed", seed });
    }
    if (sim_days) |days| {
        run_sim.addArgs(&.{ "--days", days });
    }
    if (sim_scenario) |sc| {
        run_sim.addArgs(&.{ "--scenario", sc });
    }
    b.step(
        "exp-sim",
        "Run RFC-0009 S3 deterministic virtual-clock simulation and bit-identical SHA-256 replay (zero sockets/sleeps)",
    ).dependOn(&run_sim.step);
}

fn linkOpenSsl(
    b: *std.Build,
    mod: *std.Build.Module,
    resolved_target: std.Target,
    is_native_target: bool,
    static_openssl: bool,
    openssl_prefix: ?[]const u8,
) void {
    if (static_openssl) {
        const prefix = openssl_prefix orelse @panic("static OpenSSL requires -Dopenssl-prefix=/path/to/target-openssl");
        const archives: [2][]const u8 = if (resolved_target.os.tag == .windows and resolved_target.abi == .msvc)
            .{ "libssl.lib", "libcrypto.lib" }
        else
            .{ "libssl.a", "libcrypto.a" };
        const ssl_lib_dir = resolveLibDir(b, prefix, &archives);
        for (archives) |archive| {
            mod.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ ssl_lib_dir, archive }) });
        }
        if (resolved_target.os.tag == .windows) {
            for ([_][]const u8{ "ws2_32", "crypt32", "advapi32", "bcrypt" }) |sys_lib| {
                mod.linkSystemLibrary(sys_lib, .{ .use_pkg_config = .no });
            }
        }
    } else configureOpenSslLink(b, mod, resolved_target, is_native_target, openssl_prefix);
}

fn configureOpenSslLink(
    b: *std.Build,
    mod: *std.Build.Module,
    resolved_target: std.Target,
    is_native_target: bool,
    prefix: ?[]const u8,
) void {
    const use_pkg_config: std.Build.Module.SystemLib.UsePkgConfig =
        if (prefix == null and is_native_target) .yes else .no;
    if (prefix) |p| {
        const include_dir = b.pathJoin(&.{ p, "include" });
        const lib_dir = resolveLibDir(b, p, &.{
            "libssl.so",
            "libssl.dylib",
            "libssl.dll.a",
            "libssl.a",
            "libssl.lib",
        });
        mod.addIncludePath(.{ .cwd_relative = include_dir });
        mod.addLibraryPath(.{ .cwd_relative = lib_dir });
        const supports_rpath = resolved_target.os.tag != .windows and
            (!resolved_target.os.tag.isDarwin() or resolved_target.os.tag == .macos);
        if (supports_rpath) {
            mod.addRPath(.{ .cwd_relative = lib_dir });
        }
    }
    mod.linkSystemLibrary("ssl", .{ .use_pkg_config = use_pkg_config });
    mod.linkSystemLibrary("crypto", .{ .use_pkg_config = use_pkg_config });
}

fn resolveLibDir(b: *std.Build, prefix: []const u8, probes: []const []const u8) []const u8 {
    const io = b.graph.io;
    for ([_][]const u8{ "lib", "lib64" }) |subdir| {
        const dir = b.pathJoin(&.{ prefix, subdir });
        for (probes) |name| {
            const candidate = b.pathJoin(&.{ dir, name });
            if (std.Io.Dir.cwd().access(io, candidate, .{})) |_| {
                return dir;
            } else |_| {}
        }
    }
    return b.pathJoin(&.{ prefix, "lib" });
}

fn detectOpenSslPrefix(b: *std.Build, resolved_target: std.Target) ?[]const u8 {
    if (resolved_target.os.tag != .macos) return null;
    const candidates: [4][]const u8 = if (resolved_target.cpu.arch == .aarch64) .{
        "/opt/homebrew/opt/openssl@3",
        "/opt/homebrew/opt/openssl",
        "/usr/local/opt/openssl@3",
        "/usr/local/opt/openssl",
    } else .{
        "/usr/local/opt/openssl@3",
        "/usr/local/opt/openssl",
        "/opt/homebrew/opt/openssl@3",
        "/opt/homebrew/opt/openssl",
    };
    const io = b.graph.io;
    for (candidates) |candidate| {
        const header = b.pathJoin(&.{ candidate, "include", "openssl", "quic.h" });
        if (std.Io.Dir.cwd().access(io, header, .{})) |_| {
            return candidate;
        } else |_| {}
    }
    return null;
}
