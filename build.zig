const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const static_openssl = b.option(bool, "static-openssl", "Link libssl.a and libcrypto.a from the OpenSSL prefix") orelse false;
    const openssl_prefix = b.option(
        []const u8,
        "openssl-prefix",
        "Path prefix containing OpenSSL 3.5+ include/ and lib/ (defaults to Homebrew openssl@3 or system paths)",
    ) orelse detectOpenSslPrefix(b);

    const translate_openssl = b.addTranslateC(.{
        .root_source_file = b.path("src/c_openssl.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    if (openssl_prefix) |prefix| {
        translate_openssl.addIncludePath(.{ .cwd_relative = b.pathJoin(&.{ prefix, "include" }) });
    }
    const juice_prefix = b.option([]const u8, "libjuice-prefix", "Enable experimental loopback ICE with include/juice/juice.h and lib/libjuice.a");
    if (juice_prefix) |prefix| {
        translate_openssl.defineCMacro("OCTOII_WITH_ICE", "1");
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
        mod.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ prefix, "lib", "libjuice.a" }) });
    }
    if (static_openssl) {
        const prefix = openssl_prefix orelse @panic("static OpenSSL needs -Dopenssl-prefix=/path/to/openssl");
        for ([_][]const u8{ "libssl.a", "libcrypto.a" }) |archive| {
            mod.addObjectFile(.{ .cwd_relative = b.pathJoin(&.{ prefix, "lib", archive }) });
        }
    } else configureOpenSslLink(b, mod, openssl_prefix);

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
    if (!static_openssl) configureOpenSslLink(b, integration_test_mod, openssl_prefix);

    const integration_tests = b.addTest(.{
        .root_module = integration_test_mod,
    });
    const run_integration_tests = b.addRunArtifact(integration_tests);

    const test_step = b.step("test", "Run unit and RFC 0001/0004 acceptance tests");
    test_step.dependOn(&run_mod_tests.step);
    test_step.dependOn(&run_integration_tests.step);

    const path_mig_mod = b.createModule(.{
        .root_source_file = b.path("tests/path_migration_experiment.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });
    if (!static_openssl) configureOpenSslLink(b, path_mig_mod, openssl_prefix);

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

    const topology_mod = b.createModule(.{
        .root_source_file = b.path("experiments/topology.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .imports = &.{
            .{ .name = "octoii_net", .module = mod },
        },
    });
    if (!static_openssl) configureOpenSslLink(b, topology_mod, openssl_prefix);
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
    if (!static_openssl) configureOpenSslLink(b, impairment_mod, openssl_prefix);
    const impairment_tests = b.addTest(.{
        .root_module = impairment_mod,
    });
    const run_impairment_tests = b.addRunArtifact(impairment_tests);
    test_step.dependOn(&run_impairment_tests.step);

    const impairment_seed = b.option([]const u8, "impairment-seed", "Override Stage 4C PRNG seed (decimal or 0x hex)");
    const impairment_only = b.option([]const u8, "impairment-only", "Filter Stage 4C scenarios (e.g. baseline, combined, stalled, boundary)");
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
        "Run Stage 4C controlled user-space UDP network impairment suite (single vs separate bulk)",
    );
    exp_impairment_step.dependOn(&run_impairment.step);

    for ([_]struct { name: []const u8, source: []const u8, description: []const u8 }{
        .{ .name = "exp-relay-switch", .source = "experiments/relay/endpoints.zig", .description = "Exercise a QUIC stream across UDP and loopback WSS routes" },
        .{ .name = "exp-relay-recovery", .source = "experiments/relay/recovery.zig", .description = "Restart the relay and verify fresh admission and direct continuity" },
        .{ .name = "exp-auto-path", .source = "experiments/relay/automatic.zig", .description = "Verify authenticated UDP promotion, fallback, and recovery over a live QUIC stream" },
        .{ .name = "exp-relay-mesh", .source = "experiments/relay/mesh.zig", .description = "Exercise three simultaneous relay peers, mixed routes, and revocation" },
        .{ .name = "exp-relay-topology", .source = "experiments/relay/topology.zig", .description = "Verify same-peer same-ALPN primary and bulk connections across relay, path switch, and revocation" },
    }) |experiment| {
        const endpoints = b.createModule(.{
            .root_source_file = b.path(experiment.source),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "octoii_net", .module = mod }},
        });
        if (!static_openssl) configureOpenSslLink(b, endpoints, openssl_prefix);
        const probe = b.addExecutable(.{ .name = experiment.name, .root_module = endpoints });
        const relay = b.addSystemCommand(&.{ "go", "test", "-count=1", "-v", "-run", "^TestStandalone$", ".", "-args", "-endpoints" });
        relay.setCwd(b.path("experiments/relay"));
        relay.addArtifactArg(probe);
        if (std.mem.eql(u8, experiment.name, "exp-relay-recovery")) relay.addArg("-restart-relay");
        if (std.mem.eql(u8, experiment.name, "exp-relay-mesh")) relay.addArg("-check-links");
        b.step(experiment.name, experiment.description).dependOn(&relay.step);
    }
}

fn configureOpenSslLink(b: *std.Build, mod: *std.Build.Module, prefix: ?[]const u8) void {
    if (prefix) |p| {
        const include_dir = b.pathJoin(&.{ p, "include" });
        const lib_dir = b.pathJoin(&.{ p, "lib" });
        mod.addIncludePath(.{ .cwd_relative = include_dir });
        mod.addLibraryPath(.{ .cwd_relative = lib_dir });
        mod.addRPath(.{ .cwd_relative = lib_dir });
    }
    mod.linkSystemLibrary("ssl", .{});
    mod.linkSystemLibrary("crypto", .{});
}

fn detectOpenSslPrefix(b: *std.Build) ?[]const u8 {
    const candidates = [_][]const u8{
        "/opt/homebrew/opt/openssl@3",
        "/usr/local/opt/openssl@3",
        "/opt/homebrew/opt/openssl",
        "/usr/local/opt/openssl",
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
