const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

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
    configureOpenSslLink(b, mod, openssl_prefix);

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
    configureOpenSslLink(b, integration_test_mod, openssl_prefix);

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
    configureOpenSslLink(b, path_mig_mod, openssl_prefix);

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

    for ([_]struct { name: []const u8, source: []const u8, description: []const u8 }{
        .{ .name = "exp-relay-switch", .source = "experiments/relay/endpoints.zig", .description = "Exercise a QUIC stream across UDP and loopback WSS routes" },
        .{ .name = "exp-relay-mesh", .source = "experiments/relay/mesh.zig", .description = "Exercise three simultaneous relay peers, mixed routes, and revocation" },
    }) |experiment| {
        const endpoints = b.createModule(.{
            .root_source_file = b.path(experiment.source),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .imports = &.{.{ .name = "octoii_net", .module = mod }},
        });
        configureOpenSslLink(b, endpoints, openssl_prefix);
        const probe = b.addExecutable(.{ .name = experiment.name, .root_module = endpoints });
        const relay = b.addSystemCommand(&.{ "go", "test", "-count=1", "-v", "-run", "^TestStandalone$", ".", "-args", "-endpoints" });
        relay.setCwd(b.path("experiments/relay"));
        relay.addArtifactArg(probe);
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
