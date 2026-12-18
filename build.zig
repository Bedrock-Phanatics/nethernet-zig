const std = @import("std");

fn createModule(
    b: *std.Build,
    path: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
) *std.Build.Module {
    return b.createModule(.{
        .root_source_file = b.path(path),
        .target = target,
        .optimize = optimize,
    });
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    _ = b.option([]const u8, "native-prefix", "Deprecated, no external transport installation required");
    const fuzz_iterations = b.option(
        usize,
        "fuzz-iterations",
        "Number of deterministic fuzz inputs",
    ) orelse 20_000;
    const native_test_filter = b.option(
        []const u8,
        "native-test-filter",
        "Run only matching native tests",
    );
    const native_filters: []const []const u8 = if (native_test_filter) |filter| &.{filter} else &.{};
    const handshake_pairs = b.option(usize, "handshake-pairs", "Concurrent native test pairs (1-100)") orelse 8;
    if (handshake_pairs == 0 or handshake_pairs > 100) @panic("handshake-pairs must be 1-100");

    const tracy = b.option(bool, "tracy", "Emit Tracy profiler zones") orelse false;
    const sanitize_thread = b.option(bool, "sanitize-thread", "Instrument nethernet and the stress harness with TSan") orelse false;

    const build_options = b.addOptions();
    build_options.addOption(usize, "fuzz_iterations", fuzz_iterations);
    build_options.addOption(usize, "handshake_pairs", handshake_pairs);

    const trace_options = b.addOptions();
    trace_options.addOption(bool, "tracy", tracy);

    const nethernet = b.addModule("nethernet", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const local_rtc = b.option(bool, "local-rtc", "Use the sibling rtc-zig checkout") orelse false;
    const rtc = b.lazyDependency(if (local_rtc) "rtc_local" else "rtc", .{
        .target = target,
        .optimize = optimize,
        .@"sanitize-thread" = sanitize_thread,
    }) orelse return;
    nethernet.addImport("rtc", rtc.module("rtc"));
    nethernet.addCSourceFile(.{ .file = b.path("src/transport/interfaces.c") });
    if (target.result.os.tag == .windows) nethernet.linkSystemLibrary("iphlpapi", .{});
    nethernet.addOptions("trace_options", trace_options);
    if (sanitize_thread) nethernet.sanitize_thread = true;
    if (tracy) {
        if (b.lazyDependency("tracy", .{})) |dependency| {
            const library = b.addLibrary(.{
                .name = "tracy",
                .root_module = b.createModule(.{
                    .target = target,
                    .optimize = optimize,
                    .link_libc = true,
                    .link_libcpp = true,
                }),
            });
            library.root_module.addCMacro("TRACY_ENABLE", "");
            library.root_module.addCSourceFile(.{
                .file = dependency.path("public/TracyClient.cpp"),
                .flags = &.{"-fno-sanitize=undefined"},
            });
            if (target.result.os.tag == .windows) {
                library.root_module.linkSystemLibrary("ws2_32", .{});
                library.root_module.linkSystemLibrary("dbghelp", .{});
            }
            nethernet.linkLibrary(library);
        }
    }

    const core = createModule(b, "src/core.zig", target, optimize);

    const unit_tests = b.addTest(.{ .root_module = core });
    const run_unit_tests = b.addRunArtifact(unit_tests);

    const wire_module = createModule(b, "tests/wire.zig", target, optimize);
    wire_module.addImport("nethernet_core", core);
    const wire_tests = b.addTest(.{ .root_module = wire_module });
    const run_wire_tests = b.addRunArtifact(wire_tests);

    const test_step = b.step("test", "Run core unit and wire-format tests");
    test_step.dependOn(&run_unit_tests.step);
    test_step.dependOn(&run_wire_tests.step);

    const fuzz_module = b.createModule(.{
        .root_source_file = b.path("tests/fuzz.zig"),
        .error_tracing = false,
        .target = target,
        .optimize = optimize,
    });
    fuzz_module.addImport("nethernet_core", core);
    fuzz_module.addOptions("build_options", build_options);
    const fuzz_tests = b.addTest(.{
        .root_module = fuzz_module,
        .use_llvm = true,
        .use_lld = true,
    });
    const run_fuzz = b.addRunArtifact(fuzz_tests);
    b.step("fuzz", "Run bounded parser fuzzing").dependOn(&run_fuzz.step);

    const integration_module = createModule(
        b,
        "tests/integration/root.zig",
        target,
        optimize,
    );
    integration_module.addImport("nethernet", nethernet);
    integration_module.addOptions("build_options", build_options);
    const integration_tests = b.addTest(.{
        .root_module = integration_module,
        .filters = native_filters,
    });
    const run_integration = b.addRunArtifact(integration_tests);

    const library_tests = b.addTest(.{
        .root_module = nethernet,
        .filters = native_filters,
    });
    const run_library_tests = b.addRunArtifact(library_tests);

    const integration_step = b.step(
        "test-integration",
        "Run real WebRTC, endpoint, LAN, and network integration tests",
    );
    integration_step.dependOn(&run_library_tests.step);
    integration_step.dependOn(&run_integration.step);

    inline for (.{
        .{ "client", "examples/client.zig" },
        .{ "server", "examples/server.zig" },
        .{ "minecraft", "examples/minecraft.zig" },
    }) |example| {
        const example_module = createModule(b, example[1], target, optimize);
        example_module.addImport("nethernet", nethernet);
        const executable = b.addExecutable(.{
            .name = example[0],
            .root_module = example_module,
        });
        b.installArtifact(executable);
    }

    const benchmark_module = createModule(
        b,
        "tests/bench/main.zig",
        target,
        .fast,
    );
    benchmark_module.addImport(
        "discovery_codec",
        createModule(b, "src/discovery/codec.zig", target, .fast),
    );
    benchmark_module.addImport(
        "framing",
        createModule(b, "src/transport/framing.zig", target, .fast),
    );
    benchmark_module.addImport(
        "queue",
        createModule(b, "src/internal/queue.zig", target, .fast),
    );
    const benchmark = b.addExecutable(.{
        .name = "nethernet-benchmark",
        .root_module = benchmark_module,
    });
    const benchmark_step = b.step(
        "bench",
        "Measure codec, framing, and queue performance",
    );
    benchmark_step.dependOn(&b.addRunArtifact(benchmark).step);

    const stress_module = createModule(b, "tests/bench/stress.zig", target, optimize);
    stress_module.addImport("nethernet", nethernet);
    if (sanitize_thread) stress_module.sanitize_thread = true;
    if (target.result.os.tag == .windows) stress_module.linkSystemLibrary("psapi", .{});

    const stress = b.addExecutable(.{
        .name = "transport-stress",
        .root_module = stress_module,
    });

    const install_stress = b.addInstallArtifact(stress, .{});
    const stress_install_step = b.step(
        "stress-install",
        "Install the transport stress executable",
    );
    stress_install_step.dependOn(&install_stress.step);

    const run_stress = b.addRunArtifact(stress);
    run_stress.addPassthruArgs();
    const stress_step = b.step(
        "stress",
        "Run configurable real-transport stress diagnostics",
    );
    stress_step.dependOn(&run_stress.step);

    const join_module = createModule(b, "tests/bench/join.zig", target, optimize);
    join_module.addImport("nethernet", nethernet);
    const join_bench = b.addExecutable(.{ .name = "join-bench", .root_module = join_module });
    const run_join = b.addRunArtifact(join_bench);
    b.step("bench-join", "Measure HTTP join latency, alone and under a flood of junk joins").dependOn(&run_join.step);

    const echo_module = createModule(b, "tests/bench/echo.zig", target, optimize);
    echo_module.addImport("nethernet", nethernet);
    const echo = b.addExecutable(.{ .name = "nethernet-echo", .root_module = echo_module });
    const echo_install_step = b.step("echo-install", "Install the out-of-process echo server");
    echo_install_step.dependOn(&b.addInstallArtifact(echo, .{}).step);

    const run_stress_smoke = b.addRunArtifact(stress);
    run_stress_smoke.addArgs(&.{
        "--connections",
        "2",
        "--duration-ms",
        "1500",
        "--payload-size",
        "8192",
        "--churn-messages",
        "50",
    });
    const stress_smoke_step = b.step(
        "stress-smoke",
        "Run a short real-transport stress check",
    );
    stress_smoke_step.dependOn(&run_stress_smoke.step);
}
