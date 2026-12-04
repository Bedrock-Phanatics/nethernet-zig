const std = @import("std");
const nethernet = @import("nethernet");
const Connection = nethernet.Connection;
const Listener = nethernet.EndpointListener;
const Signal = nethernet.Signal;

fn elapsedMs(started: std.Io.Timestamp, io: std.Io) i64 {
    return started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
}

test "replayed offers and answers leave negotiating and established connections alone" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const client = try Connection.create(allocator, io, .client, 7, "server", .{ .native = .{ .disable_trickle = true } });
    defer client.destroy();
    const server = try Connection.create(allocator, io, .server, 7, "client", .{
        .native = .{ .disable_trickle = true },
        .allow_anonymous = true,
    });
    defer server.destroy();
    try client.start();

    var offer: ?[]u8 = null;
    defer if (offer) |data| allocator.free(data);
    var answer: ?[]u8 = null;
    defer if (answer) |data| allocator.free(data);

    const started = std.Io.Clock.awake.now(io);
    while (!client.ready() or !server.ready()) {
        if (elapsedMs(started, io) > 20_000) return error.Timeout;
        for ([_]*Connection{ client, server }, [_]*Connection{ server, client }, [_][]const u8{ "client", "server" }) |source, destination, name| {
            const event = try source.poll() orelse continue;
            var routed = event.signal;
            routed.network_id = name;
            try destination.applySignal(routed);
            // Every description arrives twice, as a retransmission or a replay would deliver it.
            if (!std.mem.eql(u8, routed.kind, Signal.candidate)) {
                try destination.applySignal(routed);
                const copy = try allocator.dupe(u8, routed.data);
                if (source == client) offer = copy else answer = copy;
            }
        }
        if (!client.peer.hasPending(true) and !server.peer.hasPending(true))
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }

    // Replays after the connection is up change nothing either, and a description sent to the wrong role fails.
    try server.applySignal(.{ .kind = Signal.offer, .connection_id = 7, .network_id = "client", .data = offer.? });
    try client.applySignal(.{ .kind = Signal.answer, .connection_id = 7, .network_id = "server", .data = answer.? });
    try client.send("still up", .reliable);
    try std.testing.expectEqualStrings("still up", (try server.receive()).data);
    try std.testing.expectError(error.UnexpectedSignal, client.applySignal(.{
        .kind = Signal.offer,
        .connection_id = 7,
        .network_id = "server",
        .data = offer.?,
    }));
}

const Flood = struct {
    fn junk(io: std.Io, address: std.Io.net.IpAddress, count: usize) void {
        for (0..count) |_| {
            const stream = address.connect(io, .{ .mode = .stream }) catch continue;
            defer stream.close(io);
            var write_buffer: [256]u8 = undefined;
            var writer = stream.writer(io, &write_buffer);
            writer.interface.writeAll(
                "POST /v1/join/1 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/sdp\r\nContent-Length: 19\r\n\r\nv=0\r\nnot an offer\r\n",
            ) catch continue;
            writer.interface.flush() catch continue;
            var read_buffer: [256]u8 = undefined;
            var reader = stream.reader(io, &read_buffer);
            _ = reader.interface.take(12) catch {};
        }
    }

    fn post(io: std.Io, address: std.Io.net.IpAddress, body: []const u8) void {
        const stream = address.connect(io, .{ .mode = .stream }) catch return;
        defer stream.close(io);
        var write_buffer: [512]u8 = undefined;
        var writer = stream.writer(io, &write_buffer);
        writer.interface.print(
            "POST /v1/join/1 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/sdp\r\nContent-Length: {d}\r\n\r\n{s}",
            .{ body.len, body },
        ) catch return;
        writer.interface.flush() catch return;
        var read_buffer: [256]u8 = undefined;
        var reader = stream.reader(io, &read_buffer);
        _ = reader.interface.take(12) catch {};
    }

    fn stall(io: std.Io, address: std.Io.net.IpAddress) void {
        const stream = address.connect(io, .{ .mode = .stream }) catch return;
        defer stream.close(io);
        var write_buffer: [64]u8 = undefined;
        var writer = stream.writer(io, &write_buffer);
        writer.interface.writeAll("POST /v1/join/1 HTTP/1.1\r\nHost: lo") catch return;
        writer.interface.flush() catch return;
        var read_buffer: [256]u8 = undefined;
        var reader = stream.reader(io, &read_buffer);
        _ = reader.interface.discardRemaining() catch {};
    }
};

test "a flood of junk joins and stalled requests leaves the listener serving and counted" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const peers_before = Connection.processStats().live_peers;

    const listener = try Listener.listen(allocator, io, try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"), .{
        .connection = .{ .allow_anonymous = true },
        .maximum_negotiations = 2,
        .maximum_http_workers = 8,
        .request_read_timeout_ms = 300,
        .request_timeout_ms = 10_000,
    });
    defer listener.destroy();
    const address = listener.server.socket.address;

    const stalled_count = 4;
    var stalled: [stalled_count]std.Io.Future(void) = undefined;
    for (&stalled) |*future| future.* = try io.concurrent(Flood.stall, .{ io, address });
    const flooders = 4;
    const per_flooder = 10;
    var flooding: [flooders]std.Io.Future(void) = undefined;
    for (&flooding) |*future| future.* = try io.concurrent(Flood.junk, .{ io, address, per_flooder });

    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{address.getPort()});
    defer allocator.free(origin);
    const client = try nethernet.dialEndpoint(allocator, io, origin, 12, .{});
    defer client.destroy();
    const server = try listener.accept();
    defer server.destroy();
    try client.send("served through the flood", .reliable);
    try std.testing.expectEqualStrings("served through the flood", (try server.receive()).data);

    for (&flooding) |*future| future.await(io);
    for (&stalled) |*future| future.await(io);

    // Workers count a request once its connection closes, so wait for the last ones to settle. Every refused
    // request is counted exactly once, under whichever reason ended it.
    const started = std.Io.Clock.awake.now(io);
    var metrics = listener.metrics();
    var rejected: u64 = 0;
    while (metrics.open_connections != 0 or metrics.active_negotiations != 0 or
        rejected < flooders * per_flooder + stalled_count)
    {
        if (elapsedMs(started, io) > 10_000) return error.Timeout;
        try std.Io.sleep(io, .fromMilliseconds(10), .awake);
        metrics = listener.metrics();
        rejected = 0;
        for (metrics.rejections.values) |count| rejected += count;
    }

    try std.testing.expectEqual(@as(u64, 1), metrics.accepted);
    try std.testing.expectEqual(@as(u64, flooders * per_flooder + 1), metrics.joins);
    try std.testing.expect(metrics.connections >= flooders * per_flooder + stalled_count + 1);
    try std.testing.expectEqual(@as(u64, flooders * per_flooder + stalled_count), rejected);
    try std.testing.expectEqual(@as(usize, 0), metrics.pending_accepts);

    server.close();
    client.close();
    try std.testing.expectEqual(peers_before + 2, Connection.processStats().live_peers);
}

test "the shared join budget turns plausible offers away with 503 and garbage never spends it" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const Verifier = struct {
        fn verify(_: ?*anyopaque, _: []const u8) anyerror!?nethernet.sdp_identity.Key {
            return null;
        }
    };
    const listener = try Listener.listen(allocator, io, try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"), .{
        .connection = .{ .allow_anonymous = true, .verify_client = .{ .verify = Verifier.verify } },
        .maximum_joins_per_second = 2,
    });
    defer listener.destroy();
    const address = listener.server.socket.address;

    // A client can read the response before the worker counts it, so wait for the counts to settle.
    const Settle = struct {
        fn until(io_: std.Io, server: *Listener, count: u64, reasons: []const nethernet.EndpointListenerRejection) !nethernet.EndpointListenerMetrics {
            const started = std.Io.Clock.awake.now(io_);
            while (true) {
                const metrics = server.metrics();
                var total: u64 = 0;
                for (reasons) |reason| total += metrics.rejections.get(reason);
                if (total >= count) return metrics;
                if (elapsedMs(started, io_) > 10_000) return error.Timeout;
                try std.Io.sleep(io_, .fromMilliseconds(5), .awake);
            }
        }
    };

    Flood.junk(io, address, 6);
    var metrics = try Settle.until(io, listener, 6, &.{.malformed});
    try std.testing.expectEqual(@as(u64, 6), metrics.rejections.get(.malformed));
    try std.testing.expectEqual(@as(u64, 0), metrics.rejections.get(.rate));

    // An offer that looks real takes a token before its identity is refused.
    const plausible = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\na=fingerprint:sha-256 00:11\r\n";
    for (0..6) |_| Flood.post(io, address, plausible);
    metrics = try Settle.until(io, listener, 6, &.{ .rate, .identity });
    try std.testing.expect(metrics.rejections.get(.rate) >= 3);
    try std.testing.expect(metrics.rejections.get(.identity) >= 2);
    try std.testing.expectEqual(@as(u64, 6), metrics.rejections.get(.rate) + metrics.rejections.get(.identity));
}
