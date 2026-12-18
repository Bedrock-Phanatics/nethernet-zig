const std = @import("std");
const nethernet = @import("nethernet");
const Connection = nethernet.Connection;
const receiveDeadline = @import("concurrency.zig").receiveDeadline;

const message_size = 1200;
const message_count = 3000;
const maximum_buffered_send = 256 * 1024;

fn connect(io: std.Io, client: *Connection, server: *Connection) !void {
    try client.start();
    const started = std.Io.Clock.awake.now(io);
    while (!client.ready() or !server.ready()) {
        if (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 15_000) return error.Timeout;
        for ([_]*Connection{ client, server }, [_]*Connection{ server, client }, [_][]const u8{ "client", "server" }) |source, destination, name| {
            if (try source.pollNegotiation()) |event| switch (event) {
                .signal => |signal| {
                    var routed = signal;
                    routed.network_id = name;
                    try destination.applySignal(routed);
                },
                .message => return error.UnexpectedMessage,
            };
        }
        if (!client.peer.hasPending(true) and !server.peer.hasPending(true))
            try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
}

fn createPair(io: std.Io, id: u64) ![2]*Connection {
    const allocator = std.testing.allocator;
    const client = try Connection.create(allocator, io, .client, id, "server", .{
        .native = .{ .disable_trickle = true, .maximum_buffered_send = maximum_buffered_send },
    });
    errdefer client.destroy();
    const server = try Connection.create(allocator, io, .server, id, "client", .{
        .native = .{ .disable_trickle = true, .queue_entries = 64, .queue_bytes = 512 * 1024 },
        .allow_anonymous = true,
    });
    errdefer server.destroy();
    try connect(io, client, server);
    return .{ client, server };
}

const Sender = struct {
    connection: *Connection,
    backpressured: std.atomic.Value(u64) = .init(0),

    fn run(self: *Sender) !void {
        var payload: [message_size]u8 = undefined;
        for (0..message_count) |sequence| {
            std.mem.writeInt(u32, payload[0..4], @intCast(sequence), .little);
            @memset(payload[4..], @truncate(sequence));
            while (true) {
                self.connection.send(&payload, .reliable) catch |err| switch (err) {
                    error.Backpressure => {
                        _ = self.backpressured.fetchAdd(1, .monotonic);
                        try std.Io.sleep(self.connection.io, .fromMilliseconds(1), .awake);
                        continue;
                    },
                    else => return err,
                };
                // The channel limit includes messages waiting for the runtime.
                try std.testing.expect(try self.connection.bufferedAmount() <= maximum_buffered_send);
                break;
            }
        }
    }
};

fn receiveInOrder(server: *Connection, count: usize, pause_every: usize) !void {
    for (0..count) |sequence| {
        const message = try receiveDeadline(server, std.Io.Clock.awake.now(server.io));
        try std.testing.expectEqual(@as(usize, message_size), message.data.len);
        try std.testing.expectEqual(@as(u32, @intCast(sequence)), std.mem.readInt(u32, message.data[0..4], .little));
        for (message.data[4..]) |byte| try std.testing.expectEqual(@as(u8, @truncate(sequence)), byte);
        if (pause_every != 0 and sequence % pause_every == 0)
            try std.Io.sleep(server.io, .fromMilliseconds(1), .awake);
    }
}

test "a stalled reliable receiver throttles the sender and recovers without loss" {
    const io = std.testing.io;
    const pair = try createPair(io, 41);
    defer pair[0].destroy();
    defer pair[1].destroy();
    const client, const server = pair;

    var sender: Sender = .{ .connection = client };
    var sending = try io.concurrent(Sender.run, .{&sender});
    var sent = false;
    defer if (!sent) sending.cancel(io) catch {};

    try std.Io.sleep(io, .fromMilliseconds(2000), .awake);
    try std.testing.expectEqual(nethernet.State.connected, server.state());
    const stalled = server.callbackStats();
    try std.testing.expect(stalled.receive_pauses > 0);
    try std.testing.expect(stalled.queue_high_water_entries <= 64);
    try std.testing.expect(stalled.queue_high_water_bytes <= 512 * 1024);
    try std.testing.expect(sender.backpressured.load(.monotonic) > 0);

    try receiveInOrder(server, message_count, 0);
    try sending.await(io);
    sent = true;
    try std.testing.expectEqual(nethernet.State.connected, client.state());

    try client.send("after", .reliable);
    try std.testing.expectEqualStrings("after", (try receiveDeadline(server, std.Io.Clock.awake.now(io))).data);
}

test "a slow reliable receiver keeps every message in order" {
    const io = std.testing.io;
    const pair = try createPair(io, 42);
    defer pair[0].destroy();
    defer pair[1].destroy();
    const client, const server = pair;

    var sender: Sender = .{ .connection = client };
    var sending = try io.concurrent(Sender.run, .{&sender});
    var sent = false;
    defer if (!sent) sending.cancel(io) catch {};
    try receiveInOrder(server, message_count, 25);
    try sending.await(io);
    sent = true;
}

test "closing a paused receiver neither hangs nor leaks" {
    const io = std.testing.io;
    for (0..3) |round| {
        const pair = try createPair(io, 43 + round);
        defer pair[0].destroy();
        const client, const server = pair;

        var sender: Sender = .{ .connection = client };
        var sending = try io.concurrent(Sender.run, .{&sender});
        defer _ = sending.cancel(io) catch {};

        const started = std.Io.Clock.awake.now(io);
        while (server.callbackStats().receive_pauses == 0) {
            if (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 10_000) return error.Timeout;
            try std.Io.sleep(io, .fromMilliseconds(5), .awake);
        }
        if (round == 0) server.closeGracefully() catch {};
        server.destroy();
    }
}

test "a graceful remote close while reads are paused loses nothing" {
    const io = std.testing.io;
    const pair = try createPair(io, 47);
    const client, const server = pair;
    defer server.destroy();
    var client_gone = false;
    defer if (!client_gone) client.destroy();

    const count = 300;
    var payload: [message_size]u8 = undefined;
    for (0..count) |sequence| {
        std.mem.writeInt(u32, payload[0..4], @intCast(sequence), .little);
        @memset(payload[4..], @truncate(sequence));
        while (true) {
            client.send(&payload, .reliable) catch |err| switch (err) {
                error.Backpressure => {
                    try std.Io.sleep(io, .fromMilliseconds(1), .awake);
                    continue;
                },
                else => return err,
            };
            break;
        }
    }
    const started = std.Io.Clock.awake.now(io);
    while (server.callbackStats().receive_pauses == 0) {
        if (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 10_000) return error.Timeout;
        try std.Io.sleep(io, .fromMilliseconds(5), .awake);
    }
    try client.closeGracefully();
    client.destroy();
    client_gone = true;
    while (server.state() == .connected) {
        if (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 10_000) return error.Timeout;
        try std.Io.sleep(io, .fromMilliseconds(5), .awake);
    }

    try receiveInOrder(server, count, 0);
    try std.testing.expectError(error.ConnectionClosed, server.receive());
    try std.testing.expectEqual(0, server.callbackStats().spilled_messages);
}

test "callbacks report arrivals and stop once cleared" {
    const io = std.testing.io;
    const pair = try createPair(io, 0xca11);
    defer for (pair) |connection| connection.destroy();
    const client, const server = pair;

    const Counter = struct {
        calls: std.atomic.Value(u32) = .init(0),

        fn bump(context: *anyopaque) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            _ = self.calls.fetchAdd(1, .monotonic);
        }
    };
    var counter: Counter = .{};
    server.setCallback(.{ .context = &counter, .call = Counter.bump });
    try std.testing.expectEqual(@as(u32, 1), counter.calls.load(.monotonic));

    try client.send("ping", .reliable);
    const started = std.Io.Clock.awake.now(io);
    while (counter.calls.load(.monotonic) < 2) {
        if (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() > 5_000) return error.Timeout;
        try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    }
    const message = try receiveDeadline(server, started);
    try std.testing.expectEqualStrings("ping", message.data);
    try std.testing.expectEqual(@as(usize, 0), try client.bufferedAmount());

    server.setCallback(null);
    const cleared = counter.calls.load(.monotonic);
    try client.send("pong", .reliable);
    try std.testing.expectEqualStrings("pong", (try receiveDeadline(server, std.Io.Clock.awake.now(io))).data);
    try std.testing.expectEqual(cleared, counter.calls.load(.monotonic));
}

test "a graceful close delivers everything sent before it" {
    const io = std.testing.io;
    const pair = try createPair(io, 0xc105e);
    const client, const server = pair;
    defer server.destroy();

    var destroyed = false;
    defer if (!destroyed) client.destroy();
    const deadline = std.Io.Clock.awake.now(io).addDuration(.fromSeconds(10));
    var payload: [8000]u8 = undefined;
    for (0..100) |sequence| {
        @memset(&payload, @truncate(sequence));
        while (true) {
            const token = client.prepareWait();
            client.send(&payload, .reliable) catch |err| {
                if (err != error.Backpressure) return err;
                if (std.Io.Clock.awake.now(io).nanoseconds >= deadline.nanoseconds) return error.Timeout;
                try client.peer.wakeup.wait(io, token, .{ .deadline = .{ .raw = deadline, .clock = .awake } });
                continue;
            };
            break;
        }
    }
    try client.closeGracefully();
    client.destroy();
    destroyed = true;

    for (0..100) |sequence| {
        const message = try receiveDeadline(server, std.Io.Clock.awake.now(io));
        try std.testing.expectEqual(payload.len, message.data.len);
        try std.testing.expectEqual(@as(u8, @truncate(sequence)), message.data[0]);
    }
}
