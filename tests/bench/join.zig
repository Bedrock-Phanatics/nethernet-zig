//! Join latency over HTTP signaling on loopback, alone and while other clients flood the listener with junk
//! joins or hold connections open without finishing a request. Each flooder is paced, since closed loopback
//! connections linger in TIME_WAIT and an unpaced flood runs the machine out of ephemeral ports.
const std = @import("std");
const nethernet = @import("nethernet");

const joins = 40;
const flooders = 4;
const stallers = 8;
/// Sleeps are coarse on Windows, so each flooder pauses 16 ms after every batch, about 1500 requests a second.
const flood_batch = 24;

const Flood = struct {
    io: std.Io,
    address: std.Io.net.IpAddress,
    stop: std.atomic.Value(bool) = .init(false),
    requests: std.atomic.Value(u64) = .init(0),

    fn junk(self: *Flood) void {
        var sent: usize = 0;
        while (!self.stop.load(.monotonic)) : (sent += 1) {
            if (sent % flood_batch == 0) self.io.sleep(.fromMilliseconds(16), .awake) catch return;
            const stream = self.address.connect(self.io, .{ .mode = .stream }) catch continue;
            defer stream.close(self.io);
            var write_buffer: [256]u8 = undefined;
            var writer = stream.writer(self.io, &write_buffer);
            writer.interface.writeAll(
                "POST /v1/join/1 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/sdp\r\nContent-Length: 19\r\n\r\nv=0\r\nnot an offer\r\n",
            ) catch continue;
            writer.interface.flush() catch continue;
            var read_buffer: [256]u8 = undefined;
            var reader = stream.reader(self.io, &read_buffer);
            _ = reader.interface.take(12) catch continue;
            _ = self.requests.fetchAdd(1, .monotonic);
        }
    }

    fn stall(self: *Flood) void {
        while (!self.stop.load(.monotonic)) {
            const stream = self.address.connect(self.io, .{ .mode = .stream }) catch continue;
            defer stream.close(self.io);
            var write_buffer: [64]u8 = undefined;
            var writer = stream.writer(self.io, &write_buffer);
            writer.interface.writeAll("POST /v1/join/1 HTTP/1.1\r\nHost: lo") catch continue;
            writer.interface.flush() catch continue;
            var read_buffer: [256]u8 = undefined;
            var reader = stream.reader(self.io, &read_buffer);
            _ = reader.interface.discardRemaining() catch {};
            _ = self.requests.fetchAdd(1, .monotonic);
        }
    }
};

fn run(allocator: std.mem.Allocator, io: std.Io, name: []const u8, junk: usize, stalled: usize) !void {
    const listener = try nethernet.EndpointListener.listen(allocator, io, try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"), .{
        .connection = .{ .allow_anonymous = true },
        .request_read_timeout_ms = 1000,
    });
    defer listener.destroy();
    const origin = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}", .{listener.server.socket.address.getPort()});
    defer allocator.free(origin);

    var flood: Flood = .{ .io = io, .address = listener.server.socket.address };
    var tasks: [flooders + stallers]std.Io.Future(void) = undefined;
    var started_tasks: usize = 0;
    defer {
        flood.stop.store(true, .monotonic);
        for (tasks[0..started_tasks]) |*task| task.await(io);
    }
    for (0..junk) |_| {
        tasks[started_tasks] = try io.concurrent(Flood.junk, .{&flood});
        started_tasks += 1;
    }
    for (0..stalled) |_| {
        tasks[started_tasks] = try io.concurrent(Flood.stall, .{&flood});
        started_tasks += 1;
    }

    var latencies: [joins]u64 = undefined;
    var succeeded: usize = 0;
    var failure: ?anyerror = null;
    const began = std.Io.Clock.awake.now(io);
    for (0..joins) |i| {
        const started = std.Io.Clock.awake.now(io);
        const client = nethernet.dialEndpoint(allocator, io, origin, 100 + i, .{}) catch |err| {
            failure = failure orelse err;
            continue;
        };
        defer client.destroy();
        const server = try listener.accept();
        defer server.destroy();
        latencies[succeeded] = @intCast(started.durationTo(std.Io.Clock.awake.now(io)).toMicroseconds());
        succeeded += 1;
    }
    const seconds = @as(f64, @floatFromInt(began.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds())) / 1000;
    const flood_requests = flood.requests.load(.monotonic);

    std.mem.sort(u64, latencies[0..succeeded], {}, std.sort.asc(u64));
    const at = struct {
        fn ms(sorted: []const u64, percent: usize) f64 {
            if (sorted.len == 0) return 0;
            return @as(f64, @floatFromInt(sorted[@min(sorted.len - 1, sorted.len * percent / 100)])) / 1000;
        }
    }.ms;
    std.debug.print("{s}: joins {d}/{d}, p50 {d:.1} ms, p90 {d:.1} ms, max {d:.1} ms, flood {d:.0} req/s, first failure {?}\n", .{
        name,
        succeeded,
        joins,
        at(latencies[0..succeeded], 50),
        at(latencies[0..succeeded], 90),
        at(latencies[0..succeeded], 100),
        @as(f64, @floatFromInt(flood_requests)) / seconds,
        failure,
    });
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;
    try run(allocator, io, "idle", 0, 0);
    try run(allocator, io, "junk flood", flooders, 0);
    try run(allocator, io, "stalled requests", 0, stallers);
    try run(allocator, io, "junk and stalled", flooders, stallers);
}
