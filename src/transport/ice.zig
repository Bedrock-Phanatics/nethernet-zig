const std = @import("std");
const rtc = @import("rtc");
const Address = rtc.IpAddress;
const Interface = extern struct { bytes: [16]u8, family: u8 };
extern fn nethernet_interfaces(out: [*]Interface, capacity: c_uint) c_uint;

pub fn hosts(bind: Address, buffer: *[16]Address) []const Address {
    switch (bind) {
        inline else => |ip| if (!std.mem.allEqual(u8, &ip.bytes, 0)) return &.{},
    }
    var interfaces: [64]Interface = undefined;
    const n = nethernet_interfaces(&interfaces, interfaces.len);
    var len: usize = 0;
    for (interfaces[0..n]) |iface| {
        if (len == buffer.len) break;
        if (iface.family == 4) {
            if (iface.bytes[0] == 169 and iface.bytes[1] == 254) continue;
            buffer[len] = .{ .ip4 = .{ .bytes = iface.bytes[0..4].*, .port = 0 } };
        } else if (bind == .ip6) {
            buffer[len] = .{ .ip6 = .{ .bytes = iface.bytes, .port = 0 } };
        } else continue;
        len += 1;
    }
    return buffer[0..len];
}

pub const Servers = struct {
    stun: []const Address = &.{},
    turn: []const rtc.TurnServer = &.{},

    pub fn init(arena: std.mem.Allocator, io: std.Io, urls: []const [*:0]const u8, bind: Address) !Servers {
        var stun: std.ArrayList(Address) = .empty;
        var turn: std.ArrayList(rtc.TurnServer) = .empty;
        for (urls) |ptr| {
            const url = std.mem.span(ptr);
            if (url.len > 16384) return error.InvalidIceServer;
            const colon = std.mem.indexOfScalar(u8, url, ':') orelse return error.InvalidIceServer;
            const scheme = url[0..colon];
            const relay = std.ascii.eqlIgnoreCase(scheme, "turn");
            if (!relay and !std.ascii.eqlIgnoreCase(scheme, "stun")) {
                if (std.ascii.eqlIgnoreCase(scheme, "turns")) continue;
                return error.InvalidIceServer;
            }
            var authority = std.mem.trimStart(u8, url[colon + 1 ..], "/");
            if (std.mem.indexOfScalar(u8, authority, '?')) |i| {
                if (!std.ascii.eqlIgnoreCase(authority[i + 1 ..], "transport=udp")) continue;
                authority = authority[0..i];
            }
            var username: []const u8 = "";
            var password: []const u8 = "";
            if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at| {
                if (!relay) return error.InvalidIceServer;
                const sep = std.mem.indexOfScalar(u8, authority[0..at], ':') orelse return error.InvalidIceServer;
                username = try decode(arena, authority[0..sep]);
                password = try decode(arena, authority[sep + 1 .. at]);
                authority = authority[at + 1 ..];
            }
            const address = resolve(io, authority, bind) catch |err| switch (err) {
                error.NoAddress => continue,
                else => return err,
            };
            if (relay) {
                if (turn.items.len == 4) return error.TooManyIceServers;
                try turn.append(arena, .{ .address = address, .username = username, .password = password });
            } else try stun.append(arena, address);
        }
        if (urls.len != 0 and stun.items.len == 0 and turn.items.len == 0) return error.NoUsableIceServer;
        return .{ .stun = stun.items, .turn = turn.items };
    }
};

fn decode(allocator: std.mem.Allocator, text: []const u8) ![]const u8 {
    const out = try allocator.alloc(u8, text.len);
    var i: usize = 0;
    var n: usize = 0;
    while (i < text.len) : (i += 1) {
        if (text[i] == '%') {
            if (i + 3 > text.len) return error.InvalidIceServer;
            const hi = std.fmt.charToDigit(text[i + 1], 16) catch return error.InvalidIceServer;
            const lo = std.fmt.charToDigit(text[i + 2], 16) catch return error.InvalidIceServer;
            out[n] = hi << 4 | lo;
            i += 2;
        } else out[n] = text[i];
        n += 1;
    }
    return out[0..n];
}

fn resolve(io: std.Io, authority: []const u8, bind: Address) !Address {
    const allow_v4 = bind == .ip4 or std.mem.allEqual(u8, &bind.ip6.bytes, 0);
    var host = authority;
    var port: u16 = 3478;
    if (std.mem.lastIndexOfScalar(u8, host, ':')) |i| {
        if (!std.mem.endsWith(u8, host, "]")) {
            port = std.fmt.parseInt(u16, host[i + 1 ..], 10) catch return error.InvalidIceServer;
            host = host[0..i];
        }
    }
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') host = host[1 .. host.len - 1];
    if (host.len == 0 or port == 0) return error.InvalidIceServer;
    if (Address.parse(host, port)) |addr| {
        if ((addr == .ip4 and !allow_v4) or (addr == .ip6 and bind == .ip4)) return error.NoAddress;
        return addr;
    } else |_| {}
    const name = std.Io.net.HostName.init(host) catch return error.InvalidIceServer;
    var entries: [32]std.Io.net.HostName.LookupResult = undefined;
    var results: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&entries);
    var lookup = io.async(std.Io.net.HostName.lookup, .{ name, io, &results, .{ .port = port } });
    defer lookup.cancel(io) catch {};
    var v6: ?Address = null;
    while (results.getOne(io)) |result| switch (result) {
        .address => |a| {
            if (a == .ip4 and allow_v4) return a;
            if (a == .ip6 and bind == .ip6) v6 = a;
        },
        .canonical_name => {},
    } else |err| if (err == error.Canceled) return error.Canceled;
    return v6 orelse error.NoAddress;
}

test "UDP ICE URLs preserve escaped credentials and reject unsupported-only transports" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const bind: Address = .{ .ip6 = .unspecified(0) };
    const servers = try Servers.init(arena.allocator(), std.testing.io, &.{
        "turn:user%3A%40:p%40ss@[::1]:3479?transport=udp", "stun:127.0.0.1", "turn:127.0.0.1?transport=tcp",
    }, bind);
    try std.testing.expectEqual(3478, servers.stun[0].getPort());
    try std.testing.expectEqual(3479, servers.turn[0].address.getPort());
    try std.testing.expectEqualStrings("user:@", servers.turn[0].username);
    try std.testing.expectEqualStrings("p@ss", servers.turn[0].password);
    try std.testing.expectError(error.NoUsableIceServer, Servers.init(arena.allocator(), std.testing.io, &.{"turns:localhost"}, bind));
    const v6: Address = .{ .ip6 = .loopback(0) };
    try std.testing.expectError(error.NoUsableIceServer, Servers.init(arena.allocator(), std.testing.io, &.{"stun:127.0.0.1"}, v6));
    const mixed = try Servers.init(arena.allocator(), std.testing.io, &.{ "stun:127.0.0.1", "stun:[::1]" }, v6);
    try std.testing.expectEqual(1, mixed.stun.len);
    try std.testing.expect(mixed.stun[0] == .ip6);
}
