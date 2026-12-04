const std = @import("std");
const IpAddress = std.Io.net.IpAddress;
const mapped_prefix = @import("../transport/advertise.zig").mapped_prefix;

/// IPv6 hosts usually get a whole /64, so it counts as one, except IPv4-mapped addresses.
pub fn sameHost(a: IpAddress, b: IpAddress) bool {
    return switch (a) {
        .ip4 => |v4| b == .ip4 and std.mem.eql(u8, &v4.bytes, &b.ip4.bytes),
        .ip6 => |v6| b == .ip6 and if (std.mem.startsWith(u8, &v6.bytes, &mapped_prefix))
            std.mem.eql(u8, &v6.bytes, &b.ip6.bytes)
        else
            std.mem.eql(u8, v6.bytes[0..8], b.ip6.bytes[0..8]),
    };
}

pub fn isLoopback(address: IpAddress) bool {
    return switch (address) {
        .ip4 => |v4| v4.bytes[0] == 127,
        .ip6 => |v6| (std.mem.allEqual(u8, v6.bytes[0..15], 0) and v6.bytes[15] == 1) or
            (std.mem.startsWith(u8, &v6.bytes, &mapped_prefix) and v6.bytes[12] == 127),
    };
}

/// One token bucket that refills to `rate` a second. Not thread-safe.
pub const RateLimit = struct {
    rate: u32,
    tokens: u32 = 0,
    refilled: ?std.Io.Timestamp = null,

    /// Always true when `rate` is 0.
    pub fn take(self: *RateLimit, io: std.Io) bool {
        return self.takeMany(io, 1);
    }

    /// A cost above the rate is charged as the whole rate, so it still goes through once a second.
    pub fn takeMany(self: *RateLimit, io: std.Io, cost: u32) bool {
        if (self.rate == 0) return true;
        const needed = @min(cost, self.rate);
        if (self.tokens < needed) {
            const now = std.Io.Clock.awake.now(io);
            const elapsed: u64 = if (self.refilled) |last| @intCast(@max(last.durationTo(now).toMilliseconds(), 0)) else 1000;
            const refill = @min(@as(u64, self.rate - self.tokens), elapsed * self.rate / 1000);
            if (refill == 0) return false;
            self.tokens += @intCast(refill);
            self.refilled = now;
            if (self.tokens < needed) return false;
        }
        self.tokens -= needed;
        return true;
    }

    /// Gives back a token `take` handed out, for work that turned out legitimate.
    pub fn give(self: *RateLimit) void {
        self.tokens = @min(self.tokens +| 1, self.rate);
    }
};

/// A token bucket per host, grouped like `sameHost`, in a fixed table. A bucket that refilled says nothing
/// worth keeping, so a full table reuses the least recently used one: a flood from many hosts only hands
/// out fresh buckets, which a global budget still bounds.
pub const AddressRates = struct {
    pub const capacity = 256;

    entries: [capacity]Entry = undefined,
    len: usize = 0,

    const Entry = struct {
        host: IpAddress,
        millitokens: u64,
        used: std.Io.Timestamp,
    };

    /// Takes `cost` tokens from the host's bucket, which holds `burst` and refills `rate` per second.
    pub fn take(self: *AddressRates, address: IpAddress, rate: u32, burst: u32, cost: u32, now: std.Io.Timestamp) bool {
        const full = @as(u64, @max(burst, 1)) * 1000;
        const needed = @min(@as(u64, cost) * 1000, full);
        const entry = self.find(address) orelse self.claim(address, full, now);

        const elapsed: u128 = @intCast(@max(entry.used.durationTo(now).nanoseconds, 0));
        const refill = elapsed * rate / std.time.ns_per_ms;
        entry.millitokens = @intCast(@min(@as(u128, entry.millitokens) + refill, full));
        entry.used = now;

        if (entry.millitokens < needed) return false;
        entry.millitokens -= needed;
        return true;
    }

    /// Gives back what `take` charged, up to the burst, for work that turned out legitimate.
    pub fn give(self: *AddressRates, address: IpAddress, burst: u32, cost: u32) void {
        const entry = self.find(address) orelse return;
        entry.millitokens = @min(entry.millitokens + @as(u64, cost) * 1000, @as(u64, @max(burst, 1)) * 1000);
    }

    fn find(self: *AddressRates, address: IpAddress) ?*Entry {
        for (self.entries[0..self.len]) |*entry| if (sameHost(entry.host, address)) return entry;
        return null;
    }

    fn claim(self: *AddressRates, address: IpAddress, full: u64, now: std.Io.Timestamp) *Entry {
        const entry = if (self.len < capacity) blk: {
            self.len += 1;
            break :blk &self.entries[self.len - 1];
        } else blk: {
            var oldest = &self.entries[0];
            for (self.entries[1..]) |*entry| {
                if (entry.used.nanoseconds < oldest.used.nanoseconds) oldest = entry;
            }
            break :blk oldest;
        };
        entry.* = .{ .host = address, .millitokens = full, .used = now };
        return entry;
    }
};

fn at(ms: i64) std.Io.Timestamp {
    return .{ .nanoseconds = @as(i96, ms) * std.time.ns_per_ms };
}

test "per-address buckets refill at their rate and cap at the burst" {
    var rates: AddressRates = .{};
    const a = try IpAddress.parseLiteral("198.51.100.1:1");
    const same = try IpAddress.parseLiteral("198.51.100.1:2");
    const b = try IpAddress.parseLiteral("198.51.100.2:1");

    for (0..3) |_| try std.testing.expect(rates.take(a, 2, 3, 1, at(0)));
    try std.testing.expect(!rates.take(same, 2, 3, 1, at(0)));
    try std.testing.expect(rates.take(b, 2, 3, 1, at(0)));

    // Two a second is one every 500 ms, and partial refills carry over.
    try std.testing.expect(!rates.take(a, 2, 3, 1, at(300)));
    try std.testing.expect(rates.take(a, 2, 3, 1, at(500)));
    try std.testing.expect(!rates.take(a, 2, 3, 1, at(999)));
    try std.testing.expect(rates.take(a, 2, 3, 1, at(1000)));

    // An idle hour refills no more than the burst.
    for (0..3) |_| try std.testing.expect(rates.take(a, 2, 3, 1, at(3_600_000)));
    try std.testing.expect(!rates.take(a, 2, 3, 1, at(3_600_000)));

    // A cost above the burst still goes through once the bucket is full.
    try std.testing.expect(rates.take(b, 2, 3, 10, at(3_600_000)));
    try std.testing.expect(!rates.take(b, 2, 3, 1, at(3_600_000)));

    // Given back tokens can be taken again, but never past the burst.
    for (0..10) |_| rates.give(b, 3, 1);
    for (0..3) |_| try std.testing.expect(rates.take(b, 2, 3, 1, at(3_600_000)));
    try std.testing.expect(!rates.take(b, 2, 3, 1, at(3_600_000)));
}

test "a flood of hosts reuses the least recently used bucket" {
    var rates: AddressRates = .{};
    const hot = try IpAddress.parseLiteral("[2001:db8:1:2::1]:1");
    try std.testing.expect(rates.take(hot, 1, 1, 1, at(1_000)));
    try std.testing.expect(!rates.take(try IpAddress.parseLiteral("[2001:db8:1:2::ffff]:9"), 1, 1, 1, at(1_000)));

    for (0..10 * AddressRates.capacity) |i| {
        const address: IpAddress = .{ .ip4 = .{ .bytes = .{ 10, @truncate(i >> 16), @truncate(i >> 8), @truncate(i) }, .port = 1 } };
        _ = rates.take(address, 1, 1, 1, at(@intCast(i % 500)));
    }
    try std.testing.expectEqual(@as(usize, AddressRates.capacity), rates.len);
    // The hot host was used last, so the flood evicted others first.
    try std.testing.expect(!rates.take(hot, 1, 1, 1, at(1_000)));
}

test "per-address limits group IPv6 by /64 and spot loopback" {
    const a = try IpAddress.parseLiteral("[2001:db8:1:2::1]:1");
    const b = try IpAddress.parseLiteral("[2001:db8:1:2:ffff::9]:2");
    const c = try IpAddress.parseLiteral("[2001:db8:1:3::1]:1");
    const mapped_a = try IpAddress.parseLiteral("[::ffff:10.0.0.1]:1");
    const mapped_b = try IpAddress.parseLiteral("[::ffff:10.0.0.2]:1");
    try std.testing.expect(sameHost(a, b));
    try std.testing.expect(!sameHost(a, c));
    try std.testing.expect(!sameHost(mapped_a, mapped_b));
    try std.testing.expect(isLoopback(try IpAddress.parseLiteral("127.0.0.9:1")));
    try std.testing.expect(isLoopback(try IpAddress.parseLiteral("[::1]:1")));
    try std.testing.expect(isLoopback(try IpAddress.parseLiteral("[::ffff:127.0.0.1]:1")));
    try std.testing.expect(!isLoopback(mapped_a));
}
