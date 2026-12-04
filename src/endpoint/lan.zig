const std = @import("std");

const auth = @import("../auth/sdp.zig");
const codec = @import("../discovery/codec.zig");
const discovery_client = @import("../discovery/client.zig");
const Discovery = discovery_client.Discovery;
const address_limit = @import("../internal/limit.zig");
const wake = @import("../internal/wakeup.zig");
const signal_protocol = @import("../protocol/signal.zig");
const Signal = signal_protocol.Signal;
const conn = @import("../transport/connection.zig");

pub const Options = struct {
    connection: conn.Options = .{},
    maximum_negotiations: usize = 64,
    maximum_negotiations_per_peer: usize = 4,
    /// Network IDs are chosen by the sender, so this also counts by the address offers came from, like
    /// `EndpointListenerOptions.maximum_negotiations_per_address`. Unlimited when null, loopback is exempt.
    maximum_negotiations_per_address: ?usize = 4,
    /// New offers accepted per second across all peers, 0 is unlimited. Sender IDs are chosen by the sender, so
    /// this is what bounds the native peers and signature checks a LAN flood costs the polling thread.
    maximum_offers_per_second: u32 = 16,
    /// Signaled on discovery traffic and negotiation progress instead of the listener's own wakeup.
    wakeup: ?*wake.Wakeup = null,
    /// Vanilla answers unsigned over LAN; older go-nethernet clients reject that.
    sign_answers: bool = false,
};

pub const Listener = struct {
    allocator: std.mem.Allocator,
    discovery: *Discovery,
    options: Options,
    pending: []?*conn.Connection,
    /// Where each pending offer came from.
    origins: []std.Io.net.IpAddress,
    closed: bool = false,
    wakeup: wake.Wakeup = .{},
    rejected_negotiations: u64 = 0,
    offers: discovery_client.RateLimit,

    pub fn listen(
        allocator: std.mem.Allocator,
        discovery: *Discovery,
        options: Options,
    ) !*Listener {
        try conn.validateServerIdentity(options.connection);
        if (options.maximum_negotiations == 0 or
            options.maximum_negotiations_per_peer == 0 or
            options.maximum_negotiations_per_peer > options.maximum_negotiations or
            options.maximum_negotiations_per_address == @as(?usize, 0))
        {
            return error.InvalidConfiguration;
        }

        const self = try allocator.create(Listener);
        errdefer allocator.destroy(self);

        const pending = try allocator.alloc(
            ?*conn.Connection,
            options.maximum_negotiations,
        );
        errdefer allocator.free(pending);
        @memset(pending, null);
        const origins = try allocator.alloc(std.Io.net.IpAddress, options.maximum_negotiations);

        var actual_options = options;
        if (options.sign_answers and actual_options.connection.identity == null and
            actual_options.connection.server_identity_key == null)
        {
            actual_options.connection.server_identity_key = auth.KeyPair.generate(discovery.io);
        }

        self.* = .{
            .allocator = allocator,
            .discovery = discovery,
            .options = actual_options,
            .pending = pending,
            .origins = origins,
            .offers = .{ .rate = options.maximum_offers_per_second },
        };

        discovery.subscribe(self.notifier());
        return self;
    }

    fn notifier(self: *Listener) *wake.Wakeup {
        return self.options.wakeup orelse &self.wakeup;
    }

    pub fn close(self: *Listener) void {
        if (self.closed) return;
        self.closed = true;
        self.notifier().signal(self.discovery.io);
        self.discovery.unsubscribe(self.notifier());

        for (self.pending) |*slot| {
            if (slot.*) |connection| {
                connection.destroy();
                slot.* = null;
            }
        }
    }

    pub fn destroy(self: *Listener) void {
        self.close();
        self.allocator.free(self.pending);
        self.allocator.free(self.origins);
        self.allocator.destroy(self);
    }

    pub fn accept(self: *Listener) !*conn.Connection {
        try self.discovery.beginOperation();
        defer self.discovery.endOperation();
        while (true) {
            const token = self.notifier().prepare();
            if (try self.pollAcceptOwned()) |connection| return connection;
            var deadline = self.discovery.tickDeadline();
            var pending_work = false;
            for (self.pending) |slot| {
                if (slot) |connection| {
                    deadline = wake.earliest(deadline, connection.waitDeadline());
                    pending_work = pending_work or connection.peer.hasPending(true) or connection.ready();
                }
            }
            try self.discovery.io.checkCancel();
            if (!pending_work) try self.notifier().wait(self.discovery.io, token, deadline);
        }
    }

    pub fn pollAccept(self: *Listener) !?*conn.Connection {
        try self.discovery.beginOperation();
        defer self.discovery.endOperation();
        const accepted = try self.pollAcceptOwned();
        // Each poll handles one event per negotiation, so wake the host again while more are queued.
        if (accepted == null) for (self.pending) |slot| {
            const connection = slot orelse continue;
            if (connection.peer.hasPending(true) or connection.ready()) {
                self.notifier().signal(self.discovery.io);
                break;
            }
        };
        return accepted;
    }

    pub fn rejectedNegotiations(self: *const Listener) u64 {
        return self.rejected_negotiations;
    }

    fn pollAcceptOwned(self: *Listener) !?*conn.Connection {
        if (self.closed) return error.ConnectionClosed;

        if (try self.discovery.poll(0)) |signal| {
            try self.handle(signal);
        }

        var fitted: [maximum_signal_length]u8 = undefined;
        for (self.pending) |*slot| {
            const connection = slot.* orelse continue;

            if (connection.ready()) {
                slot.* = null;
                connection.peer.subscribe(null);
                return connection;
            }

            const event = connection.pollNegotiation() catch |err| {
                self.report(connection.id, connection.remote_id, err) catch {};
                connection.destroy();
                slot.* = null;
                continue;
            };

            if (event) |value| {
                switch (value) {
                    // One peer failing must not hold up the others
                    .signal => |signal| self.discovery.send(fitSignal(signal, &fitted)) catch {
                        connection.destroy();
                        slot.* = null;
                    },

                    .message => {
                        connection.destroy();
                        slot.* = null;
                    },
                }
            }
        }

        return null;
    }

    fn handle(self: *Listener, signal: Signal) !void {
        const is_offer = std.mem.eql(u8, signal.kind, Signal.offer);
        // The sender was just located, so its address is known for every signal that gets here.
        const sender = std.fmt.parseInt(u64, signal.network_id, 10) catch return;
        const origin = (self.discovery.servers.get(sender) orelse return).endpoint;
        const per_address = if (address_limit.isLoopback(origin)) null else self.options.maximum_negotiations_per_address;

        var free_slot: ?usize = null;
        var peer_pending: usize = 0;
        var address_pending: usize = 0;

        for (self.pending, 0..) |*slot, index| {
            if (slot.*) |connection| {
                if (std.mem.eql(u8, connection.remote_id, signal.network_id))
                    peer_pending += 1;
                if (address_limit.sameHost(self.origins[index], origin)) address_pending += 1;

                const matches_connection =
                    connection.id == signal.connection_id and
                    std.mem.eql(u8, connection.remote_id, signal.network_id);

                if (!matches_connection) continue;

                // A repeated offer is ignored by the connection, other signals move it along.
                connection.applySignal(signal) catch |err| {
                    self.report(connection.id, connection.remote_id, err) catch {};
                    connection.destroy();
                    slot.* = null;
                };

                return;
            }

            if (free_slot == null) {
                free_slot = index;
            }
        }

        if (!is_offer) return;

        if (peer_pending >= self.options.maximum_negotiations_per_peer or
            (per_address != null and address_pending >= per_address.?))
        {
            self.rejected_negotiations +|= 1;
            return;
        }

        const slot = free_slot orelse {
            self.rejected_negotiations +|= 1;
            return;
        };

        // Garbage costs nothing to send, so it is dropped before it can spend the budget real offers need, and
        // unanswered, since its source may be forged.
        if (!signal_protocol.plausibleDescription(signal.data) or !self.offers.take(self.discovery.io)) {
            self.rejected_negotiations +|= 1;
            return;
        }

        var connection_options = self.options.connection;
        // Vanilla hosts send their candidates in the answer, a lost LAN candidate packet can't stall the join.
        connection_options.native.disable_trickle = true;
        connection_options.send_identity = self.options.sign_answers;

        var local_buf: [20]u8 = undefined;
        connection_options.local_network_id = try std.fmt.bufPrint(
            &local_buf,
            "{d}",
            .{self.discovery.id},
        );

        // Checked before the peer exists, as the HTTP listener does, so a refused offer never costs one.
        const identity = conn.verifyRemoteIdentity(
            self.allocator,
            self.discovery.io,
            connection_options,
            .server,
            signal.data,
        ) catch |err| {
            self.rejected_negotiations +|= 1;
            self.report(signal.connection_id, signal.network_id, err) catch {};
            return;
        };

        // One offer that can't get a peer must not end accepting for everyone else.
        const connection = conn.Connection.create(
            self.allocator,
            self.discovery.io,
            .server,
            signal.connection_id,
            signal.network_id,
            connection_options,
        ) catch {
            self.rejected_negotiations +|= 1;
            return;
        };

        connection.applyVerifiedOffer(signal, identity) catch |err| {
            self.report(connection.id, connection.remote_id, err) catch {};
            connection.destroy();
            return;
        };

        connection.peer.subscribe(self.notifier());
        self.pending[slot] = connection;
        self.origins[slot] = origin;
    }

    fn report(
        self: *Listener,
        connection_id: u64,
        network_id: []const u8,
        err: anyerror,
    ) !void {
        // The peer already gave up, answering its error with another is pointless.
        if (err == error.RemoteFailure) return;
        const code: []const u8 = switch (err) {
            error.InvalidIdentity,
            error.IdentityNotAllowed,
            error.SignatureVerificationFailed,
            error.ExpiredIdentity,
            => "37",

            error.Timeout => "15",

            error.MalformedSignal,
            error.WebRtcFailure,
            => "13",

            error.NoLocalIceCandidate => "5",

            else => "35",
        };

        try self.discovery.send(.{
            .kind = Signal.failure,
            .connection_id = connection_id,
            .network_id = network_id,
            .data = code,
        });
    }
};

pub fn dial(
    allocator: std.mem.Allocator,
    discovery: *Discovery,
    target: u64,
    options: conn.Options,
) !*conn.Connection {
    try discovery.beginOperation();
    defer discovery.endOperation();

    var remote_buf: [20]u8 = undefined;
    const remote_id = try std.fmt.bufPrint(&remote_buf, "{d}", .{target});

    var local_buf: [20]u8 = undefined;
    const local_id = try std.fmt.bufPrint(&local_buf, "{d}", .{discovery.id});

    var connection_options = options;
    connection_options.local_network_id = local_id;
    if (options.verify_server == null) connection_options.allow_anonymous = true;

    var random: [8]u8 = undefined;
    discovery.io.random(&random);

    const connection_id = if (options.connection_id != 0)
        options.connection_id
    else
        std.mem.readInt(u64, &random, .little);

    const connection = try conn.Connection.create(
        allocator,
        discovery.io,
        .client,
        connection_id,
        remote_id,
        connection_options,
    );
    errdefer connection.destroy();

    var wakeup: wake.Wakeup = .{};
    const previous_subscriber = discovery.replaceSubscriber(&wakeup);
    defer discovery.restoreSubscriber(&wakeup, previous_subscriber);
    connection.peer.subscribe(&wakeup);
    defer connection.peer.subscribe(null);
    try connection.start();

    while (!connection.ready()) {
        const token = wakeup.prepare();
        if (try discovery.poll(0)) |signal| {
            const matches_connection =
                signal.connection_id == connection.id and
                std.mem.eql(u8, signal.network_id, connection.remote_id);

            if (matches_connection) {
                try connection.applySignal(signal);
            }
        }

        if (try connection.pollNegotiation()) |event| {
            switch (event) {
                .signal => |signal| try discovery.send(signal),
                .message => return error.UnexpectedMessage,
            }
        }
        try discovery.io.checkCancel();
        if (!connection.ready() and !connection.peer.hasPending(true)) {
            try wakeup.wait(discovery.io, token, wake.earliest(discovery.tickDeadline(), connection.waitDeadline()));
        }
    }

    return connection;
}

/// Xbox consoles lose an answer split into IP fragments.
const maximum_signal_length = codec.maximum_declared_message_data;

fn fitSignal(signal: Signal, buffer: *[maximum_signal_length]u8) Signal {
    const limit = maximum_signal_length - (signal.kind.len + 2 + std.fmt.count("{d}", .{signal.connection_id}));
    if (signal.data.len <= limit) return signal;

    var keep = candidateCount(signal.data);
    var size = signal.data.len;
    while (keep > 1 and size > limit) {
        keep -= 1;
        size -= candidateLine(signal.data, keep).len;
    }
    if (size > limit) return signal;

    var length: usize = 0;
    var seen: usize = 0;
    var lines: Lines = .{ .data = signal.data };
    while (lines.next()) |line| {
        if (isCandidate(line)) {
            defer seen += 1;
            if (seen >= keep) continue;
        }
        @memcpy(buffer[length..][0..line.len], line);
        length += line.len;
    }
    var fitted = signal;
    fitted.data = buffer[0..length];
    return fitted;
}

const Lines = struct {
    data: []const u8,
    start: usize = 0,

    fn next(self: *Lines) ?[]const u8 {
        if (self.start == self.data.len) return null;
        const end = if (std.mem.indexOfScalarPos(u8, self.data, self.start, '\n')) |newline| newline + 1 else self.data.len;
        defer self.start = end;
        return self.data[self.start..end];
    }
};

fn isCandidate(line: []const u8) bool {
    return std.mem.startsWith(u8, line, "a=candidate:");
}

fn candidateCount(sdp: []const u8) usize {
    var count: usize = 0;
    var lines: Lines = .{ .data = sdp };
    while (lines.next()) |line| count += @intFromBool(isCandidate(line));
    return count;
}

fn candidateLine(sdp: []const u8, index: usize) []const u8 {
    var seen: usize = 0;
    var lines: Lines = .{ .data = sdp };
    while (lines.next()) |line| {
        if (!isCandidate(line)) continue;
        if (seen == index) return line;
        seen += 1;
    }
    unreachable;
}

test "answers drop their last candidates to fit one datagram" {
    const head = "v=0\r\na=x:" ++ @as([950]u8, @splat('y')) ++ "\r\n";
    const first = "a=candidate:1 1 udp 2130706431 192.168.1.2 50000 typ host\r\n";
    const second = "a=candidate:2 1 udp 2130706175 fd00::2 50001 typ host\r\n";
    const third = "a=candidate:3 1 udp 2130705919 10.0.0.2 50002 typ host\r\n";
    const tail = "a=end-of-candidates\r\n";
    var buffer: [maximum_signal_length]u8 = undefined;

    const short: Signal = .{ .kind = Signal.answer, .connection_id = 7, .data = head ++ first ++ tail };
    try std.testing.expectEqualStrings(short.data, fitSignal(short, &buffer).data);

    const long: Signal = .{ .kind = Signal.answer, .connection_id = 7, .data = head ++ first ++ second ++ third ++ tail };
    const fitted = fitSignal(long, &buffer);
    try std.testing.expectEqualStrings(head ++ first ++ second ++ tail, fitted.data);
    try std.testing.expect(Signal.answer.len + 3 + fitted.data.len <= maximum_signal_length);

    const huge: Signal = .{ .kind = Signal.answer, .connection_id = 7, .data = head ++ @as([400]u8, @splat('y')) ++ first ++ second };
    try std.testing.expectEqualStrings(huge.data, fitSignal(huge, &buffer).data);
}

test "LAN offers are rate limited across every sender" {
    var offers: discovery_client.RateLimit = .{ .rate = 2 };
    try std.testing.expect(offers.take(std.testing.io));
    try std.testing.expect(offers.take(std.testing.io));
    try std.testing.expect(!offers.take(std.testing.io));
    var unlimited: discovery_client.RateLimit = .{ .rate = 0 };
    try std.testing.expect(unlimited.take(std.testing.io));
}

fn clientOffer(allocator: std.mem.Allocator, io: std.Io) ![]u8 {
    const client = try conn.Connection.create(allocator, io, .client, 1, "server", .{ .native = .{ .disable_trickle = true } });
    defer client.destroy();
    try client.start();
    const started = std.Io.Clock.awake.now(io);
    while (started.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 10_000) {
        const token = client.prepareWait();
        if (try client.pollNegotiation()) |event| return allocator.dupe(u8, event.signal.data);
        try client.wait(token, true);
    }
    return error.Timeout;
}

test "LAN offers are capped per source address and verified before a peer exists" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const discovery = try Discovery.listen(allocator, io, try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"), .{ .network_id = 2 });
    defer discovery.destroy();
    const offer = try clientOffer(allocator, io);
    defer allocator.free(offer);

    // Each sender ID is new, but they all come from one address.
    const now = std.Io.Clock.awake.now(io);
    for (1..5) |id| discovery.servers.putAssumeCapacity(id, .{
        .endpoint = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = @intCast(id) } },
        .last_seen = now,
    });
    var names: [4][1]u8 = .{ "1".*, "2".*, "3".*, "4".* };

    const listener = try Listener.listen(allocator, discovery, .{
        .connection = .{ .allow_anonymous = true },
        .maximum_negotiations_per_address = 2,
        .maximum_offers_per_second = 0,
    });
    defer listener.destroy();
    for (&names, 1..) |*name, id| try listener.handle(.{ .kind = Signal.offer, .connection_id = id, .network_id = name, .data = offer });
    var pending: usize = 0;
    for (listener.pending) |slot| pending += @intFromBool(slot != null);
    try std.testing.expectEqual(@as(usize, 2), pending);
    try std.testing.expectEqual(@as(u64, 2), listener.rejectedNegotiations());

    // A repeated offer for a pending negotiation is left to it, not counted again.
    try listener.handle(.{ .kind = Signal.offer, .connection_id = 1, .network_id = &names[0], .data = offer });
    try std.testing.expectEqual(@as(u64, 2), listener.rejectedNegotiations());

    // Garbage never spends the offer budget, so the one offer a second still gets through.
    const budgeted = try Listener.listen(allocator, discovery, .{
        .connection = .{ .allow_anonymous = true },
        .maximum_offers_per_second = 1,
    });
    defer budgeted.destroy();
    for (0..5) |id| try budgeted.handle(.{ .kind = Signal.offer, .connection_id = 20 + id, .network_id = &names[2], .data = "v=0\r\nnot an offer\r\n" });
    try budgeted.handle(.{ .kind = Signal.offer, .connection_id = 30, .network_id = &names[2], .data = offer });
    try std.testing.expectEqual(@as(u64, 5), budgeted.rejectedNegotiations());
    try std.testing.expect(budgeted.pending[0] != null);

    const Reject = struct {
        fn verify(_: ?*anyopaque, _: []const u8) anyerror!?auth.Key {
            return error.UntrustedIssuer;
        }
    };
    const strict = try Listener.listen(allocator, discovery, .{
        .connection = .{ .verify_client = .{ .verify = Reject.verify } },
        .maximum_offers_per_second = 0,
    });
    defer strict.destroy();
    // The refusal is reported to the sender, so this one sits where a loopback socket can reach it.
    discovery.servers.putAssumeCapacity(5, .{ .endpoint = discovery.socket.address, .last_seen = now });
    const peers = conn.Connection.processStats().live_peers;
    try strict.handle(.{ .kind = Signal.offer, .connection_id = 9, .network_id = "5", .data = offer });
    try std.testing.expectEqual(peers, conn.Connection.processStats().live_peers);
    try std.testing.expectEqual(@as(u64, 1), strict.rejectedNegotiations());
}
