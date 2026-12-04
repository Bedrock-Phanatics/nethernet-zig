const std = @import("std");
const builtin = @import("builtin");

const advertise = @import("../transport/advertise.zig");
const auth = @import("../auth/sdp.zig");
const jwt = @import("../auth/token.zig");
const signal_protocol = @import("../protocol/signal.zig");
const Signal = signal_protocol.Signal;
const conn = @import("../transport/connection.zig");
const limit = @import("../internal/limit.zig");
const Wakeup = @import("../internal/wakeup.zig").Wakeup;
const maximum_sdp_size = @import("client.zig").maximum_sdp_size;

pub const maximum_status_response_size = 16 * 1024;

pub const ServerStatus = struct {
    name: []const u8,
    protocol: u32,
    version: []const u8,
    level: []const u8,
    players: u32,
    max_players: u32,
    game_type: i32,
};

pub const StatusProvider = struct {
    context: ?*anyopaque = null,
    get: *const fn (context: ?*anyopaque) anyerror!ServerStatus,
};

pub const Options = struct {
    connection: conn.Options = .{},
    maximum_negotiations: usize = 64,
    /// Unlimited when null. Counts by IP, or by /64 for IPv6, so clients behind one NAT share it. Loopback is exempt.
    maximum_negotiations_per_address: ?usize = 4,
    /// HTTP connections one address may hold at once, so a few idle sockets can't take every worker.
    /// Unlimited when null, counted like `maximum_negotiations_per_address`.
    maximum_connections_per_address: ?usize = 8,
    maximum_http_workers: usize = 32,
    maximum_pending_accepts: usize = 64,
    /// Plausible offers from one address whose identity is checked per second once `join_burst_per_address` is
    /// spent, counted like `maximum_negotiations_per_address`. Joins that fail fast, such as a bad identity, never
    /// hold a negotiation slot for long, so this is what stops one address from keeping the verifier busy. A join that
    /// reaches `accept` gives its token back, so players sharing an address are bounded by the negotiation caps
    /// alone. Unlimited when null, and lifted with `maximum_negotiations_per_address`, since behind a proxy every
    /// join shares one.
    maximum_joins_per_second_per_address: ?u32 = 4,
    join_burst_per_address: u32 = 16,
    /// Plausible offers whose identity is checked per second across every address, 0 is unlimited. Identity
    /// checks and native peers take CPU that established players share. Malformed requests and those an
    /// address's own limits refuse never spend it, and a join that reaches `accept` gives its token back.
    maximum_joins_per_second: u32 = 128,
    /// Bounds the whole join, from the request to an established connection.
    request_timeout_ms: u32 = 20000,
    /// How long a client gets to deliver its request, out of `request_timeout_ms`. The rest is for negotiation.
    request_read_timeout_ms: u32 = 5000,
    status_provider: ?StatusProvider = null,
    /// Public IP literals a 1:1 NAT or port forward exposes this server on, offered as server-reflexive
    /// candidates beside the gathered ones. They use the ICE socket's own port, so forward that same external
    /// port, fixed with `port_range_begin`/`port_range_end` or UDP mux.
    advertise_addresses: []const []const u8 = &.{},
    trace: bool = false,
    /// Signaled whenever a connection becomes ready to accept and when accepting stops.
    wakeup: ?*Wakeup = null,
};

/// Why a request was turned away, see `Metrics.rejections`.
pub const Rejection = enum {
    /// Closed on arrival, the address already held `maximum_connections_per_address`.
    address_connections,
    /// HTTP 429, the address ran past `maximum_joins_per_second_per_address`.
    address_rate,
    /// HTTP 503, the address already held `maximum_negotiations_per_address`.
    address_negotiations,
    /// HTTP 503, joins ran past `maximum_joins_per_second`.
    rate,
    /// HTTP 503, every one of `maximum_negotiations` was taken.
    negotiations,
    /// HTTP 503, `maximum_pending_accepts` connections were already negotiating or waiting for `accept`.
    accept_queue,
    /// A 4xx for a request that was malformed, too large or for an unknown route.
    malformed,
    /// HTTP 403, the offer's identity was missing or failed verification.
    identity,
    /// The request or the negotiation ran out of time.
    timeout,
    /// The client closed or reset the connection before its join finished.
    closed,
    /// The negotiation failed on our side or in ICE, DTLS or SCTP.
    failed,
};

pub const Metrics = struct {
    /// HTTP connections taken from the socket.
    connections: u64,
    /// `POST /v1/join/{networkId}` requests.
    joins: u64,
    /// Connections handed to `accept`.
    accepted: u64,
    rejections: std.EnumArray(Rejection, u64),
    open_connections: usize,
    active_negotiations: usize,
    /// Joins negotiating or waiting for `accept`.
    pending_accepts: usize,
};

/// TIME_WAIT from closed requests blocks a quick restart on Linux, so the port is reused, but only with
/// SO_REUSEADDR: std's option also sets SO_REUSEPORT, which lets a second server take half the joins.
fn listenExclusive(io: std.Io, address: std.Io.net.IpAddress) !std.Io.net.Server {
    if (builtin.os.tag != .linux) return address.listen(io, .{});
    const linux = std.os.linux;
    const family: u32 = if (address == .ip4) linux.AF.INET else linux.AF.INET6;
    const opened = linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, linux.IPPROTO.TCP);
    switch (linux.errno(opened)) {
        .SUCCESS => {},
        .AFNOSUPPORT => return error.AddressFamilyUnsupported,
        else => return error.SystemResources,
    }
    const fd: linux.fd_t = @intCast(opened);
    errdefer _ = linux.close(fd);
    try std.posix.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, &std.mem.toBytes(@as(c_int, 1)));
    // An Io polling with epoll needs the socket nonblocking or accept stalls its thread, while std's threaded Io
    // must block, so it gets whatever mode the Io gives its own sockets
    if (try ioSocketsNonblocking(io, address)) {
        const flags = linux.fcntl(fd, linux.F.GETFL, 0);
        if (linux.errno(flags) != .SUCCESS) return error.Unexpected;
        if (linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | nonblock_flag)) != .SUCCESS) return error.Unexpected;
    }

    var storage: linux.sockaddr.in6 = undefined;
    var len: linux.socklen_t = undefined;
    switch (address) {
        .ip4 => |ip4| {
            const in: *linux.sockaddr.in = @ptrCast(&storage);
            in.* = .{ .port = std.mem.nativeToBig(u16, ip4.port), .addr = @bitCast(ip4.bytes) };
            len = @sizeOf(linux.sockaddr.in);
        },
        .ip6 => |ip6| {
            storage = .{ .port = std.mem.nativeToBig(u16, ip6.port), .flowinfo = ip6.flow, .addr = ip6.bytes, .scope_id = ip6.interface.index };
            len = @sizeOf(linux.sockaddr.in6);
        },
    }
    switch (linux.errno(linux.bind(fd, @ptrCast(&storage), len))) {
        .SUCCESS => {},
        .ADDRINUSE => return error.AddressInUse,
        .ADDRNOTAVAIL => return error.AddressUnavailable,
        .ACCES, .PERM => return error.AccessDenied,
        else => return error.Unexpected,
    }
    if (linux.errno(linux.listen(fd, 128)) != .SUCCESS) return error.Unexpected;
    if (linux.errno(linux.getsockname(fd, @ptrCast(&storage), &len)) != .SUCCESS) return error.Unexpected;

    var bound = address;
    switch (bound) {
        .ip4 => |*ip4| ip4.port = std.mem.bigToNative(u16, @as(*const linux.sockaddr.in, @ptrCast(&storage)).port),
        .ip6 => |*ip6| ip6.port = std.mem.bigToNative(u16, storage.port),
    }
    return .{ .socket = .{ .handle = fd, .address = bound }, .options = {} };
}

const nonblock_flag: usize = if (builtin.os.tag == .linux) @as(usize, 1) << @bitOffsetOf(std.os.linux.O, "NONBLOCK") else 0;

fn ioSocketsNonblocking(io: std.Io, address: std.Io.net.IpAddress) !bool {
    var any = address;
    any.setPort(0);
    var probe = try any.listen(io, .{});
    defer probe.deinit(io);
    const flags = std.os.linux.fcntl(probe.socket.handle, std.os.linux.F.GETFL, 0);
    if (std.os.linux.errno(flags) != .SUCCESS) return error.Unexpected;
    return flags & nonblock_flag != 0;
}

pub const Listener = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    server: std.Io.net.Server,
    options: Options,
    advertised: advertise.Addresses,

    group: std.Io.Group = .init,
    accepted: std.Io.Queue(*conn.Connection),
    slots: []*conn.Connection,
    negotiators: []std.Io.net.IpAddress,
    peers: []std.Io.net.IpAddress,
    accept_mutex: std.Io.Mutex = .init,
    reserved_accepts: usize = 0,
    active_negotiations: usize = 0,
    active_peers: usize = 0,
    closed: bool = false,
    join_rates: limit.AddressRates = .{},
    joins: limit.RateLimit,
    connection_count: std.atomic.Value(u64) = .init(0),
    join_count: std.atomic.Value(u64) = .init(0),
    accepted_count: std.atomic.Value(u64) = .init(0),
    rejection_counts: [std.enums.values(Rejection).len]std.atomic.Value(u64) = @splat(.init(0)),
    token_mutex: std.Io.Mutex = .init,
    token_second: i64 = 0,
    token: ?[]u8 = null,

    pub fn listen(
        allocator: std.mem.Allocator,
        io: std.Io,
        address: std.Io.net.IpAddress,
        options: Options,
    ) !*Listener {
        try conn.validateServerIdentity(options.connection);
        if (options.maximum_negotiations == 0 or
            options.maximum_negotiations > 1024 or
            options.maximum_negotiations_per_address == @as(?usize, 0) or
            options.maximum_connections_per_address == @as(?usize, 0) or
            options.maximum_http_workers == 0 or
            options.maximum_http_workers > 4096 or
            options.maximum_pending_accepts == 0 or
            options.request_timeout_ms == 0 or
            options.request_read_timeout_ms == 0 or
            options.maximum_joins_per_second_per_address == @as(?u32, 0) or
            options.join_burst_per_address == 0)
        {
            return error.InvalidConfiguration;
        }
        const advertised = try advertise.Addresses.parse(options.advertise_addresses);

        const self = try allocator.create(Listener);
        errdefer allocator.destroy(self);

        const slots = try allocator.alloc(
            *conn.Connection,
            options.maximum_pending_accepts,
        );
        errdefer allocator.free(slots);

        const negotiators = try allocator.alloc(std.Io.net.IpAddress, options.maximum_negotiations);
        errdefer allocator.free(negotiators);

        const worker_count = @max(options.maximum_http_workers, options.maximum_negotiations);
        const peers = try allocator.alloc(std.Io.net.IpAddress, worker_count);
        errdefer allocator.free(peers);

        var server = try listenExclusive(io, address);
        errdefer server.deinit(io);

        var actual_options = options;
        actual_options.advertise_addresses = &.{};
        if (actual_options.connection.identity == null and
            actual_options.connection.server_identity_key == null)
        {
            actual_options.connection.server_identity_key =
                auth.KeyPair.generate(io);
        }

        self.* = .{
            .allocator = allocator,
            .io = io,
            .server = server,
            .options = actual_options,
            .advertised = advertised,
            .slots = slots,
            .negotiators = negotiators,
            .peers = peers,
            .accepted = .init(slots),
            .joins = .{ .rate = options.maximum_joins_per_second },
        };

        errdefer {
            self.accepted.close(io);
            self.group.cancel(io);

            while (self.accepted.getOneUncancelable(io)) |connection| {
                connection.destroy();
            } else |_| {}
        }

        for (0..worker_count) |_| {
            try self.group.concurrent(io, worker, .{self});
        }

        return self;
    }

    /// Totals since `listen` and current counts, cheap enough to sample often.
    pub fn metrics(self: *Listener) Metrics {
        var rejections: std.EnumArray(Rejection, u64) = .initFill(0);
        for (std.enums.values(Rejection), &self.rejection_counts) |reason, *count| rejections.set(reason, count.load(.monotonic));
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        return .{
            .connections = self.connection_count.load(.monotonic),
            .joins = self.join_count.load(.monotonic),
            .accepted = self.accepted_count.load(.monotonic),
            .rejections = rejections,
            .open_connections = self.active_peers,
            .active_negotiations = self.active_negotiations,
            .pending_accepts = self.reserved_accepts,
        };
    }

    fn reject(self: *Listener, reason: Rejection) void {
        _ = self.rejection_counts[@backingInt(reason)].fetchAdd(1, .monotonic);
    }

    /// Counted once the response is committed, a request that timed out first is counted by its worker instead.
    fn refuse(
        self: *Listener,
        reason: Rejection,
        request: *std.http.Server.Request,
        response_state: *std.atomic.Value(ResponseState),
        body: []const u8,
        options: std.http.Server.Request.RespondOptions,
    ) !void {
        try respond(request, response_state, body, options);
        self.reject(reason);
    }

    pub fn accept(self: *Listener) !*conn.Connection {
        const connection = try self.accepted.getOne(self.io);
        self.releaseAccept();
        return connection;
    }

    /// Returns a ready connection, or null when none is ready, without blocking.
    pub fn pollAccept(self: *Listener) !?*conn.Connection {
        var connection: [1]*conn.Connection = undefined;
        if (try self.accepted.get(self.io, &connection, 0) == 0) return null;
        self.releaseAccept();
        return connection[0];
    }

    fn closeAccepted(self: *Listener) void {
        self.accepted.close(self.io);
        if (self.options.wakeup) |wakeup| wakeup.signal(self.io);
    }

    fn reserveAccept(self: *Listener) bool {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        if (self.reserved_accepts == self.options.maximum_pending_accepts) return false;
        self.reserved_accepts += 1;
        return true;
    }

    fn releaseAccept(self: *Listener) void {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        std.debug.assert(self.reserved_accepts != 0);
        self.reserved_accepts -= 1;
    }

    // One address can't take every negotiation slot and lock everyone else out.
    fn reserveNegotiation(self: *Listener, address: std.Io.net.IpAddress) ?Rejection {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        return switch (hold(self.negotiators, &self.active_negotiations, self.options.maximum_negotiations_per_address, address)) {
            .held => null,
            .full => .negotiations,
            .address => .address_negotiations,
        };
    }

    fn addressJoinRate(self: *const Listener, address: std.Io.net.IpAddress) ?u32 {
        if (self.options.maximum_negotiations_per_address == null or limit.isLoopback(address)) return null;
        return self.options.maximum_joins_per_second_per_address;
    }

    fn takeAddressJoin(self: *Listener, address: std.Io.net.IpAddress) bool {
        const rate = self.addressJoinRate(address) orelse return true;
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        return self.join_rates.take(address, rate, self.options.join_burst_per_address, 1, std.Io.Clock.awake.now(self.io));
    }

    /// A join that reached `accept` gives its tokens back, so the rates only hold back joins that fail. One that
    /// succeeds held a negotiation slot throughout, so the negotiation caps already bound how fast those come.
    fn refundJoin(self: *Listener, address: std.Io.net.IpAddress) void {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        self.joins.give();
        if (self.addressJoinRate(address) != null) self.join_rates.give(address, self.options.join_burst_per_address, 1);
    }

    fn takeSharedJoin(self: *Listener) bool {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        return self.joins.take(self.io);
    }

    fn releaseNegotiation(self: *Listener, address: std.Io.net.IpAddress) void {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        drop(self.negotiators, &self.active_negotiations, address);
    }

    fn reservePeer(self: *Listener, address: std.Io.net.IpAddress) bool {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        return hold(self.peers, &self.active_peers, self.options.maximum_connections_per_address, address) == .held;
    }

    fn releasePeer(self: *Listener, address: std.Io.net.IpAddress) void {
        self.accept_mutex.lockUncancelable(self.io);
        defer self.accept_mutex.unlock(self.io);
        drop(self.peers, &self.active_peers, address);
    }

    const Hold = enum { held, full, address };

    fn hold(table: []std.Io.net.IpAddress, len: *usize, per_address: ?usize, address: std.Io.net.IpAddress) Hold {
        if (len.* == table.len) return .full;
        if (per_address) |maximum| if (!limit.isLoopback(address)) {
            var same: usize = 0;
            for (table[0..len.*]) |held| same += @intFromBool(limit.sameHost(held, address));
            if (same >= maximum) return .address;
        };
        table[len.*] = address;
        len.* += 1;
        return .held;
    }

    fn drop(table: []std.Io.net.IpAddress, len: *usize, address: std.Io.net.IpAddress) void {
        std.debug.assert(len.* != 0);
        const active = table[0..len.*];
        for (active, 0..) |entry, i| if (entry.eql(&address)) {
            active[i] = active[active.len - 1];
            break;
        };
        len.* -= 1;
    }

    pub fn close(self: *Listener) void {
        if (self.closed) return;

        self.closed = true;
        self.closeAccepted();
        self.group.cancel(self.io);
        self.server.deinit(self.io);

        while (self.accepted.getOneUncancelable(self.io)) |connection| {
            connection.destroy();
        } else |_| {}
    }

    pub fn destroy(self: *Listener) void {
        self.close();
        if (self.token) |token| self.allocator.free(token);
        self.allocator.free(self.slots);
        self.allocator.free(self.negotiators);
        self.allocator.free(self.peers);
        self.allocator.destroy(self);
    }

    // Tokens only change once a second and signing is deterministic, so one is shared per second.
    fn serverToken(self: *Listener, key: auth.KeyPair) ![]u8 {
        const now = std.Io.Clock.real.now(self.io).toSeconds();
        self.token_mutex.lockUncancelable(self.io);
        defer self.token_mutex.unlock(self.io);
        if (self.token == null or self.token_second != now) {
            const token = try jwt.serverToken(self.allocator, key, now);
            if (self.token) |old| self.allocator.free(old);
            self.token = token;
            self.token_second = now;
        }
        return self.allocator.dupe(u8, self.token.?);
    }

    fn trace(self: *Listener, comptime format: []const u8, args: anytype) void {
        if (self.options.trace) std.debug.print("nethernet HTTP: " ++ format ++ "\n", args);
    }

    fn errorStatus(err: anyerror) std.http.Status {
        return switch (err) {
            error.HttpHeadersInvalid,
            error.MalformedSignal,
            error.UnexpectedSignal,
            error.TooManyRemoteCandidates,
            => .bad_request,
            error.HttpHeadersOversize => .request_header_fields_too_large,
            error.StreamTooLong, error.MessageTooLarge, error.IdentityTooLarge => .payload_too_large,
            error.IdentityNotAllowed,
            error.InvalidIdentity,
            error.ExpiredIdentity,
            error.IdentityTooDeep,
            error.UnsupportedAlgorithm,
            error.UnsupportedKey,
            error.UnknownSigningKey,
            error.UntrustedIssuer,
            error.InvalidAudience,
            error.SignatureVerificationFailed,
            error.InvalidCharacter,
            error.InvalidPadding,
            error.SyntaxError,
            error.UnexpectedEndOfInput,
            => .forbidden,
            error.HttpExpectationFailed => .expectation_failed,
            error.Timeout => .gateway_timeout,
            else => .internal_server_error,
        };
    }

    fn failureReason(err: anyerror) Rejection {
        return switch (err) {
            error.Timeout => .timeout,
            error.TlsNotSupported => .malformed,
            error.HttpConnectionClosing,
            error.HttpRequestTruncated,
            error.EndOfStream,
            error.ReadFailed,
            error.WriteFailed,
            error.ConnectionResetByPeer,
            error.BrokenPipe,
            => .closed,
            else => switch (errorStatus(err)) {
                .forbidden => .identity,
                .internal_server_error, .gateway_timeout => .failed,
                else => .malformed,
            },
        };
    }

    const ResponseState = enum(u8) { pending, committed, timed_out };

    fn requestTimer(io: std.Io, request_read: *const std.atomic.Value(bool), read_timeout_ms: u32, total_ms: u32) std.Io.Cancelable!void {
        const read_ms = @min(read_timeout_ms, total_ms);
        try std.Io.sleep(io, .fromMilliseconds(read_ms), .awake);
        if (request_read.load(.acquire)) try std.Io.sleep(io, .fromMilliseconds(total_ms - read_ms), .awake);
    }

    fn respond(
        request: *std.http.Server.Request,
        response_state: *std.atomic.Value(ResponseState),
        body: []const u8,
        options: std.http.Server.Request.RespondOptions,
    ) !void {
        if (response_state.cmpxchgStrong(.pending, .committed, .acq_rel, .acquire) != null) return error.Timeout;
        try request.respond(body, options);
    }

    fn writeError(self: *Listener, stream: std.Io.net.Stream, status: std.http.Status) void {
        var buffer: [256]u8 = undefined;
        var writer = stream.writer(self.io, &buffer);
        // A failed write that observed a close takes the cancelation with it, which would leave the
        // worker's next accept uncancelable, so it is put back for the caller to see
        defer if (writer.err) |err| if (err == error.Canceled) self.io.recancel();
        writer.interface.print(
            "HTTP/1.1 {d} {s}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            .{ @backingInt(status), status.phrase() orelse "Error" },
        ) catch return;
        writer.interface.flush() catch {};
    }

    fn worker(self: *Listener) std.Io.Cancelable!void {
        while (true) {
            const stream = self.server.accept(self.io) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                error.ConnectionAborted, error.BlockedByFirewall, error.ProtocolFailure, error.WouldBlock => continue,
                error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources, error.Unexpected => {
                    try std.Io.sleep(self.io, .fromMilliseconds(100), .awake);
                    continue;
                },
                else => {
                    self.closeAccepted();
                    return;
                },
            };
            defer stream.close(self.io);
            _ = self.connection_count.fetchAdd(1, .monotonic);
            const address = stream.socket.address;
            if (!self.reservePeer(address)) {
                self.reject(.address_connections);
                self.trace("connection refused (per-address limit)", .{});
                continue;
            }
            defer self.releasePeer(address);

            self.handleTimed(stream) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => {
                    self.reject(failureReason(err));
                    self.trace("request failed ({s})", .{@errorName(err)});
                    continue;
                },
            };
        }
    }

    fn handleTimed(self: *Listener, stream: std.Io.net.Stream) !void {
        var response_state = std.atomic.Value(ResponseState).init(.pending);
        var request_read = std.atomic.Value(bool).init(false);
        const Result = union(enum) {
            done: anyerror!void,
            timeout: std.Io.Cancelable!void,
        };

        var results: [2]Result = undefined;
        var select = std.Io.Select(Result).init(self.io, &results);
        defer select.cancelDiscard();

        // Slow senders only get a short window to deliver the request, the rest is for negotiation.
        try select.concurrent(.timeout, requestTimer, .{ self.io, &request_read, self.options.request_read_timeout_ms, self.options.request_timeout_ms });
        try select.concurrent(.done, handle, .{ self, stream, &response_state, &request_read });

        switch (try select.await()) {
            .done => |result| result catch |err| {
                if (err != error.Canceled and
                    err != error.TlsNotSupported and
                    err != error.HttpConnectionClosing and
                    err != error.HttpRequestTruncated and
                    response_state.load(.acquire) == .pending)
                {
                    const status = errorStatus(err);
                    self.trace("HTTP {d} ({s})", .{ @backingInt(status), @errorName(err) });
                    self.writeError(stream, status);
                }
                return err;
            },
            .timeout => |result| {
                try result;
                const send_timeout = response_state.cmpxchgStrong(.pending, .timed_out, .acq_rel, .acquire) == null;
                select.cancelDiscard();
                if (send_timeout) {
                    self.trace("HTTP 504 (request timeout)", .{});
                    self.writeError(stream, .gateway_timeout);
                }
                return error.Timeout;
            },
        }
    }

    fn handle(
        self: *Listener,
        stream: std.Io.net.Stream,
        response_state: *std.atomic.Value(ResponseState),
        request_read: *std.atomic.Value(bool),
    ) anyerror!void {
        var input: [16384]u8 = undefined;
        var output: [4096]u8 = undefined;

        var reader = stream.reader(self.io, &input);
        var writer = stream.writer(self.io, &output);
        var http = std.http.Server.init(&reader.interface, &writer.interface);

        // Clients probe https first, so close TLS hellos right away and let them fall back to http.
        if (try reader.interface.peekByte() == 0x16) {
            self.trace("TLS handshake on plaintext signaling closed", .{});
            return error.TlsNotSupported;
        }

        var request = try http.receiveHead();
        if (request.head.method != .POST) request_read.store(true, .release);
        if (request.head.expect) |expect| {
            if (!std.mem.eql(u8, expect, "100-continue")) return error.HttpExpectationFailed;
        }

        const target = request.head.target;
        const path = target[0 .. std.mem.indexOfAny(u8, target, "?#") orelse target.len];

        if (request.head.method == .GET and
            (std.mem.eql(u8, path, "/v1/join") or std.mem.eql(u8, path, "/v1/join/")))
        {
            self.trace("GET /v1/join received", .{});
            const provider = self.options.status_provider orelse {
                self.trace("GET /v1/join HTTP 200 (no status provider)", .{});
                return respond(&request, response_state, "", .{ .keep_alive = false });
            };

            const status = provider.get(provider.context) catch |err| {
                self.trace("GET /v1/join HTTP 503 (status provider: {s})", .{@errorName(err)});
                return respond(&request, response_state, "", .{
                    .status = .service_unavailable,
                    .keep_alive = false,
                });
            };

            var status_output: [maximum_status_response_size]u8 = undefined;
            const body = encodeStatus(status, &status_output) catch |err| {
                self.trace("GET /v1/join HTTP 500 (status encoding: {s})", .{@errorName(err)});
                return respond(&request, response_state, "", .{
                    .status = .internal_server_error,
                    .keep_alive = false,
                });
            };

            try respond(&request, response_state, body, .{
                .keep_alive = false,
                .extra_headers = &.{.{
                    .name = "Content-Type",
                    .value = "application/json",
                }},
            });
            self.trace("GET /v1/join HTTP 200 application/json, status bytes={d}", .{body.len});
            return;
        }

        if (request.head.method != .POST or
            !std.mem.startsWith(u8, path, "/v1/join/"))
        {
            const status: std.http.Status = if (std.mem.startsWith(u8, path, "/v1/join"))
                .bad_request
            else
                .not_found;
            self.trace("HTTP {d} (invalid route)", .{@backingInt(status)});
            return self.refuse(.malformed, &request, response_state, "", .{
                .status = status,
                .keep_alive = false,
            });
        }

        const network_name = path[9..];
        _ = self.join_count.fetchAdd(1, .monotonic);
        self.trace("POST /v1/join/{{networkId}} received", .{});

        if (network_name.len > 3 * conn.maximum_network_id_length or !validPercentEncoding(network_name)) {
            self.trace("POST HTTP 400 (network ID length or encoding)", .{});
            return self.refuse(.malformed, &request, response_state, "Invalid network ID", .{
                .status = .bad_request,
                .keep_alive = false,
            });
        }
        const network_id = try self.allocator.dupe(u8, network_name);
        defer self.allocator.free(network_id);
        const decoded_id = std.Uri.percentDecodeInPlace(network_id);
        if (!conn.validNetworkId(decoded_id)) {
            self.trace("POST HTTP 400 (invalid network ID)", .{});
            return self.refuse(.malformed, &request, response_state, "Invalid network ID", .{
                .status = .bad_request,
                .keep_alive = false,
            });
        }

        const content_type = request.head.content_type orelse "application/sdp";
        const media_type = std.mem.trim(u8, content_type[0 .. std.mem.indexOfScalar(u8, content_type, ';') orelse content_type.len], " \t");
        if (!std.ascii.eqlIgnoreCase(media_type, "application/sdp")) {
            self.trace("POST HTTP 415 (expected application/sdp)", .{});
            return self.refuse(.malformed, &request, response_state, "", .{
                .status = .unsupported_media_type,
                .keep_alive = false,
            });
        }

        if ((request.head.content_length orelse 0) > maximum_sdp_size) {
            self.trace("POST HTTP 413 (content length)", .{});
            return self.refuse(.malformed, &request, response_state, "", .{
                .status = .payload_too_large,
                .keep_alive = false,
            });
        }

        var transfer: [4096]u8 = undefined;
        const body_reader = try request.readerExpectContinue(&transfer);

        const body = body_reader.allocRemaining(
            self.allocator,
            .limited(maximum_sdp_size),
        ) catch |err| {
            const status: std.http.Status = switch (err) {
                error.StreamTooLong => .payload_too_large,
                error.OutOfMemory => .internal_server_error,
                else => .bad_request,
            };
            self.trace("POST HTTP {d} (body read: {s})", .{ @backingInt(status), @errorName(err) });
            return self.refuse(if (status == .internal_server_error) .failed else .malformed, &request, response_state, "", .{
                .status = status,
                .keep_alive = false,
            });
        };
        defer self.allocator.free(body);
        request_read.store(true, .release);

        if (body.len == 0) {
            self.trace("POST HTTP 400 (empty offer)", .{});
            return self.refuse(.malformed, &request, response_state, "Missing SDP offer in request body", .{
                .status = .bad_request,
                .keep_alive = false,
            });
        }

        // Garbage is turned away before it holds a slot or spends the shared budget that plausible offers need.
        if (!signal_protocol.plausibleDescription(body)) {
            self.trace("POST HTTP 400 (implausible offer)", .{});
            return self.refuse(.malformed, &request, response_state, "", .{
                .status = .bad_request,
                .keep_alive = false,
            });
        }

        if (self.options.trace) {
            const offer_summary = summarizeSdp(body);
            self.trace("offer bytes={d}, identity={s}, candidates={d} (host={d}, srflx={d}, relay={d}, other={d})", .{
                body.len,
                if (offer_summary.identity) "present" else "missing",
                offer_summary.candidates,
                offer_summary.host,
                offer_summary.srflx,
                offer_summary.relay,
                offer_summary.other,
            });
        }

        var random: [8]u8 = undefined;
        self.io.random(&random);

        const connection_id = std.mem.readInt(u64, &random, .little);

        if (!self.reserveAccept()) {
            self.trace("POST HTTP 503 (accept queue full)", .{});
            return self.refuse(.accept_queue, &request, response_state, "Accept queue full", .{
                .status = .service_unavailable,
                .keep_alive = false,
            });
        }
        var accept_reserved = true;
        defer if (accept_reserved) self.releaseAccept();

        if (self.reserveNegotiation(stream.socket.address)) |reason| {
            self.trace("POST HTTP 503 (negotiation capacity)", .{});
            return self.refuse(reason, &request, response_state, "Negotiation capacity reached", .{
                .status = .service_unavailable,
                .keep_alive = false,
            });
        }
        defer self.releaseNegotiation(stream.socket.address);

        // Only offers about to be verified spend these, so a join turned away for capacity can retry.
        if (!self.takeAddressJoin(stream.socket.address)) {
            self.trace("POST HTTP 429 (address join rate)", .{});
            return self.refuse(.address_rate, &request, response_state, "", .{
                .status = .too_many_requests,
                .keep_alive = false,
                .extra_headers = &.{.{ .name = "Retry-After", .value = "1" }},
            });
        }
        if (!self.takeSharedJoin()) {
            self.trace("POST HTTP 503 (join rate)", .{});
            return self.refuse(.rate, &request, response_state, "", .{
                .status = .service_unavailable,
                .keep_alive = false,
                .extra_headers = &.{.{ .name = "Retry-After", .value = "1" }},
            });
        }

        var connection_options = self.options.connection;
        connection_options.native.disable_trickle = true;
        connection_options.trace = connection_options.trace or self.options.trace;
        // Checked before the peer exists and before our answer is signed, since creating one puts certificate
        // generation on the native workers every connected player shares.
        const identity = conn.verifyRemoteIdentity(self.allocator, self.io, connection_options, .server, body) catch |err| {
            const status = errorStatus(err);
            self.trace("offer rejected ({s}); HTTP {d}", .{ @errorName(err), @backingInt(status) });
            return self.refuse(failureReason(err), &request, response_state, "", .{
                .status = status,
                .keep_alive = false,
            });
        };

        const identity_token = if (connection_options.identity == null)
            try self.serverToken(connection_options.server_identity_key.?)
        else
            null;
        defer if (identity_token) |owned| self.allocator.free(owned);
        if (identity_token) |owned| connection_options.identity = .{
            .key = connection_options.server_identity_key.?,
            .token = owned,
            .domain = connection_options.server_identity_domain,
        };

        const connection = conn.Connection.create(
            self.allocator,
            self.io,
            .server,
            connection_id,
            decoded_id,
            connection_options,
        ) catch |err| {
            self.trace("peer creation failed ({s})", .{@errorName(err)});
            return err;
        };
        self.trace("peer created", .{});

        var transferred = false;
        defer if (!transferred) connection.destroy();

        connection.applyVerifiedOffer(.{
            .kind = Signal.offer,
            .connection_id = connection_id,
            .network_id = decoded_id,
            .data = body,
        }, identity) catch |err| {
            const status = errorStatus(err);
            self.trace("offer rejected ({s}); HTTP {d}", .{ @errorName(err), @backingInt(status) });
            return self.refuse(failureReason(err), &request, response_state, "", .{
                .status = status,
                .keep_alive = false,
            });
        };

        connection.addSignalingPeerCandidate(body, stream.socket.address);

        var answered = false;
        var previous_state = connection.state();
        var previous_diagnostics: ?conn.Diagnostics = if (self.options.trace) connection.diagnostics() else null;
        if (previous_diagnostics) |diagnostics| {
            self.trace("peer={s}, ICE={s}, gathering={s}, reliable={s}, unreliable={s}", .{
                @tagName(previous_state),
                @tagName(diagnostics.ice_state),
                @tagName(diagnostics.ice_gathering_state),
                @tagName(diagnostics.reliable.state),
                @tagName(diagnostics.unreliable.state),
            });
        }

        while (!answered or !connection.ready()) {
            const token = connection.prepareWait();
            if (previous_diagnostics) |previous| {
                const state = connection.state();
                const diagnostics = connection.diagnostics();
                if (state != previous_state or
                    diagnostics.ice_state != previous.ice_state or
                    diagnostics.ice_gathering_state != previous.ice_gathering_state or
                    diagnostics.reliable.state != previous.reliable.state or
                    diagnostics.unreliable.state != previous.unreliable.state)
                {
                    self.trace("peer={s}, ICE={s}, gathering={s}, reliable={s}, unreliable={s}", .{
                        @tagName(state),
                        @tagName(diagnostics.ice_state),
                        @tagName(diagnostics.ice_gathering_state),
                        @tagName(diagnostics.reliable.state),
                        @tagName(diagnostics.unreliable.state),
                    });
                    if (diagnostics.ice_state == .connected or diagnostics.ice_state == .completed) {
                        var local: [256]u8 = undefined;
                        var remote: [256]u8 = undefined;
                        if (connection.selectedIceAddresses(&local, &remote)) |selected| {
                            if (selected) |pair| self.trace("selected ICE local={s}, remote={s}", .{ pair.local, pair.remote });
                        } else |_| {}
                    }
                    previous_state = state;
                    previous_diagnostics = diagnostics;
                }
            }
            if (try connection.pollNegotiation()) |event| {
                switch (event) {
                    .signal => |signal| {
                        if (!std.mem.eql(u8, signal.kind, Signal.answer) or answered) {
                            return error.UnexpectedSignal;
                        }

                        // The identity signs only the fingerprints, so candidates can be added after signing.
                        const extended: ?advertise.Added = if (self.advertised.len == 0) null else advertise.addCandidates(
                            self.allocator,
                            signal.data,
                            self.advertised.slice(),
                        ) catch |err| {
                            self.trace("advertised candidates failed ({s})", .{@errorName(err)});
                            return err;
                        };
                        defer if (extended) |result| self.allocator.free(result.sdp);
                        const answer = if (extended) |result| result.sdp else signal.data;
                        if (extended) |result| self.trace("advertised candidates added={d}, without a gathered socket of their family={d}", .{
                            result.added, result.unmatched,
                        });

                        if (self.options.trace) {
                            const answer_summary = summarizeSdp(answer);
                            self.trace("answer bytes={d}, identity={s}, candidates={d} (host={d}, srflx={d}, relay={d}, other={d})", .{
                                answer.len,
                                if (answer_summary.identity) "present" else "missing",
                                answer_summary.candidates,
                                answer_summary.host,
                                answer_summary.srflx,
                                answer_summary.relay,
                                answer_summary.other,
                            });
                        }
                        try respond(&request, response_state, answer, .{
                            .keep_alive = false,
                            .extra_headers = &.{
                                .{
                                    .name = "Content-Type",
                                    .value = "application/sdp",
                                },
                            },
                        });

                        answered = true;
                        stream.shutdown(self.io, .send) catch |err| if (err == error.Canceled) return error.Canceled;
                        self.trace("HTTP 200 application/sdp returned", .{});
                    },

                    .message => return error.UnexpectedMessage,
                }
            }

            try connection.wait(token, true);
        }

        if (try self.accepted.put(self.io, &.{connection}, 0) == 0)
            return error.ConnectionClosed;
        transferred = true;
        accept_reserved = false;
        _ = self.accepted_count.fetchAdd(1, .monotonic);
        self.refundJoin(stream.socket.address);
        if (self.options.wakeup) |wakeup| wakeup.signal(self.io);
        self.trace("both data channels open; connection accepted", .{});
    }
};

test "identity verification failures produce HTTP 403" {
    for ([_]anyerror{ error.UnknownSigningKey, error.UntrustedIssuer, error.InvalidAudience, error.SignatureVerificationFailed }) |failure| {
        try std.testing.expectEqual(std.http.Status.forbidden, Listener.errorStatus(failure));
    }
    try std.testing.expectEqual(std.http.Status.internal_server_error, Listener.errorStatus(error.OutOfMemory));
}

const SdpSummary = struct {
    identity: bool = false,
    candidates: usize = 0,
    host: usize = 0,
    srflx: usize = 0,
    relay: usize = 0,
    other: usize = 0,
};

fn validPercentEncoding(value: []const u8) bool {
    var offset: usize = 0;
    while (std.mem.indexOfScalarPos(u8, value, offset, '%')) |index| {
        if (value.len - index < 3 or
            !std.ascii.isHex(value[index + 1]) or
            !std.ascii.isHex(value[index + 2])) return false;
        offset = index + 3;
    }
    return true;
}

fn summarizeSdp(sdp: []const u8) SdpSummary {
    var result: SdpSummary = .{};
    var lines = std.mem.splitScalar(u8, sdp, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "a=identity:")) result.identity = true;
        if (!std.mem.startsWith(u8, line, "a=candidate:")) continue;
        result.candidates += 1;
        const type_start = std.mem.indexOf(u8, line, " typ ") orelse {
            result.other += 1;
            continue;
        };
        var fields = std.mem.tokenizeAny(u8, line[type_start + 5 ..], " \t\r");
        const kind = fields.next() orelse "";
        if (std.mem.eql(u8, kind, "host")) {
            result.host += 1;
        } else if (std.mem.eql(u8, kind, "srflx")) {
            result.srflx += 1;
        } else if (std.mem.eql(u8, kind, "relay")) {
            result.relay += 1;
        } else {
            result.other += 1;
        }
    }
    return result;
}

test "SDP trace summary exposes only identity presence and candidate counts" {
    const summary = summarizeSdp(
        "a=identity:secret\r\n" ++
            "a=candidate:1 1 UDP 1 127.0.0.1 1 typ host\r\n" ++
            "a=candidate:2 1 UDP 1 127.0.0.1 2 typ srflx\r\n" ++
            "a=candidate:3 1 UDP 1 127.0.0.1 3 typ relay\r\n" ++
            "a=candidate:4 1 UDP 1 127.0.0.1 4 typ prflx\r\n",
    );
    try std.testing.expect(summary.identity);
    try std.testing.expectEqual(@as(usize, 4), summary.candidates);
    try std.testing.expectEqual(@as(usize, 1), summary.host);
    try std.testing.expectEqual(@as(usize, 1), summary.srflx);
    try std.testing.expectEqual(@as(usize, 1), summary.relay);
    try std.testing.expectEqual(@as(usize, 1), summary.other);
}

fn encodeStatus(status: ServerStatus, output: []u8) ![]const u8 {
    if (!std.unicode.utf8ValidateSlice(status.name) or
        !std.unicode.utf8ValidateSlice(status.version) or
        !std.unicode.utf8ValidateSlice(status.level) or
        status.protocol == 0 or status.version.len == 0 or status.game_type < 0)
    {
        return error.InvalidServerStatus;
    }

    var writer = std.Io.Writer.fixed(output);
    try writer.writeAll("{\"name\":");
    try writeJsonString(&writer, status.name);
    try writer.print(",\"protocol\":{d},\"version\":", .{status.protocol});
    try writeJsonString(&writer, status.version);
    try writer.writeAll(",\"level\":");
    try writeJsonString(&writer, status.level);
    try writer.print(",\"gameType\":{d},\"players\":{d},\"maxPlayers\":{d}}}", .{
        status.game_type,
        status.players,
        status.max_players,
    });
    return writer.buffered();
}

fn writeJsonString(writer: *std.Io.Writer, value: []const u8) !void {
    try writer.writeByte('"');
    for (value) |byte| switch (byte) {
        '"' => try writer.writeAll("\\\""),
        '\\' => try writer.writeAll("\\\\"),
        '\x08' => try writer.writeAll("\\b"),
        '\x0c' => try writer.writeAll("\\f"),
        '\n' => try writer.writeAll("\\n"),
        '\r' => try writer.writeAll("\\r"),
        '\t' => try writer.writeAll("\\t"),
        0...7, 11, 14...31 => try writer.print("\\u00{x:0>2}", .{byte}),
        else => try writer.writeByte(byte),
    };
    try writer.writeByte('"');
}

test "server status JSON is bounded and escaped" {
    var output: [maximum_status_response_size]u8 = undefined;
    const json = try encodeStatus(.{
        .name = "Nether \"Server\"\\One\n",
        .protocol = 800,
        .version = "1.21.0",
        .level = "Snowman ☃\t",
        .players = 3,
        .max_players = 20,
        .game_type = 1,
    }, &output);

    const expected =
        "{\"name\":\"Nether \\\"Server\\\"\\\\One\\n\"," ++
        "\"protocol\":800,\"version\":\"1.21.0\"," ++
        "\"level\":\"Snowman ☃\\t\",\"gameType\":1," ++
        "\"players\":3,\"maxPlayers\":20}";
    try std.testing.expectEqualStrings(expected, json);

    // A full server letting staff in past its limit, or a spectator world, still answers the probe.
    _ = try encodeStatus(.{
        .name = "server",
        .protocol = 800,
        .version = "1.21.0",
        .level = "level",
        .players = 21,
        .max_players = 20,
        .game_type = 6,
    }, &output);
    try std.testing.expectError(error.InvalidServerStatus, encodeStatus(.{
        .name = "server",
        .protocol = 0,
        .version = "1.21.0",
        .level = "level",
        .players = 0,
        .max_players = 20,
        .game_type = 0,
    }, &output));

    var tiny: [1]u8 = undefined;
    try std.testing.expectError(error.WriteFailed, encodeStatus(.{
        .name = "server",
        .protocol = 800,
        .version = "1.21.0",
        .level = "level",
        .players = 0,
        .max_players = 20,
        .game_type = 0,
    }, &tiny));
}

test "HTTP capacity exhaustion returns 503 and releases reservations" {
    const io = std.testing.io;
    const listener = try Listener.listen(
        std.testing.allocator,
        io,
        try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"),
        .{ .connection = .{ .allow_anonymous = true }, .maximum_negotiations = 1, .maximum_pending_accepts = 1, .maximum_http_workers = 2, .request_timeout_ms = 1000 },
    );
    defer listener.destroy();

    const held: std.Io.net.IpAddress = .{ .ip4 = .loopback(1) };
    for ([_]bool{ false, true }) |negotiation| {
        try std.testing.expect(if (negotiation) listener.reserveNegotiation(held) == null else listener.reserveAccept());
        var reserved = true;
        defer if (reserved) {
            if (negotiation) listener.releaseNegotiation(held) else listener.releaseAccept();
        };

        const stream = try listener.server.socket.address.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var write_buffer: [256]u8 = undefined;
        var writer = stream.writer(io, &write_buffer);
        const offer = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "a=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\na=fingerprint:sha-256 00:11\r\n";
        try writer.interface.print(
            "POST /v1/join/1 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/sdp\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ offer.len, offer },
        );
        try writer.interface.flush();
        var read_buffer: [256]u8 = undefined;
        var reader = stream.reader(io, &read_buffer);
        try std.testing.expectEqualStrings("HTTP/1.1 503", try reader.interface.take(12));
        _ = try reader.interface.discardRemaining();
        if (negotiation) listener.releaseNegotiation(held) else listener.releaseAccept();
        reserved = false;
        listener.accept_mutex.lockUncancelable(io);
        const accepts = listener.reserved_accepts;
        const negotiations = listener.active_negotiations;
        listener.accept_mutex.unlock(io);
        try std.testing.expectEqual(@as(usize, 0), accepts);
        try std.testing.expectEqual(@as(usize, 0), negotiations);
    }

    const metrics = listener.metrics();
    try std.testing.expectEqual(@as(u64, 2), metrics.joins);
    try std.testing.expectEqual(@as(u64, 1), metrics.rejections.get(.accept_queue));
    try std.testing.expectEqual(@as(u64, 1), metrics.rejections.get(.negotiations));
    try std.testing.expectEqual(@as(u64, 0), metrics.accepted);
    try std.testing.expectEqual(@as(usize, 0), metrics.pending_accepts);
}

test "join rates are kept per address and lifted with the per-address caps" {
    var listener: Listener = undefined;
    listener.io = std.testing.io;
    listener.accept_mutex = .init;
    listener.join_rates = .{};
    listener.options = .{ .maximum_joins_per_second_per_address = 1, .join_burst_per_address = 2 };
    listener.joins = .{ .rate = 1 };
    const flooding: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 1 }, .port = 1 } };
    const other: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 2 }, .port = 1 } };
    try std.testing.expect(listener.takeAddressJoin(flooding));
    try std.testing.expect(listener.takeAddressJoin(flooding));
    for (0..10) |_| try std.testing.expect(!listener.takeAddressJoin(flooding));
    try std.testing.expect(listener.takeAddressJoin(other));
    try std.testing.expect(listener.takeAddressJoin(.{ .ip4 = .loopback(1) }));
    try std.testing.expect(listener.takeSharedJoin());
    try std.testing.expect(!listener.takeSharedJoin());

    // A join that completed gives its tokens back.
    listener.refundJoin(flooding);
    try std.testing.expect(listener.takeAddressJoin(flooding));
    try std.testing.expect(!listener.takeAddressJoin(flooding));
    try std.testing.expect(listener.takeSharedJoin());
    try std.testing.expect(!listener.takeSharedJoin());

    // Behind a proxy every join shares one address, so lifting the per-address caps lifts this too.
    listener.options.maximum_negotiations_per_address = null;
    try std.testing.expect(listener.takeAddressJoin(flooding));
}

test "an error response written during a close keeps the cancelation for the worker" {
    const io = std.testing.io;
    var server = try (try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0")).listen(io, .{});
    defer server.deinit(io);
    const client = try server.socket.address.connect(io, .{ .mode = .stream });
    defer client.close(io);
    const accepted = try server.accept(io);
    defer accepted.close(io);

    const Worker = struct {
        fn run(stream: std.Io.net.Stream) bool {
            var listener: Listener = undefined;
            listener.io = io;
            // Hold off until the cancelation is pending, then let the write be the first point that sees it
            const protection = io.swapCancelProtection(.blocked);
            io.sleep(.fromMilliseconds(100), .awake) catch unreachable;
            _ = io.swapCancelProtection(protection);
            listener.writeError(stream, .bad_request);
            io.checkCancel() catch return true;
            return false;
        }
    };
    var worker = try io.concurrent(Worker.run, .{accepted});
    try std.testing.expect(worker.cancel(io));
}

test "a second listener cannot take a port that is already serving" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    const first = try Listener.listen(std.testing.allocator, io, try std.Io.net.IpAddress.parseLiteral("127.0.0.1:0"), .{ .connection = .{ .allow_anonymous = true }, .maximum_http_workers = 1, .maximum_negotiations = 1 });
    defer first.destroy();
    const taken: std.Io.net.IpAddress = .{ .ip4 = .loopback(first.server.socket.address.getPort()) };
    try std.testing.expectError(error.AddressInUse, Listener.listen(std.testing.allocator, io, taken, .{ .connection = .{ .allow_anonymous = true }, .maximum_http_workers = 1, .maximum_negotiations = 1 }));
}

test "one address cannot hold every negotiation slot" {
    var negotiators: [4]std.Io.net.IpAddress = undefined;
    var listener: Listener = undefined;
    listener.io = std.testing.io;
    listener.accept_mutex = .init;
    listener.active_negotiations = 0;
    listener.negotiators = &negotiators;
    listener.options = .{ .maximum_negotiations = 4, .maximum_negotiations_per_address = 2 };
    const first: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = 1 } };
    const second: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = 2 } };
    const third: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = 3 } };
    const other: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 2 }, .port = 1 } };
    try std.testing.expectEqual(null, listener.reserveNegotiation(first));
    try std.testing.expectEqual(null, listener.reserveNegotiation(second));
    try std.testing.expectEqual(Rejection.address_negotiations, listener.reserveNegotiation(third).?);
    try std.testing.expectEqual(null, listener.reserveNegotiation(other));
    listener.releaseNegotiation(first);
    try std.testing.expectEqual(null, listener.reserveNegotiation(third));
    try std.testing.expectEqual(null, listener.reserveNegotiation(other));
    try std.testing.expectEqual(Rejection.negotiations, listener.reserveNegotiation(other).?);
    try std.testing.expectEqual(@as(usize, 4), listener.active_negotiations);
}

test "per-address limits group IPv6 by /64 and leave loopback alone" {
    const a = try std.Io.net.IpAddress.parseLiteral("[2001:db8:1:2::1]:1");
    const b = try std.Io.net.IpAddress.parseLiteral("[2001:db8:1:2:ffff::9]:2");
    const c = try std.Io.net.IpAddress.parseLiteral("[2001:db8:1:3::1]:1");
    const mapped_a = try std.Io.net.IpAddress.parseLiteral("[::ffff:10.0.0.1]:1");

    var table: [4]std.Io.net.IpAddress = undefined;
    var len: usize = 0;
    try std.testing.expectEqual(.held, Listener.hold(&table, &len, 1, a));
    try std.testing.expectEqual(.address, Listener.hold(&table, &len, 1, b));
    try std.testing.expectEqual(.held, Listener.hold(&table, &len, 1, c));
    const loopback: std.Io.net.IpAddress = .{ .ip4 = .loopback(1) };
    try std.testing.expectEqual(.held, Listener.hold(&table, &len, 1, loopback));
    try std.testing.expectEqual(.held, Listener.hold(&table, &len, 1, loopback));
    try std.testing.expectEqual(.full, Listener.hold(&table, &len, null, mapped_a));
    Listener.drop(&table, &len, a);
    try std.testing.expectEqual(.held, Listener.hold(&table, &len, 1, b));
}
