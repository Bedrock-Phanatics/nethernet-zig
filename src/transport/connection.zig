const std = @import("std");

const auth = @import("../auth/sdp.zig");
const jwt = @import("../auth/token.zig");
const trace = @import("../internal/trace.zig");
const wake = @import("../internal/wakeup.zig");
const signal_protocol = @import("../protocol/signal.zig");
const Signal = signal_protocol.Signal;
const advertise = @import("advertise.zig");
const framing = @import("framing.zig");
const native = @import("peer.zig");
pub const CallbackStats = native.CallbackStats;
pub const IceState = native.IceState;
pub const IceGatheringState = native.GatheringState;
pub const ChannelState = native.ChannelState;
pub const ChannelDiagnostics = native.ChannelDiagnostics;
pub const SelectedIceAddresses = native.SelectedIceAddresses;

pub const maximum_network_id_length = 4096;
const maximum_local_signal_size = 64 * 1024;
const maximum_pending_candidate_bytes = 64 * 1024;
const maximum_pending_candidates = 32;

pub fn validNetworkId(text: []const u8) bool {
    if (text.len == 0 or text.len > maximum_network_id_length) return false;
    for (text) |byte| {
        if (byte < 0x20 or byte == 0x7f) return false;
    }
    return true;
}

fn signalingPeerCandidate(
    offer: []const u8,
    signaling_address: std.Io.net.IpAddress,
    output: *[256]u8,
) ?[:0]const u8 {
    const peer_address = advertise.unmapped(signaling_address);
    var address_buffer: [64]u8 = undefined;
    const formatted = std.fmt.bufPrint(&address_buffer, "{f}", .{peer_address}) catch return null;
    const host = switch (peer_address) {
        .ip4 => formatted[0 .. std.mem.lastIndexOfScalar(u8, formatted, ':') orelse return null],
        .ip6 => formatted[1 .. std.mem.indexOfScalar(u8, formatted, ']') orelse return null],
    };

    var peer_ip = peer_address;
    peer_ip.setPort(0);
    var host_port: ?u16 = null;
    var lines = std.mem.splitScalar(u8, offer, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "a=candidate:")) continue;
        var fields = std.mem.tokenizeAny(u8, line, " \t\r");
        _ = fields.next() orelse continue;
        const component = std.fmt.parseInt(u16, fields.next() orelse continue, 10) catch continue;
        const protocol = fields.next() orelse continue;
        _ = fields.next() orelse continue;
        const candidate_host = fields.next() orelse continue;
        const port = std.fmt.parseInt(u16, fields.next() orelse continue, 10) catch continue;
        if (!std.mem.eql(u8, fields.next() orelse continue, "typ")) continue;
        const kind = fields.next() orelse continue;
        if (std.Io.net.IpAddress.parse(candidate_host, 0)) |candidate_ip| {
            if (candidate_ip.eql(&peer_ip)) return null;
        } else |_| {}
        if (host_port == null and component == 1 and port != 0 and
            std.ascii.eqlIgnoreCase(protocol, "udp") and std.mem.eql(u8, kind, "host"))
        {
            host_port = port;
        }
    }

    const candidate = std.fmt.bufPrint(
        output[0 .. output.len - 1],
        "candidate:signaling 1 udp 1694498815 {s} {d} typ srflx raddr {s} rport 0",
        .{ host, host_port orelse return null, if (peer_address == .ip4) "0.0.0.0" else "::" },
    ) catch return null;
    output[candidate.len] = 0;
    return output[0..candidate.len :0];
}

test "signaling peer candidate uses the offered UDP host port" {
    const peer = try std.Io.net.IpAddress.parseLiteral("198.51.100.8:19132");
    var output: [256]u8 = undefined;
    const offer =
        "a=candidate:a 1 udp 2130706431 192.168.1.4 45678 typ host\r\n" ++
        "a=candidate:b 1 tcp 1 192.168.1.4 9 typ host\r\n";
    try std.testing.expectEqualStrings(
        "candidate:signaling 1 udp 1694498815 198.51.100.8 45678 typ srflx raddr 0.0.0.0 rport 0",
        signalingPeerCandidate(offer, peer, &output).?,
    );
    try std.testing.expect(signalingPeerCandidate(
        offer ++ "a=candidate:c 1 udp 1 198.51.100.8 12345 typ srflx\r\n",
        peer,
        &output,
    ) == null);
    try std.testing.expect(signalingPeerCandidate(
        "a=candidate:b 1 tcp 1 192.168.1.4 9 typ host\r\n",
        peer,
        &output,
    ) == null);
    const ipv6 = try std.Io.net.IpAddress.parseLiteral("[2001:db8::8]:19132");
    try std.testing.expectEqualStrings(
        "candidate:signaling 1 udp 1694498815 2001:db8::8 45678 typ srflx raddr :: rport 0",
        signalingPeerCandidate(offer, ipv6, &output).?,
    );
    const mapped = try std.Io.net.IpAddress.parseLiteral("[::ffff:198.51.100.8]:19132");
    try std.testing.expectEqualStrings(
        "candidate:signaling 1 udp 1694498815 198.51.100.8 45678 typ srflx raddr 0.0.0.0 rport 0",
        signalingPeerCandidate(offer, mapped, &output).?,
    );
    try std.testing.expect(signalingPeerCandidate(
        offer ++ "a=candidate:c 1 udp 1 198.51.100.8 12345 typ srflx\r\n",
        mapped,
        &output,
    ) == null);
}

/// libdatachannel resolves a candidate that names a host on a detached thread of its own, so a peer could
/// make us spawn lookups for any name it likes. Only IP literals are used, they're all vanilla sends anyway.
fn namesIpAddress(candidate: []const u8) bool {
    var body = std.mem.trim(u8, candidate, " \t\r\n");
    if (std.mem.startsWith(u8, body, "a=")) body = body[2..];
    if (std.mem.startsWith(u8, body, "candidate:")) body = body["candidate:".len..];
    var fields = std.mem.tokenizeAny(u8, body, " \t");
    for (0..4) |_| _ = fields.next() orelse return false;
    _ = std.Io.net.IpAddress.parse(fields.next() orelse return false, 0) catch return false;
    return true;
}

fn dropHostnameCandidates(sdp: [:0]u8) [:0]u8 {
    var read: usize = 0;
    var write: usize = 0;
    while (read < sdp.len) {
        const end = std.mem.indexOfScalarPos(u8, sdp, read, '\n') orelse sdp.len;
        const next = @min(end + 1, sdp.len);
        if (!std.mem.startsWith(u8, sdp[read..end], "a=candidate:") or namesIpAddress(sdp[read..end])) {
            std.mem.copyForwards(u8, sdp[write..], sdp[read..next]);
            write += next - read;
        }
        read = next;
    }
    sdp[write] = 0;
    return sdp[0..write :0];
}

test "remote candidates must name an IP address" {
    try std.testing.expect(namesIpAddress("candidate:1 1 udp 2130706431 192.168.1.4 45678 typ host"));
    try std.testing.expect(namesIpAddress("a=candidate:1 1 udp 1 2001:db8::1 9 typ srflx raddr :: rport 0\r"));
    try std.testing.expect(namesIpAddress("1 1 udp 1 10.0.0.1 9 typ host"));
    try std.testing.expect(!namesIpAddress("candidate:1 1 udp 1 attacker.example 9 typ host"));
    try std.testing.expect(!namesIpAddress("candidate:1 1 udp 1 3f6b8c2e-1a.local 9 typ host"));
    try std.testing.expect(!namesIpAddress("candidate:1 1 udp"));

    var sdp = "v=0\r\na=candidate:1 1 udp 1 host.example 9 typ host\r\na=candidate:2 1 udp 1 10.0.0.1 9 typ host\r\na=candidate:3 1 udp 1 x.local 9 typ host".*;
    try std.testing.expectEqualStrings(
        "v=0\r\na=candidate:2 1 udp 1 10.0.0.1 9 typ host\r\n",
        dropHostnameCandidates(&sdp),
    );
}

pub const Role = enum { client, server };
pub const Diagnostics = struct {
    ice_state: IceState,
    ice_gathering_state: IceGatheringState,
    reliable: ChannelDiagnostics,
    unreliable: ChannelDiagnostics,
    remote_ice_candidates: usize,

    pub fn bufferedOutgoingBytes(self: Diagnostics) usize {
        return (self.reliable.buffered_outgoing_bytes orelse 0) +|
            (self.unreliable.buffered_outgoing_bytes orelse 0);
    }
};

pub const Address = struct {
    network_id: []const u8,
    connection_id: u64,
};

pub const Message = struct {
    reliability: framing.Reliability,
    /// Borrowed data. Invalid after the next poll, receive, or destroy.
    data: []const u8,
};

pub const Options = struct {
    connection_id: u64 = 0,
    local_network_id: []const u8 = "",
    native: native.Options = .{},
    maximum_message_size: usize = framing.default_maximum_message_size,
    /// How long a dial waits for the answer after sending its offer, vanilla gives up after 10 seconds.
    negotiation_timeout_ms: u32 = 10000,
    /// How long ICE, DTLS and SCTP get once the remote description is set, vanilla clients give ICE 15 seconds.
    connection_timeout_ms: u32 = 15000,
    reassembly_timeout_ms: u32 = 30000,
    graceful_shutdown_timeout_ms: u32 = 2000,
    maximum_remote_candidates: usize = 32,
    trace: bool = false,
    /// A configured verifier still requires an identity.
    allow_anonymous: bool = false,
    identity: ?auth.Identity = null,
    send_identity: bool = true,
    server_identity_key: ?auth.KeyPair = null,
    server_identity_domain: []const u8 = "self",
    verify_server: ?auth.Verifier = null,
    verify_client: ?auth.Verifier = null,
};

fn verifierForRole(options: Options, role: Role) ?auth.Verifier {
    return if (role == .client)
        options.verify_server
    else
        options.verify_client;
}

fn remoteIdentityRequired(options: Options, role: Role) bool {
    if (verifierForRole(options, role) != null) return true;
    return !options.allow_anonymous;
}

pub const RemoteIdentity = struct {
    key: ?auth.Key,
    issuer_verified: bool,
};

/// Checks that a remote description is plausible and the identity it carries. A listener runs this on an
/// offer first, so one it refuses never costs a native peer.
pub fn verifyRemoteIdentity(
    allocator: std.mem.Allocator,
    io: std.Io,
    options: Options,
    role: Role,
    sdp: []const u8,
) !RemoteIdentity {
    if (!signal_protocol.plausibleDescription(sdp)) return error.MalformedSignal;
    const verifier = verifierForRole(options, role);
    const key = auth.verify(
        allocator,
        sdp,
        std.Io.Clock.real.now(io).toSeconds(),
        if (role == .client) .server else .client,
        verifier,
    ) catch |err| {
        if (options.trace) std.debug.print("nethernet identity: rejected ({s})\n", .{@errorName(err)});
        return err;
    };

    if (key == null and remoteIdentityRequired(options, role)) {
        if (options.trace) std.debug.print("nethernet identity: missing or unverified, required\n", .{});
        return error.IdentityNotAllowed;
    }
    if (options.trace) std.debug.print("nethernet identity: {s}\n", .{if (key == null) "anonymous allowed" else if (verifier != null) "proof and issuer verified" else "proof verified"});
    return .{ .key = key, .issuer_verified = key != null and verifier != null };
}

pub fn validateServerIdentity(options: Options) !void {
    if (!options.allow_anonymous and options.verify_client == null)
        return error.MissingClientVerifier;
}

test "authenticated servers require an issuer verifier" {
    try std.testing.expectError(error.MissingClientVerifier, validateServerIdentity(.{}));
    try validateServerIdentity(.{ .allow_anonymous = true });
}

fn validateOptions(options: Options) !void {
    if (options.maximum_message_size == 0 or
        options.maximum_message_size > framing.maximum_reliable_message_size or
        options.negotiation_timeout_ms == 0 or
        options.connection_timeout_ms == 0 or
        options.reassembly_timeout_ms == 0 or
        options.graceful_shutdown_timeout_ms == 0 or
        options.server_identity_domain.len > 255)
    {
        return error.InvalidConfiguration;
    }
}

const RemoteCandidates = struct {
    count: usize = 0,

    fn addSdp(self: *RemoteCandidates, sdp: []const u8, maximum: usize) !void {
        var additional: usize = 0;
        var lines = std.mem.splitScalar(u8, sdp, '\n');
        while (lines.next()) |line_with_cr| {
            const line = std.mem.trimEnd(u8, line_with_cr, "\r");
            if (!std.mem.startsWith(u8, line, "a=candidate:")) continue;
            if (additional >= maximum) return error.TooManyRemoteCandidates;
            additional += 1;
        }
        try self.add(additional, maximum);
    }

    fn addTrickled(self: *RemoteCandidates, maximum: usize) !void {
        try self.add(1, maximum);
    }

    fn add(self: *RemoteCandidates, additional: usize, maximum: usize) !void {
        if (self.count > maximum or additional > maximum - self.count)
            return error.TooManyRemoteCandidates;
        self.count += additional;
    }
};
pub const Event = union(enum) {
    signal: Signal,
    message: Message,
};

/// Large enough that only many connections at once in the middle of large messages reach it.
pub const default_reassembly_budget = 1024 * 1024 * 1024;
var reassembly_bytes: std.atomic.Value(usize) = .init(0);
var reassembly_budget: std.atomic.Value(usize) = .init(default_reassembly_budget);

fn reserveReassembly(bytes: usize) bool {
    const budget = reassembly_budget.load(.monotonic);
    var current = reassembly_bytes.load(.monotonic);
    while (bytes <= budget -| current) {
        current = reassembly_bytes.cmpxchgWeak(current, current + bytes, .monotonic, .monotonic) orelse return true;
    }
    return false;
}

fn releaseReassembly(bytes: usize) void {
    _ = reassembly_bytes.fetchSub(bytes, .monotonic);
}

pub const ProcessStats = struct {
    live_peers: usize,
    dropped_unreliable_packets: u64,
    receive_pauses: u64,
    spill_overflows: u64,
    /// Memory every connection holds for messages that arrived only in part.
    reassembly_bytes: usize,
    /// Messages a connection gave up on because `setReassemblyBudget` was reached.
    reassembly_budget_failures: u64,
};
var reassembly_budget_failures: std.atomic.Value(u64) = .init(0);

const Assembly = struct {
    buffer: std.ArrayList(u8) = .empty,
    decoder: framing.Reassembler,
    started: ?std.Io.Timestamp = null,

    fn clear(self: *Assembly, allocator: std.mem.Allocator) void {
        releaseReassembly(self.buffer.capacity);
        self.buffer.deinit(allocator);
        self.* = .{ .decoder = framing.Reassembler.init(&.{}, self.decoder.reliability) };
    }

    fn push(
        self: *Assembly,
        allocator: std.mem.Allocator,
        io: std.Io,
        data: []const u8,
        limit: usize,
    ) !?[]const u8 {
        if (data.len < 2) return error.MalformedFragment;

        const payload_len = data.len - 1;
        if (self.decoder.used > limit or payload_len > limit - self.decoder.used) {
            return error.MessageTooLarge;
        }

        if (self.decoder.used == 0) {
            if (self.decoder.failed) return error.ConnectionClosed;
            if (try framing.singleFragmentPayload(data, self.decoder.reliability)) |payload| {
                if (self.buffer.capacity > framing.maximum_segment_payload) self.clear(allocator);
                return payload;
            }
        }

        const needed = self.decoder.used + payload_len;
        self.buffer.items.len = self.decoder.used;

        if (needed > self.buffer.capacity) {
            const growth = self.buffer.capacity +| @max(self.buffer.capacity, 1024);
            const capacity = @min(limit, @max(needed, growth));
            const added = capacity - self.buffer.capacity;
            if (!reserveReassembly(added)) {
                _ = reassembly_budget_failures.fetchAdd(1, .monotonic);
                return error.ReassemblyBudgetExceeded;
            }
            self.buffer.ensureTotalCapacityPrecise(allocator, capacity) catch |err| {
                releaseReassembly(added);
                return err;
            };
        }

        self.decoder.storage = self.buffer.allocatedSlice();

        if (self.started == null) {
            self.started = std.Io.Clock.awake.now(io);
        }

        const result = try self.decoder.push(data);
        if (result != null) self.started = null;

        return result;
    }
};

pub const Connection = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    peer: *native.Peer,
    idle_sequence: ?wake.Wakeup.Token = null,

    role: Role,
    id: u64,
    remote_id: []u8,
    local_id: []u8,
    options: Options,

    public_key: ?auth.Key = null,
    identity_issuer_verified: bool = false,
    started: std.Io.Timestamp,
    answered: ?std.Io.Timestamp = null,
    established: bool = false,
    remote_candidates: RemoteCandidates = .{},
    remote_candidate_count: std.atomic.Value(usize) = .init(0),
    pending_candidates: std.ArrayList([:0]u8) = .empty,
    pending_candidate_bytes: usize = 0,
    remote_description_set: bool = false,

    packet_scratch: []u8,
    negotiation_scratch: ?[]u8,
    send_buffer: []u8,
    send_mutex: std.Io.Mutex = .init,
    assemblies: [2]Assembly = .{
        .{ .decoder = framing.Reassembler.init(&.{}, .reliable) },
        .{ .decoder = framing.Reassembler.init(&.{}, .unreliable) },
    },

    owned_token: ?[]u8 = null,
    signal_buffer: ?[:0]u8 = null,

    received_messages: u64 = 0,
    first_payload_traced: bool = false,
    sent_messages: u64 = 0,
    received_bytes: u64 = 0,
    sent_bytes: u64 = 0,

    /// Caps what every connection in the process may hold for partly received messages together, so many peers
    /// each sending most of a `maximum_message_size` message can't exhaust memory. A connection whose next
    /// fragment would pass it fails with `error.ReassemblyBudgetExceeded`. Null lifts it.
    pub fn setReassemblyBudget(bytes: ?usize) void {
        reassembly_budget.store(bytes orelse std.math.maxInt(usize), .monotonic);
    }

    pub fn processStats() ProcessStats {
        const transport = native.Peer.processStats();
        return .{
            .live_peers = transport.live_peers,
            .dropped_unreliable_packets = transport.dropped_unreliable_packets,
            .receive_pauses = transport.receive_pauses,
            .spill_overflows = transport.spill_overflows,
            .reassembly_bytes = reassembly_bytes.load(.monotonic),
            .reassembly_budget_failures = reassembly_budget_failures.load(.monotonic),
        };
    }

    pub fn create(
        allocator: std.mem.Allocator,
        io: std.Io,
        role: Role,
        id: u64,
        remote_id: []const u8,
        options: Options,
    ) !*Connection {
        try validateOptions(options);
        if (role == .server) try validateServerIdentity(options);

        if (remote_id.len > maximum_network_id_length or
            options.local_network_id.len > maximum_network_id_length)
        {
            return error.InvalidConfiguration;
        }

        const self = try allocator.create(Connection);
        errdefer allocator.destroy(self);

        const local_id = try allocator.dupe(u8, options.local_network_id);
        errdefer allocator.free(local_id);

        const remote_id_copy = try allocator.dupe(u8, remote_id);
        errdefer allocator.free(remote_id_copy);

        const packet_payload_size: usize = @min(options.maximum_message_size, framing.maximum_segment_payload);
        const packet_buffer_size = packet_payload_size + 1;

        const packet_scratch = try native.allocLazy(allocator, packet_buffer_size);
        errdefer native.freeLazy(allocator, packet_scratch);

        const negotiation_scratch = try native.allocLazy(allocator, @max(maximum_local_signal_size, packet_buffer_size));
        errdefer native.freeLazy(allocator, negotiation_scratch);

        const send_buffer = try native.allocLazy(allocator, packet_buffer_size);
        errdefer native.freeLazy(allocator, send_buffer);

        var native_options = options.native;
        native_options.maximum_message_size = options.maximum_message_size;
        native_options.trace = native_options.trace or options.trace;

        const peer = try native.Peer.create(allocator, io, native_options);
        errdefer peer.destroy();

        self.* = .{
            .allocator = allocator,
            .io = io,
            .peer = peer,
            .role = role,
            .id = id,
            .remote_id = remote_id_copy,
            .local_id = local_id,
            .options = options,
            .packet_scratch = packet_scratch,
            .negotiation_scratch = negotiation_scratch,
            .send_buffer = send_buffer,
            .started = std.Io.Clock.awake.now(io),
        };

        self.options.local_network_id = local_id;

        if (!self.options.send_identity) {
            self.options.identity = null;
        } else if (role == .server and self.options.identity == null) {
            const key = self.options.server_identity_key orelse
                jwt.Scheme.KeyPair.generate(io);
            const timestamp = std.Io.Clock.real.now(io).toSeconds();
            const token = try jwt.serverToken(allocator, key, timestamp);

            self.owned_token = token;
            self.options.identity = .{
                .key = key,
                .token = token,
                .domain = self.options.server_identity_domain,
            };
        } else if (self.options.identity) |*identity| {
            self.owned_token = try allocator.dupe(u8, identity.token);
            identity.token = self.owned_token.?;
        }

        return self;
    }

    pub fn destroy(self: *Connection) void {
        self.clearPendingCandidates();
        self.peer.destroy();

        for (&self.assemblies) |*assembly| {
            assembly.clear(self.allocator);
        }

        if (self.owned_token) |token| self.allocator.free(token);
        if (self.signal_buffer) |buffer| self.allocator.free(buffer);

        native.freeLazy(self.allocator, self.packet_scratch);
        if (self.negotiation_scratch) |scratch| native.freeLazy(self.allocator, scratch);
        native.freeLazy(self.allocator, self.send_buffer);
        self.allocator.free(self.remote_id);
        self.allocator.free(self.local_id);
        self.allocator.destroy(self);
    }

    /// Safe to call from any thread.
    pub fn close(self: *Connection) void {
        self.peer.close();
    }

    fn clearPendingCandidates(self: *Connection) void {
        for (self.pending_candidates.items) |candidate| self.allocator.free(candidate);
        self.pending_candidates.deinit(self.allocator);
        self.pending_candidates = .empty;
        self.pending_candidate_bytes = 0;
    }

    fn queueCandidate(self: *Connection, candidate: []const u8) !void {
        if (candidate.len > 16384 or std.mem.indexOfScalar(u8, candidate, 0) != null)
            return error.MalformedSignal;
        if (self.pending_candidates.items.len >= maximum_pending_candidates or
            candidate.len > maximum_pending_candidate_bytes - self.pending_candidate_bytes)
            return error.TooManyRemoteCandidates;

        const copy = try self.allocator.dupeSentinel(u8, candidate, 0);
        errdefer self.allocator.free(copy);
        try self.pending_candidates.append(self.allocator, copy);
        self.pending_candidate_bytes += candidate.len;
    }

    /// Starts a graceful close without waiting, see `Peer.shutdown`. Wait for `unackedAmount` to reach
    /// zero first, or the far end can miss what SCTP still held.
    pub fn shutdown(self: *Connection) void {
        self.peer.shutdown();
    }

    pub fn unackedAmount(self: *Connection) usize {
        return self.peer.unackedAmount();
    }

    pub fn closeGracefully(self: *Connection) !void {
        try self.peer.closeGracefully(self.options.graceful_shutdown_timeout_ms);
    }
    pub fn ready(self: *Connection) bool {
        return self.peer.ready();
    }

    /// Bytes queued on both data channels that the peer has not taken yet.
    pub fn bufferedAmount(self: *Connection) !usize {
        return self.peer.bufferedAmount();
    }

    pub fn setCallback(self: *Connection, callback: ?native.Callback) void {
        self.peer.setCallback(callback);
    }

    pub fn callbackStats(self: *Connection) CallbackStats {
        return self.peer.callbackStats();
    }

    pub fn state(self: *Connection) native.State {
        return self.peer.getState();
    }

    pub fn diagnostics(self: *Connection) Diagnostics {
        const transport = self.peer.diagnostics();
        return .{
            .ice_state = transport.ice_state,
            .ice_gathering_state = transport.gathering_state,
            .reliable = transport.reliable,
            .unreliable = transport.unreliable,
            .remote_ice_candidates = self.remote_candidate_count.load(.acquire),
        };
    }

    pub fn remoteIceCandidateCount(self: *Connection) usize {
        return self.remote_candidate_count.load(.acquire);
    }

    pub fn selectedIceAddresses(
        self: *Connection,
        local_buffer: []u8,
        remote_buffer: []u8,
    ) !?SelectedIceAddresses {
        return self.peer.selectedIceAddresses(local_buffer, remote_buffer);
    }

    pub fn start(self: *Connection) !void {
        if (self.role != .client) return error.InvalidState;
        try self.peer.offer();
    }

    pub fn addSignalingPeerCandidate(
        self: *Connection,
        offer: []const u8,
        peer_address: std.Io.net.IpAddress,
    ) void {
        if (self.role != .server) return;
        var buffer: [256]u8 = undefined;
        const candidate = signalingPeerCandidate(offer, peer_address, &buffer) orelse return;
        self.remote_candidates.addTrickled(self.options.maximum_remote_candidates) catch return;
        self.remote_candidate_count.store(self.remote_candidates.count, .release);
        self.peer.remoteCandidate(candidate) catch |err| {
            if (self.options.trace) std.debug.print("nethernet signaling peer candidate rejected ({s})\n", .{@errorName(err)});
        };
    }

    pub fn applySignal(self: *Connection, signal: Signal) !void {
        return self.apply(signal, null);
    }

    /// Applies an offer whose identity `verifyRemoteIdentity` already passed, without checking it again.
    pub fn applyVerifiedOffer(self: *Connection, signal: Signal, identity: RemoteIdentity) !void {
        if (!std.mem.eql(u8, signal.kind, Signal.offer)) return error.UnexpectedSignal;
        return self.apply(signal, identity);
    }

    fn apply(self: *Connection, signal: Signal, verified: ?RemoteIdentity) !void {
        const matches_connection =
            signal.connection_id == self.id and
            std.mem.eql(u8, signal.network_id, self.remote_id);

        if (!matches_connection) return error.UnexpectedSignal;

        errdefer {
            self.clearPendingCandidates();
            self.close();
        }

        switch (self.state()) {
            .failed, .closed => return error.ConnectionClosed,
            else => {},
        }

        if (std.mem.eql(u8, signal.kind, Signal.failure)) {
            return error.RemoteFailure;
        }

        const is_offer = std.mem.eql(u8, signal.kind, Signal.offer);
        const is_answer = std.mem.eql(u8, signal.kind, Signal.answer);
        const is_candidate = std.mem.eql(u8, signal.kind, Signal.candidate);

        if ((!is_offer and !is_answer and !is_candidate) or
            (is_offer and self.role != .server) or
            (is_answer and self.role != .client))
        {
            return error.UnexpectedSignal;
        }
        // The first description wins. A retransmitted or replayed one changes nothing, rather than failing a
        // connection that is already negotiating.
        if (!is_candidate and self.remote_description_set) return;

        if (signal.data.len > native.maximum_signal_size) return error.MessageTooLarge;
        if (is_candidate and !namesIpAddress(signal.data)) return;

        if (is_candidate) {
            try self.remote_candidates.addTrickled(self.options.maximum_remote_candidates);
        } else {
            try self.remote_candidates.addSdp(signal.data, self.options.maximum_remote_candidates);
        }
        self.remote_candidate_count.store(self.remote_candidates.count, .release);

        if (is_candidate and !self.remote_description_set)
            return self.queueCandidate(signal.data);

        const terminated = try self.allocator.dupeSentinel(u8, signal.data, 0);
        defer self.allocator.free(terminated);

        if (is_candidate) return self.peer.remoteCandidate(terminated);

        if (self.options.trace) native.traceSdp("remote signed", signal.data);

        const identity = verified orelse
            try verifyRemoteIdentity(self.allocator, self.io, self.options, self.role, signal.data);
        self.public_key = identity.key;
        self.identity_issuer_verified = identity.issuer_verified;

        const native_sdp = dropHostnameCandidates(auth.removeIdentity(terminated));
        if (self.options.trace) native.traceSdp("remote stripped", native_sdp);
        self.peer.remoteDescription(
            native_sdp,
            if (is_offer) .offer else .answer,
        ) catch |err| {
            if (self.options.trace) std.debug.print("nethernet remote description: failed ({s})\n", .{@errorName(err)});
            return err;
        };
        if (self.options.trace) std.debug.print("nethernet remote description: accepted\n", .{});

        self.remote_description_set = true;
        for (self.pending_candidates.items) |candidate| try self.peer.remoteCandidate(candidate);
        self.clearPendingCandidates();

        self.answered = std.Io.Clock.awake.now(self.io);
    }

    pub fn poll(self: *Connection) !?Event {
        return self.pollInternal(false);
    }

    pub fn pollNegotiation(self: *Connection) !?Event {
        return self.pollInternal(true);
    }

    fn pollInternal(self: *Connection, signals_only: bool) !?Event {
        // Established and idle means no deadlines, so only a callback can bring work.
        if (self.idle_sequence == self.peer.wakeup.sequence.load(.acquire)) return null;

        const zone = trace.zone(@src(), "connection.poll");
        defer zone.end();
        errdefer {
            for (&self.assemblies) |*assembly| assembly.clear(self.allocator);
            self.close();
        }

        if (!self.established and self.peer.ready()) self.established = true;

        const timed = !self.established or
            self.assemblies[0].started != null or self.assemblies[1].started != null;
        const now = if (timed) std.Io.Clock.awake.now(self.io) else undefined;

        if (!self.established) {
            const started = self.answered orelse self.started;
            const timeout_ms = if (self.answered != null)
                self.options.connection_timeout_ms
            else
                self.options.negotiation_timeout_ms;

            if (started.durationTo(now).toMilliseconds() >= timeout_ms) {
                return if (self.answered == null) error.NoAnswer else error.Timeout;
            }
        }

        for (&self.assemblies) |*assembly| {
            if (assembly.started) |started| {
                if (started.durationTo(now).toMilliseconds() >=
                    self.options.reassembly_timeout_ms)
                {
                    return error.ReassemblyTimeout;
                }
            }
        }

        if (self.signal_buffer) |buffer| {
            self.allocator.free(buffer);
            self.signal_buffer = null;
        }

        // Gathering is done once this is released, so no larger local signal can follow.
        const scratch = if (self.negotiation_scratch) |negotiation| blk: {
            if (!self.established or self.peer.needsNegotiationBuffer()) break :blk negotiation;
            native.freeLazy(self.allocator, negotiation);
            self.negotiation_scratch = null;
            break :blk self.packet_scratch;
        } else self.packet_scratch;
        // A fragment that doesn't finish its message is no reason to stop, the rest may already be queued
        while (true) {
            const polled = self.peer.pollRestricted(scratch, signals_only) catch |err| {
                if (err == error.ConnectionClosed and !self.established and self.peer.iceUnreachable())
                    return error.IceConnectFailed;
                return err;
            };
            const event = polled orelse {
                for (&self.assemblies) |*assembly| {
                    if (assembly.decoder.used == 0 and
                        assembly.buffer.capacity > framing.maximum_segment_payload)
                        assembly.clear(self.allocator);
                }
                if (self.established and self.negotiation_scratch == null and
                    self.assemblies[0].started == null and self.assemblies[1].started == null)
                    self.idle_sequence = self.peer.idle_sequence;
                return null;
            };

            switch (event) {
                .offer, .answer, .candidate => |data| {
                    var body = data;

                    if (self.options.trace and event != .candidate)
                        native.traceSdp("local before identity", data);

                    if (event != .candidate) {
                        if (self.options.identity) |identity| {
                            self.signal_buffer = auth.add(self.allocator, data, identity) catch |err| {
                                if (self.options.trace) std.debug.print("nethernet local identity: signing failed ({s})\n", .{@errorName(err)});
                                return err;
                            };
                            body = self.signal_buffer.?;
                            if (self.options.trace) std.debug.print("nethernet local identity: signed\n", .{});
                        }
                    }

                    if (self.options.trace and event != .candidate)
                        native.traceSdp("local signaled", body);

                    // Like vanilla, the answer timeout starts once the offer goes out.
                    if (event == .offer) self.started = std.Io.Clock.awake.now(self.io);

                    const kind = if (event == .offer)
                        Signal.offer
                    else if (event == .answer)
                        Signal.answer
                    else
                        Signal.candidate;

                    return .{
                        .signal = .{
                            .kind = kind,
                            .connection_id = self.id,
                            .network_id = self.remote_id,
                            .data = body,
                        },
                    };
                },

                .reliable_fragment, .unreliable_fragment => |fragment| {
                    const reliable = event == .reliable_fragment;
                    const index: usize = if (reliable) 0 else 1;

                    const reassembly_zone = trace.zone(@src(), "connection.reassemble");
                    defer reassembly_zone.end();
                    const message = try self.assemblies[index].push(
                        self.allocator,
                        self.io,
                        fragment,
                        self.options.maximum_message_size,
                    ) orelse continue;

                    self.received_messages +|= 1;
                    self.received_bytes +|= message.len;
                    if (self.options.trace and !self.first_payload_traced) {
                        self.first_payload_traced = true;
                        std.debug.print("nethernet WebRTC: first Bedrock payload channel={s}, bytes={d}\n", .{
                            if (reliable) "reliable" else "unreliable", message.len,
                        });
                    }

                    return .{
                        .message = .{
                            .reliability = if (reliable) .reliable else .unreliable,
                            .data = message,
                        },
                    };
                },
            }
        }
    }

    pub fn localAddress(self: *const Connection) Address {
        return .{
            .network_id = self.local_id,
            .connection_id = self.id,
        };
    }

    pub fn remoteAddress(self: *const Connection) Address {
        return .{
            .network_id = self.remote_id,
            .connection_id = self.id,
        };
    }

    pub fn waitDeadline(self: *Connection) std.Io.Timeout {
        var result: std.Io.Timeout = .none;
        if (!self.established) {
            const started = self.answered orelse self.started;
            const timeout_ms = if (self.answered != null)
                self.options.connection_timeout_ms
            else
                self.options.negotiation_timeout_ms;
            result = wake.earliest(wake.deadline(started, timeout_ms), self.peer.gatheringDeadline());
        }
        for (&self.assemblies) |*assembly| {
            if (assembly.started) |started| {
                result = wake.earliest(result, wake.deadline(started, self.options.reassembly_timeout_ms));
            }
        }
        return result;
    }

    pub const WaitToken = wake.Wakeup.Token;

    /// Take a token before polling and pass it to wait, so events that land in between are not missed.
    pub fn prepareWait(self: *Connection) WaitToken {
        return self.peer.wakeup.prepare();
    }

    pub fn wait(self: *Connection, token: WaitToken, negotiation: bool) !void {
        try self.io.checkCancel();
        if (self.idle_sequence != token and self.peer.hasPending(negotiation)) return;
        if (negotiation and self.ready()) return;
        const zone = trace.zone(@src(), "connection.wait");
        defer zone.end();
        try self.peer.wakeup.wait(self.io, token, self.waitDeadline());
    }

    pub fn receive(self: *Connection) !Message {
        while (true) {
            const token = self.prepareWait();
            if (try self.poll()) |event| {
                switch (event) {
                    .message => |message| return message,
                    .signal => |signal| {
                        if (!std.mem.eql(u8, signal.kind, Signal.candidate)) {
                            return error.UnexpectedSignal;
                        }
                    },
                }
            }

            try self.wait(token, false);
        }
    }

    pub fn send(
        self: *Connection,
        data: []const u8,
        reliability: framing.Reliability,
    ) !void {
        if (data.len > self.options.maximum_message_size) {
            return error.MessageTooLarge;
        }

        self.send_mutex.lockUncancelable(self.io);
        defer self.send_mutex.unlock(self.io);

        try self.peer.send(data, reliability, self.send_buffer);

        if (data.len != 0) self.sent_messages +|= 1;
        self.sent_bytes +|= data.len;
    }
};

fn assemblyAllocationScenario(allocator: std.mem.Allocator) !void {
    var assembly = Assembly{
        .decoder = framing.Reassembler.init(&.{}, .reliable),
    };
    defer assembly.clear(allocator);

    const frame = [_]u8{1} ++ @as([1024]u8, @splat(42));
    _ = try assembly.push(allocator, std.testing.io, &frame, 4096);

    const final = [_]u8{0} ++ @as([1024]u8, @splat(43));
    const message = (try assembly.push(allocator, std.testing.io, &final, 4096)).?;

    try std.testing.expectEqual(@as(usize, 2048), message.len);

    for (message[0..1024]) |byte| {
        try std.testing.expectEqual(@as(u8, 42), byte);
    }
}

test "reassembly growth and every allocation failure preserve ownership" {
    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        assemblyAllocationScenario,
        .{},
    );
}

test "reassembly across connections stays within the process budget" {
    const allocator = std.testing.allocator;
    const before = Connection.processStats().reassembly_bytes;
    Connection.setReassemblyBudget(before + 4096);
    defer Connection.setReassemblyBudget(default_reassembly_budget);

    var first: Assembly = .{ .decoder = framing.Reassembler.init(&.{}, .reliable) };
    defer first.clear(allocator);
    var second: Assembly = .{ .decoder = framing.Reassembler.init(&.{}, .reliable) };
    defer second.clear(allocator);

    const fragment = [_]u8{1} ++ @as([3000]u8, @splat(7));
    try std.testing.expectEqual(null, try first.push(allocator, std.testing.io, &fragment, 1 << 20));
    try std.testing.expectEqual(before + 3000, Connection.processStats().reassembly_bytes);
    const failures = Connection.processStats().reassembly_budget_failures;
    try std.testing.expectError(error.ReassemblyBudgetExceeded, second.push(allocator, std.testing.io, &fragment, 1 << 20));
    try std.testing.expectEqual(failures + 1, Connection.processStats().reassembly_budget_failures);

    // What a finished or dropped message held goes back to the budget.
    first.clear(allocator);
    try std.testing.expectEqual(before, Connection.processStats().reassembly_bytes);
    try std.testing.expectEqual(null, try second.push(allocator, std.testing.io, &fragment, 1 << 20));
}

test "an offer's identity is checked without a connection" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const sdp = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=ice-ufrag:a\r\na=ice-pwd:b\r\na=fingerprint:sha-256 AA\r\n";
    try std.testing.expectError(error.MalformedSignal, verifyRemoteIdentity(allocator, io, .{ .allow_anonymous = true }, .server, "v=0\r\n"));
    try std.testing.expectError(error.IdentityNotAllowed, verifyRemoteIdentity(allocator, io, .{}, .server, sdp));
    const anonymous = try verifyRemoteIdentity(allocator, io, .{ .allow_anonymous = true }, .server, sdp);
    try std.testing.expect(anonymous.key == null and !anonymous.issuer_verified);

    const connection = try Connection.create(allocator, io, .server, 1, "2", .{ .allow_anonymous = true });
    defer connection.destroy();
    try std.testing.expectError(error.UnexpectedSignal, connection.applyVerifiedOffer(
        .{ .kind = Signal.answer, .connection_id = 1, .network_id = "2", .data = sdp },
        anonymous,
    ));
}

test "remote identity verifiers are selected by connection role" {
    const Verifiers = struct {
        fn server(_: ?*anyopaque, _: []const u8) anyerror!?auth.Key {
            return null;
        }
        fn client(_: ?*anyopaque, _: []const u8) anyerror!?auth.Key {
            return null;
        }
    };

    const options: Options = .{
        .verify_server = .{ .verify = Verifiers.server },
        .verify_client = .{ .verify = Verifiers.client },
    };
    try std.testing.expect(verifierForRole(options, .client).?.verify == Verifiers.server);
    try std.testing.expect(verifierForRole(options, .server).?.verify == Verifiers.client);
    try std.testing.expect(verifierForRole(.{
        .verify_client = .{ .verify = Verifiers.client },
    }, .client) == null);

    try std.testing.expect(remoteIdentityRequired(options, .client));
    try std.testing.expect(remoteIdentityRequired(.{
        .verify_client = .{ .verify = Verifiers.client },
    }, .client));
    try std.testing.expect(remoteIdentityRequired(.{}, .client));
    try std.testing.expect(!remoteIdentityRequired(.{ .allow_anonymous = true }, .client));
    try std.testing.expect(remoteIdentityRequired(.{}, .server));
    try std.testing.expect(!remoteIdentityRequired(.{ .allow_anonymous = true }, .server));

    try std.testing.expect(remoteIdentityRequired(.{
        .allow_anonymous = true,
        .verify_client = .{ .verify = Verifiers.client },
    }, .server));
    try validateOptions(.{ .server_identity_domain = "" });
}

fn connectionCreationFailureScenario(allocator: std.mem.Allocator) !void {
    const connection = try Connection.create(
        allocator,
        std.testing.io,
        .server,
        1,
        "remote",
        .{ .local_network_id = "local", .allow_anonymous = true },
    );
    defer connection.destroy();

    try std.testing.expectEqualStrings("local", connection.localAddress().network_id);
}

test "connection setup allocation failures release native and Zig resources" {
    try std.testing.checkAllAllocationFailures(
        std.testing.allocator,
        connectionCreationFailureScenario,
        .{},
    );
}

test "negotiation timeout and repeated close fail pending sends" {
    const connection = try Connection.create(
        std.testing.allocator,
        std.testing.io,
        .client,
        1,
        "remote",
        .{ .negotiation_timeout_ms = 1 },
    );
    defer connection.destroy();

    try std.testing.expectError(error.NoAnswer, connection.receive());

    connection.close();
    connection.close();

    try std.testing.expectError(
        error.InvalidState,
        connection.send("hello", .reliable),
    );
}

test "incomplete reassembly expires and closes connection" {
    const connection = try Connection.create(
        std.testing.allocator,
        std.testing.io,
        .client,
        1,
        "remote",
        .{ .reassembly_timeout_ms = 1 },
    );
    defer connection.destroy();

    connection.established = true;
    _ = try connection.assemblies[0].push(
        std.testing.allocator,
        std.testing.io,
        &.{ 1, 42 },
        1024,
    );

    try std.testing.expectError(error.ReassemblyTimeout, connection.receive());
    try std.testing.expectEqual(@as(usize, 0), connection.assemblies[0].buffer.capacity);
    try std.testing.expectEqual(@as(usize, 0), connection.assemblies[0].decoder.storage.len);
    try std.testing.expect(connection.assemblies[0].started == null);
}

test "cancel and close unblock receive" {
    const io = std.testing.io;
    const connection = try Connection.create(std.testing.allocator, io, .client, 1, "remote", .{});
    defer connection.destroy();
    connection.established = true;
    var canceled = try io.concurrent(Connection.receive, .{connection});
    try std.testing.expectError(error.Canceled, canceled.cancel(io));
    var closed = try io.concurrent(Connection.receive, .{connection});
    connection.close();
    try std.testing.expectError(error.ConnectionClosed, closed.await(io));
}

test "graceful close from another thread unblocks receive" {
    const io = std.testing.io;
    for (0..50) |_| {
        const connection = try Connection.create(std.testing.allocator, io, .client, 1, "remote", .{});
        defer connection.destroy();
        connection.established = true;
        var receiving = try io.concurrent(Connection.receive, .{connection});
        const closed = connection.closeGracefully();
        try std.testing.expectError(error.ConnectionClosed, receiving.await(io));
        try closed;
    }
}

test "concurrent closes, cancellation and receive never share candidate cleanup" {
    const io = std.testing.io;
    const candidate: Signal = .{
        .kind = Signal.candidate,
        .connection_id = 1,
        .network_id = "remote",
        .data = "candidate:1 1 udp 2122260223 127.0.0.1 9999 typ host",
    };
    const Closer = struct {
        fn graceful(connection: *Connection) void {
            connection.closeGracefully() catch {};
        }
    };
    for (0..200) |round| {
        const connection = try Connection.create(std.testing.allocator, io, .client, 1, "remote", .{});
        defer connection.destroy();
        connection.established = true;
        for (0..4) |_| try connection.applySignal(candidate);

        var receiving = try io.concurrent(Connection.receive, .{connection});
        var closing = try io.concurrent(Connection.close, .{connection});
        var draining = try io.concurrent(Closer.graceful, .{connection});
        if (round % 2 == 0) {
            connection.close();
            try std.testing.expectError(error.ConnectionClosed, receiving.await(io));
        } else {
            _ = receiving.cancel(io) catch {};
            connection.close();
        }
        closing.await(io);
        draining.await(io);

        try std.testing.expectError(error.ConnectionClosed, connection.applySignal(candidate));
        try std.testing.expectEqual(@as(usize, 0), connection.pending_candidates.items.len);
    }
}

test "receive drains partial messages without waiting" {
    const io = std.testing.io;
    const connection = try Connection.create(std.testing.allocator, io, .client, 1, "remote", .{});
    defer connection.destroy();
    connection.established = true;
    try connection.peer.queue.push(3, &.{ 1, 'a' });
    try connection.peer.queue.push(3, &.{ 0, 'b' });
    const message = try connection.receive();
    try std.testing.expectEqualStrings("ab", message.data);
}

test "one poll assembles every fragment already queued" {
    const connection = try Connection.create(std.testing.allocator, std.testing.io, .client, 1, "remote", .{});
    defer connection.destroy();
    connection.established = true;
    try connection.peer.queue.push(3, &.{ 2, 'a' });
    try connection.peer.queue.push(3, &.{ 1, 'b' });
    try connection.peer.queue.push(3, &.{ 0, 'c' });
    const event = (try connection.poll()).?;
    try std.testing.expectEqualStrings("abc", event.message.data);
}

test "buffers follow message limit and negotiation scratch is released" {
    const connection = try Connection.create(
        std.testing.allocator,
        std.testing.io,
        .client,
        1,
        "remote",
        .{ .maximum_message_size = 1024 },
    );
    defer connection.destroy();

    try std.testing.expectEqual(@as(usize, 1025), connection.packet_scratch.len);
    try std.testing.expectEqual(@as(usize, 1025), connection.send_buffer.len);
    try std.testing.expect(connection.negotiation_scratch != null);

    connection.established = true;
    connection.peer.gathered = true;
    try std.testing.expect((try connection.poll()) == null);
    try std.testing.expect(connection.negotiation_scratch == null);
}

test "completed reassembly releases large buffers and reuses small ones" {
    const allocator = std.testing.allocator;
    const connection = try Connection.create(allocator, std.testing.io, .client, 1, "remote", .{});
    defer connection.destroy();
    connection.established = true;

    const frame = try allocator.alloc(u8, framing.maximum_segment_payload / 2 + 2);
    defer allocator.free(frame);
    @memset(frame[1..], 42);

    for ([_]usize{ 2, frame.len }) |size| {
        frame[0] = 1;
        try connection.peer.queue.push(3, frame[0..size]);
        frame[0] = 0;
        try connection.peer.queue.push(3, frame[0..size]);
        connection.peer.wakeup.signal(std.testing.io);
        const message = try connection.receive();
        try std.testing.expectEqual(2 * (size - 1), message.data.len);
        for (message.data) |byte| try std.testing.expectEqual(@as(u8, 42), byte);
        const capacity = connection.assemblies[0].buffer.capacity;
        try std.testing.expect(capacity >= message.data.len);
        const address = @intFromPtr(message.data.ptr);
        frame[0] = 1;
        try connection.peer.queue.push(3, frame[0..size]);
        frame[0] = 0;
        try connection.peer.queue.push(3, frame[0..size]);
        const reused = try connection.receive();
        try std.testing.expectEqual(address, @intFromPtr(reused.data.ptr));
        try std.testing.expect((try connection.poll()) == null);
        try std.testing.expectEqual(
            if (size == 2) capacity else @as(usize, 0),
            connection.assemblies[0].buffer.capacity,
        );
        try std.testing.expectEqual(@as(usize, 0), connection.assemblies[0].decoder.used);
        try std.testing.expect(connection.assemblies[0].started == null);
    }
}

test "invalid reassembly releases partial storage before destroy" {
    const connection = try Connection.create(std.testing.allocator, std.testing.io, .client, 1, "remote", .{});
    defer connection.destroy();
    connection.established = true;
    try connection.peer.queue.push(3, &.{ 255, 42 });
    try std.testing.expect((try connection.poll()) == null);
    try std.testing.expectEqual(@as(usize, 1024), connection.assemblies[0].buffer.capacity);
    try connection.peer.queue.push(3, &.{ 253, 43 });
    connection.peer.wakeup.signal(std.testing.io);
    try std.testing.expectError(error.FragmentOutOfSequence, connection.poll());
    try std.testing.expectEqual(@as(usize, 0), connection.assemblies[0].buffer.capacity);
    try std.testing.expectEqual(@as(usize, 0), connection.assemblies[0].decoder.storage.len);
    try std.testing.expectEqual(@as(usize, 0), connection.assemblies[0].decoder.used);
    try std.testing.expect(connection.assemblies[0].started == null);
    try std.testing.expectError(error.ConnectionClosed, connection.poll());
}

test "single-fragment assembly borrows poll storage without allocation" {
    var assembly = Assembly{
        .decoder = framing.Reassembler.init(&.{}, .reliable),
    };
    defer assembly.clear(std.testing.allocator);

    const fragment = [_]u8{ 0, 1, 2, 3 };
    const message = (try assembly.push(std.testing.allocator, std.testing.io, &fragment, 3)).?;
    try std.testing.expectEqual(@intFromPtr(fragment[1..].ptr), @intFromPtr(message.ptr));
    try std.testing.expectEqual(@as(usize, 0), assembly.buffer.capacity);

    try std.testing.expect(reserveReassembly(framing.maximum_segment_payload + 1));
    try assembly.buffer.ensureTotalCapacityPrecise(std.testing.allocator, framing.maximum_segment_payload + 1);
    assembly.decoder.storage = assembly.buffer.allocatedSlice();
    const next = (try assembly.push(std.testing.allocator, std.testing.io, &fragment, 3)).?;
    try std.testing.expectEqual(@intFromPtr(fragment[1..].ptr), @intFromPtr(next.ptr));
    try std.testing.expectEqual(@as(usize, 0), assembly.buffer.capacity);
    try std.testing.expectEqual(@as(usize, 0), assembly.decoder.storage.len);
}

test "connection and encoder maximum message limits agree" {
    var options: Options = .{ .maximum_message_size = framing.maximum_reliable_message_size };
    try validateOptions(options);
    try framing.validateMessageSize(
        framing.maximum_reliable_message_size,
        .reliable,
        options.maximum_message_size,
        framing.maximum_segment_payload,
    );

    options.maximum_message_size = framing.maximum_reliable_message_size + 1;
    try std.testing.expectError(error.InvalidConfiguration, validateOptions(options));
    try std.testing.expectError(
        error.MessageTooLarge,
        framing.validateMessageSize(
            framing.maximum_reliable_message_size + 1,
            .reliable,
            options.maximum_message_size,
            framing.maximum_segment_payload,
        ),
    );
}

test "candidates before an answer are bounded and released" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const candidate = "candidate:1 1 udp 2122260223 127.0.0.1 9999 typ host";

    const connection = try Connection.create(
        allocator,
        io,
        .client,
        7,
        "remote",
        .{ .maximum_remote_candidates = 40 },
    );
    defer connection.destroy();
    try connection.start();

    for (0..maximum_pending_candidates) |_| {
        try connection.applySignal(.{
            .kind = Signal.candidate,
            .connection_id = 7,
            .network_id = "remote",
            .data = candidate,
        });
    }
    try std.testing.expectEqual(maximum_pending_candidates, connection.pending_candidates.items.len);
    try std.testing.expectEqual(maximum_pending_candidates * candidate.len, connection.pending_candidate_bytes);
    try std.testing.expectError(error.TooManyRemoteCandidates, connection.applySignal(.{
        .kind = Signal.candidate,
        .connection_id = 7,
        .network_id = "remote",
        .data = candidate,
    }));
    try std.testing.expectEqual(@as(usize, 0), connection.pending_candidates.items.len);
    try std.testing.expectEqual(@as(usize, 0), connection.pending_candidate_bytes);
    try std.testing.expectEqual(native.State.closed, connection.state());

    const limited = try Connection.create(
        allocator,
        io,
        .client,
        8,
        "remote",
        .{ .maximum_remote_candidates = 40 },
    );
    defer limited.destroy();

    var large: [16384]u8 = @splat('x');
    const prefix = "candidate:1 1 udp 1 127.0.0.1 9 typ host ";
    @memcpy(large[0..prefix.len], prefix);
    for (0..maximum_pending_candidate_bytes / large.len) |_| {
        try limited.applySignal(.{
            .kind = Signal.candidate,
            .connection_id = 8,
            .network_id = "remote",
            .data = &large,
        });
    }
    try std.testing.expectError(error.TooManyRemoteCandidates, limited.applySignal(.{
        .kind = Signal.candidate,
        .connection_id = 8,
        .network_id = "remote",
        .data = &large,
    }));
    try std.testing.expectEqual(@as(usize, 0), limited.pending_candidates.items.len);
}

test "late signals cannot refill a terminal connection's candidate queue" {
    for ([_]native.State{ .failed, .closed }) |terminal| {
        const connection = try Connection.create(std.testing.allocator, std.testing.io, .client, 7, "remote", .{});
        defer connection.destroy();
        const candidate: Signal = .{
            .kind = Signal.candidate,
            .connection_id = 7,
            .network_id = "remote",
            .data = "candidate:1 1 udp 2122260223 127.0.0.1 9999 typ host",
        };
        try connection.applySignal(candidate);
        if (terminal == .closed) {
            connection.close();
        } else {
            connection.peer.mutex.lockUncancelable(connection.io);
            connection.peer.state = terminal;
            connection.peer.mutex.unlock(connection.io);
        }

        for ([_][]const u8{ Signal.candidate, Signal.answer, Signal.offer, Signal.failure }) |kind| {
            var late = candidate;
            late.kind = kind;
            try std.testing.expectError(error.ConnectionClosed, connection.applySignal(late));
            try std.testing.expectEqual(@as(usize, 0), connection.pending_candidates.items.len);
            try std.testing.expectEqual(@as(usize, 0), connection.pending_candidate_bytes);
            try std.testing.expectEqual(@as(usize, 1), connection.remoteIceCandidateCount());
            try std.testing.expectEqual(native.State.closed, connection.state());
        }
    }
}

test "candidate before answer replays after the remote description" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const options: Options = .{
        .allow_anonymous = true,
        .negotiation_timeout_ms = 5000,
        .connection_timeout_ms = 5000,
    };

    const client = try Connection.create(allocator, io, .client, 9, "server", options);
    defer client.destroy();
    const server = try Connection.create(allocator, io, .server, 9, "client", options);
    defer server.destroy();
    try client.start();

    var offer: ?[]u8 = null;
    defer if (offer) |value| allocator.free(value);
    while (offer == null) {
        const client_token = client.prepareWait();
        if (try client.pollNegotiation()) |event| switch (event) {
            .signal => |signal| if (std.mem.eql(u8, signal.kind, Signal.offer)) {
                offer = try allocator.dupe(u8, signal.data);
            },
            .message => return error.UnexpectedMessage,
        };
        if (offer == null) try client.wait(client_token, true);
    }
    try server.applySignal(.{
        .kind = Signal.offer,
        .connection_id = 9,
        .network_id = "client",
        .data = offer.?,
    });

    var answer: ?[]u8 = null;
    defer if (answer) |value| allocator.free(value);
    var candidate: ?[]u8 = null;
    defer if (candidate) |value| allocator.free(value);
    while (answer == null or candidate == null) {
        const server_token = server.prepareWait();
        if (try server.pollNegotiation()) |event| switch (event) {
            .signal => |signal| {
                if (std.mem.eql(u8, signal.kind, Signal.answer) and answer == null)
                    answer = try allocator.dupe(u8, signal.data);
                if (std.mem.eql(u8, signal.kind, Signal.candidate) and candidate == null)
                    candidate = try allocator.dupe(u8, signal.data);
            },
            .message => return error.UnexpectedMessage,
        };
        if (answer == null or candidate == null) try server.wait(server_token, true);
    }

    try client.applySignal(.{
        .kind = Signal.candidate,
        .connection_id = 9,
        .network_id = "server",
        .data = candidate.?,
    });
    try std.testing.expectEqual(@as(usize, 1), client.pending_candidates.items.len);
    try client.applySignal(.{
        .kind = Signal.answer,
        .connection_id = 9,
        .network_id = "server",
        .data = answer.?,
    });
    try std.testing.expect(client.remote_description_set);
    try std.testing.expectEqual(@as(usize, 0), client.pending_candidates.items.len);
    try std.testing.expectEqual(@as(usize, 0), client.pending_candidate_bytes);

    try client.applySignal(.{
        .kind = Signal.candidate,
        .connection_id = 9,
        .network_id = "server",
        .data = candidate.?,
    });
    try std.testing.expectEqual(@as(usize, 0), client.pending_candidates.items.len);
    try std.testing.expectEqual(@as(usize, 2), client.remoteIceCandidateCount());
}

test "remote ICE candidates accept exactly the configured limit" {
    try std.testing.expectEqual(@as(usize, 32), (Options{}).maximum_remote_candidates);

    var candidates: RemoteCandidates = .{};
    try candidates.addSdp(
        "v=0\r\na=candidate:first\r\na=candidate:second\r\n",
        2,
    );
    try std.testing.expectEqual(@as(usize, 2), candidates.count);
}

test "remote ICE candidates reject an over-limit bundled SDP" {
    var candidates: RemoteCandidates = .{};
    try std.testing.expectError(
        error.TooManyRemoteCandidates,
        candidates.addSdp(
            "v=0\n" ++
                "a=candidate:first\n" ++
                "a=candidate:second\n" ++
                "a=candidate:third\n",
            2,
        ),
    );
    try std.testing.expectEqual(@as(usize, 0), candidates.count);
}

test "remote ICE candidates reject over-limit trickle" {
    var candidates: RemoteCandidates = .{};
    try candidates.addTrickled(2);
    try candidates.addTrickled(2);
    try std.testing.expectError(
        error.TooManyRemoteCandidates,
        candidates.addTrickled(2),
    );
    try std.testing.expectEqual(@as(usize, 2), candidates.count);

    candidates.count = std.math.maxInt(usize);
    try std.testing.expectError(
        error.TooManyRemoteCandidates,
        candidates.addTrickled(std.math.maxInt(usize) - 1),
    );
}

test "bundled and trickled remote ICE candidates share one limit" {
    var candidates: RemoteCandidates = .{};
    try candidates.addSdp(
        "a=candidate:bundled-one\r\na=candidate:bundled-two\r\n",
        3,
    );
    try candidates.addTrickled(3);
    try std.testing.expectError(
        error.TooManyRemoteCandidates,
        candidates.addTrickled(3),
    );
    try std.testing.expectEqual(@as(usize, 3), candidates.count);
}

test "diagnostics total buffered bytes handles unavailable channels" {
    const diagnostics: Diagnostics = .{
        .ice_state = .new,
        .ice_gathering_state = .new,
        .reliable = .{
            .state = .open,
            .buffered_outgoing_bytes = 20,
        },
        .unreliable = .{
            .state = .unavailable,
            .buffered_outgoing_bytes = null,
        },
        .remote_ice_candidates = 3,
    };
    try std.testing.expectEqual(@as(usize, 20), diagnostics.bufferedOutgoingBytes());
}

test "applied descriptions reach the transport without an identity attribute" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const connection = try Connection.create(
        allocator,
        io,
        .server,
        7,
        "remote",
        .{ .allow_anonymous = true },
    );
    defer connection.destroy();

    const key = try jwt.Scheme.KeyPair.generateDeterministic(@splat(13));
    const token = try jwt.serverToken(
        allocator,
        key,
        std.Io.Clock.real.now(io).toSeconds(),
    );
    defer allocator.free(token);

    const source =
        "v=0\r\no=- 0 0 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n" ++
        "a=fingerprint:sha-256 00:11\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=max-message-size:262144\r\na=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\n";

    const signed = try auth.add(allocator, source, .{ .key = key, .token = token });
    defer allocator.free(signed);

    const Observer = struct {
        var seen: [4096]u8 = undefined;
        var length: usize = 0;

        fn record(sdp: []const u8) void {
            length = sdp.len;
            @memcpy(seen[0..sdp.len], sdp);
        }
    };
    Observer.length = 0;
    connection.peer.remote_description_test_hook = Observer.record;

    connection.applySignal(.{
        .kind = Signal.offer,
        .connection_id = 7,
        .network_id = "remote",
        .data = signed,
    }) catch {};

    const observed = Observer.seen[0..Observer.length];
    try std.testing.expect(std.mem.indexOf(u8, observed, "a=identity:") == null);
    try std.testing.expectEqualStrings(source, observed);
}

test "a transient disconnect neither closes nor stops the connection" {
    const connection = try Connection.create(
        std.testing.allocator,
        std.testing.io,
        .client,
        1,
        "remote",
        .{},
    );
    defer connection.destroy();

    connection.established = true;
    connection.peer.state = .connected;

    connection.peer.state = .disconnected;
    try connection.peer.queue.push(3, &.{ 0, 42 });

    const event = (try connection.poll()).?;
    try std.testing.expectEqualSlices(u8, &.{42}, event.message.data);
    try std.testing.expectEqual(native.State.disconnected, connection.state());

    connection.peer.state = .connected;
    try std.testing.expect((try connection.poll()) == null);
    try std.testing.expectEqual(native.State.connected, connection.state());

    connection.peer.state = .failed;
    connection.peer.wakeup.signal(std.testing.io);
    try std.testing.expectError(error.ConnectionClosed, connection.poll());
    try std.testing.expectEqual(native.State.closed, connection.state());
}

test "idle connections wake on new fragments and close" {
    const io = std.testing.io;
    const connection = try Connection.create(std.testing.allocator, io, .client, 1, "remote", .{});
    defer connection.destroy();
    connection.established = true;
    connection.peer.gathered = true;

    try std.testing.expect((try connection.poll()) == null);
    try std.testing.expect(connection.idle_sequence != null);
    try std.testing.expect((try connection.poll()) == null);

    try connection.peer.queue.push(3, &.{ 1, 'a' });
    connection.peer.wakeup.signal(io);
    try std.testing.expect((try connection.poll()) == null);
    try connection.peer.queue.push(3, &.{ 0, 'b' });
    connection.peer.wakeup.signal(io);
    try std.testing.expectEqualStrings("ab", (try connection.poll()).?.message.data);
    try std.testing.expect((try connection.poll()) == null);

    connection.close();
    try std.testing.expectError(error.ConnectionClosed, connection.poll());
}

fn signedOffer(
    allocator: std.mem.Allocator,
    io: std.Io,
    key: jwt.Scheme.KeyPair,
) ![:0]u8 {
    const token = try jwt.serverToken(
        allocator,
        key,
        std.Io.Clock.real.now(io).toSeconds(),
    );
    defer allocator.free(token);

    return auth.add(
        allocator,
        "v=0\r\na=fingerprint:sha-256 00:11\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\n" ++
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        .{ .key = key, .token = token },
    );
}

test "an application verifier cannot be bypassed by the remote identity" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const key = try jwt.Scheme.KeyPair.generateDeterministic(@splat(16));
    const offer = try signedOffer(allocator, io, key);
    defer allocator.free(offer);

    const unsigned = "v=0\r\na=fingerprint:sha-256 00:11\r\na=ice-ufrag:abcd\r\na=ice-pwd:0123456789abcdef012345\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";

    const Verifiers = struct {
        var accepted: jwt.Scheme.PublicKey = undefined;

        fn reject(_: ?*anyopaque, _: []const u8) anyerror!?auth.Key {
            return null;
        }
        fn fail(_: ?*anyopaque, _: []const u8) anyerror!?auth.Key {
            return error.IdentityRefused;
        }
        fn substitute(_: ?*anyopaque, _: []const u8) anyerror!?auth.Key {
            const other = try jwt.Scheme.KeyPair.generateDeterministic(@splat(17));
            return other.public_key;
        }
        fn accept(_: ?*anyopaque, _: []const u8) anyerror!?auth.Key {
            return accepted;
        }
    };
    Verifiers.accepted = key.public_key;

    const Case = struct {
        verify: *const fn (?*anyopaque, []const u8) anyerror!?auth.Key,
        data: []const u8,
    };

    for ([_]Case{
        .{ .verify = Verifiers.reject, .data = offer },
        .{ .verify = Verifiers.fail, .data = offer },
        .{ .verify = Verifiers.substitute, .data = offer },
        .{ .verify = Verifiers.accept, .data = unsigned },
    }) |case| {
        const connection = try Connection.create(allocator, io, .server, 7, "remote", .{
            .allow_anonymous = true,
            .verify_client = .{ .verify = case.verify },
        });
        defer connection.destroy();

        if (connection.applySignal(.{
            .kind = Signal.offer,
            .connection_id = 7,
            .network_id = "remote",
            .data = case.data,
        })) |_| {
            return error.VerifierBypassed;
        } else |_| {}

        try std.testing.expect(connection.public_key == null);
        try std.testing.expect(!connection.identity_issuer_verified);
    }

    const connection = try Connection.create(allocator, io, .server, 7, "remote", .{
        .verify_client = .{ .verify = Verifiers.accept },
    });
    defer connection.destroy();

    connection.peer.remote_description_test_hook = struct {
        fn ignore(_: []const u8) void {}
    }.ignore;

    connection.applySignal(.{
        .kind = Signal.offer,
        .connection_id = 7,
        .network_id = "remote",
        .data = offer,
    }) catch {};

    try std.testing.expect(connection.public_key != null);
    try std.testing.expect(connection.identity_issuer_verified);
}

test "proof of possession alone is not issuer verification" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    const key = try jwt.Scheme.KeyPair.generateDeterministic(@splat(18));
    const offer = try signedOffer(allocator, io, key);
    defer allocator.free(offer);

    const connection = try Connection.create(allocator, io, .server, 7, "remote", .{
        .allow_anonymous = true,
    });
    defer connection.destroy();

    connection.applySignal(.{
        .kind = Signal.offer,
        .connection_id = 7,
        .network_id = "remote",
        .data = offer,
    }) catch {};

    try std.testing.expect(connection.public_key != null);
    try std.testing.expect(!connection.identity_issuer_verified);
}

test "network IDs are opaque but bounded" {
    for ([_][]const u8{
        "1",
        "18446744073709551615",
        "18446744073709551616",
        "a3f0-9c11",
        "{1}",
        "..a",
        ".",
        "..",
        "a/b?c#d% e",
        "\xff\xfe",
        &@as([maximum_network_id_length]u8, @splat('a')),
    }) |id| try std.testing.expect(validNetworkId(id));

    for ([_][]const u8{
        "",
        "tab\there",
        &.{ '1', 0 },
        &@as([maximum_network_id_length + 1]u8, @splat('a')),
    }) |id| try std.testing.expect(!validNetworkId(id));
}

test "stored options never outlive a caller's local network ID buffer" {
    var scratch: [20]u8 = undefined;
    const id = try std.fmt.bufPrint(&scratch, "{d}", .{12345});

    const connection = try Connection.create(
        std.testing.allocator,
        std.testing.io,
        .client,
        1,
        "remote",
        .{ .local_network_id = id },
    );
    defer connection.destroy();

    @memset(&scratch, 0);
    try std.testing.expectEqualStrings("12345", connection.options.local_network_id);
    try std.testing.expectEqualStrings("12345", connection.localAddress().network_id);
}

test "stored options never outlive a caller's identity token" {
    var token = "header.payload.signature".*;
    const connection = try Connection.create(
        std.testing.allocator,
        std.testing.io,
        .server,
        1,
        "remote",
        .{
            .allow_anonymous = true,
            .identity = .{ .key = jwt.Scheme.KeyPair.generate(std.testing.io), .token = &token },
        },
    );
    defer connection.destroy();

    @memset(&token, 0);
    try std.testing.expectEqualStrings("header.payload.signature", connection.options.identity.?.token);
}
