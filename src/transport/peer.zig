const std = @import("std");
const builtin = @import("builtin");

const Queue = @import("../internal/queue.zig").Queue;
const trace = @import("../internal/trace.zig");
const wake = @import("../internal/wakeup.zig");
const Wakeup = wake.Wakeup;
const framing = @import("framing.zig");

const c = @import("rtc");

pub const maximum_signal_size = 1024 * 1024;
const maximum_sctp_message = framing.maximum_segment_payload + 1;

/// Skips the safe-build 0xAA fill so large buffers only become resident as they are used.
pub fn allocLazy(allocator: std.mem.Allocator, len: usize) error{OutOfMemory}![]u8 {
    std.debug.assert(len != 0);
    const ptr = allocator.rawAlloc(len, .@"1", @returnAddress()) orelse return error.OutOfMemory;
    return ptr[0..len];
}

pub fn freeLazy(allocator: std.mem.Allocator, buffer: []u8) void {
    allocator.rawFree(buffer, .@"1", @returnAddress());
}

fn sdpTraceLineKind(line: []const u8) enum { identity, ice_password, plain } {
    if (std.mem.startsWith(u8, line, "a=identity:")) return .identity;
    if (std.mem.startsWith(u8, line, "a=ice-pwd:")) return .ice_password;
    return .plain;
}

pub fn traceSdp(stage: []const u8, sdp: []const u8) void {
    std.debug.print("nethernet SDP {s}: {d} bytes\n", .{ stage, sdp.len });
    var lines = std.mem.splitScalar(u8, sdp, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trimEnd(u8, raw_line, "\r");
        switch (sdpTraceLineKind(line)) {
            .identity => std.debug.print("nethernet SDP {s}: a=identity:<redacted> ({d} bytes)\n", .{ stage, line.len }),
            .ice_password => std.debug.print("nethernet SDP {s}: a=ice-pwd:<redacted> ({d} bytes)\n", .{ stage, line.len }),
            .plain => if (line.len != 0) std.debug.print("nethernet SDP {s}: {s}\n", .{ stage, line }),
        }
    }
}

test "SDP tracing redacts authentication values" {
    try std.testing.expectEqual(.identity, sdpTraceLineKind("a=identity:secret"));
    try std.testing.expectEqual(.ice_password, sdpTraceLineKind("a=ice-pwd:secret"));
    try std.testing.expectEqual(.plain, sdpTraceLineKind("a=candidate:example"));
}

fn nativeTransportStage(message: []const u8) ?[]const u8 {
    for ([_][]const u8{
        "Initializing DTLS transport (MbedTLS)",
        "Initializing DTLS transport (OpenSSL)",
        "Starting DTLS transport",
        "DTLS handshake finished",
        "DTLS handshake failed",
        "DTLS closed",
        "SCTP connecting",
        "SCTP connected",
        "SCTP disconnected",
        "SCTP connection failed",
    }) |stage| {
        if (std.mem.indexOf(u8, message, stage) != null) return stage;
    }
    return null;
}

fn onNativeLog(_: c.rtcLogLevel, message: [*c]const u8) callconv(.c) void {
    const stage = nativeTransportStage(std.mem.span(message)) orelse return;
    std.debug.print("nethernet WebRTC: {s}\n", .{stage});
}

test "native transport tracing emits milestones without log contents" {
    try std.testing.expectEqualStrings("DTLS handshake failed", nativeTransportStage("handshake: DTLS handshake failed, secret=hidden").?);
    try std.testing.expect(nativeTransportStage("Setting remote description: a=ice-pwd:secret") == null);
    try std.testing.expect(nativeTransportStage("Setting remote description: a=identity:secret") == null);
}

fn uppercaseLocalFingerprintDigests(sdp: []u8) void {
    var start: usize = 0;
    while (start < sdp.len) {
        const end = std.mem.indexOfScalarPos(u8, sdp, start, '\n') orelse sdp.len;
        if (std.mem.startsWith(u8, sdp[start..end], "a=fingerprint:")) {
            const value_start = start + "a=fingerprint:".len;
            if (std.mem.indexOfScalar(u8, sdp[value_start..end], ' ')) |space| {
                var pos = value_start + space + 1;
                while (pos < end) : (pos += 1) {
                    const byte = sdp[pos];
                    if (byte >= 'a' and byte <= 'f') {
                        sdp[pos] = byte - ('a' - 'A');
                    } else if (!((byte >= '0' and byte <= '9') or
                        (byte >= 'A' and byte <= 'F') or byte == ':'))
                    {
                        break;
                    }
                }
            }
        }
        start = end + 1;
    }
}

fn hasUsableLocalCandidate(sdp: []const u8) bool {
    var lines = std.mem.tokenizeAny(u8, sdp, "\r\n");
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "a=candidate:")) continue;
        var fields = std.mem.tokenizeAny(u8, line, " \t");
        _ = fields.next() orelse continue;
        const component = std.fmt.parseInt(u16, fields.next() orelse continue, 10) catch continue;
        if (component != 1 or
            !std.ascii.eqlIgnoreCase(fields.next() orelse continue, "udp")) continue;
        _ = std.fmt.parseInt(u32, fields.next() orelse continue, 10) catch continue;
        const address = fields.next() orelse continue;
        const port = std.fmt.parseInt(u16, fields.next() orelse continue, 10) catch continue;
        if (port == 0 or !std.mem.eql(u8, fields.next() orelse continue, "typ")) continue;
        const kind = fields.next() orelse continue;
        if (!std.mem.eql(u8, kind, "host") and
            !std.mem.eql(u8, kind, "srflx") and
            !std.mem.eql(u8, kind, "prflx") and
            !std.mem.eql(u8, kind, "relay")) continue;
        if (std.mem.eql(u8, address, "0.0.0.0") or
            std.mem.eql(u8, address, "::")) continue;
        if (std.Io.net.IpAddress.parseIp4(address, port)) |_| return true else |_| {}
        if (std.Io.net.IpAddress.parseIp6(address, port)) |_| return true else |_| {}
    }
    return false;
}

pub const CallbackStats = struct {
    dropped_unreliable_packets: u64,
    receive_pauses: u64,
    spilled_messages: u64,
    /// Reliable messages a full spill turned away, after which the connection fails behind what it kept.
    spill_overflows: u64,
    queue_high_water_bytes: usize,
    queue_high_water_entries: usize,
};

/// Totals across every peer in the process, for hosts that watch pressure without walking connections.
pub const ProcessStats = struct {
    /// Peers created and not yet destroyed, each holding native ICE, DTLS and SCTP state.
    live_peers: usize,
    dropped_unreliable_packets: u64,
    receive_pauses: u64,
    spill_overflows: u64,
};

var live_peers: std.atomic.Value(usize) = .init(0);
var dropped_unreliable_total: std.atomic.Value(u64) = .init(0);
var receive_pauses_total: std.atomic.Value(u64) = .init(0);
var spill_overflows_total: std.atomic.Value(u64) = .init(0);

pub const State = enum(u8) {
    new,
    connecting,
    connected,
    disconnected,
    failed,
    closed,
};

pub const IceState = enum(u8) {
    new,
    checking,
    connected,
    completed,
    failed,
    disconnected,
    closed,
};

pub const GatheringState = enum(u8) {
    new,
    in_progress,
    complete,
};

pub const ChannelState = enum(u8) {
    unavailable,
    connecting,
    open,
    closed,
};

pub const ChannelDiagnostics = struct {
    state: ChannelState,
    buffered_outgoing_bytes: ?usize,
};

pub const Diagnostics = struct {
    ice_state: IceState,
    gathering_state: GatheringState,
    reliable: ChannelDiagnostics,
    unreliable: ChannelDiagnostics,

    pub fn bufferedOutgoingBytes(self: Diagnostics) usize {
        return (self.reliable.buffered_outgoing_bytes orelse 0) +|
            (self.unreliable.buffered_outgoing_bytes orelse 0);
    }
};

pub const SelectedIceAddresses = struct {
    local: []const u8,
    remote: []const u8,
};

pub const Event = union(enum) {
    offer: []const u8,
    answer: []const u8,
    candidate: []const u8,
    reliable_fragment: []const u8,
    unreliable_fragment: []const u8,
};

pub const Options = struct {
    trace: bool = false,
    queue_bytes: usize = maximum_signal_size,
    queue_entries: usize = 512,
    maximum_buffered_send: usize = framing.default_maximum_message_size + framing.maximum_segments,
    // The buffered-amount-low callback fires once the send buffer drains to this
    buffered_amount_low_threshold: usize = 0,
    maximum_message_size: usize = framing.default_maximum_message_size,
    ice_servers: []const [*:0]const u8 = &.{},
    bind_address: ?[:0]const u8 = null,
    port_range_begin: u16 = 0,
    port_range_end: u16 = 0,
    enable_ice_udp_mux: bool = false,
    disable_trickle: bool = false,
    /// A full-ICE answer goes out with what was gathered by then, once usable. An unanswered STUN server keeps
    /// gathering open for over 20 seconds, longer than a vanilla client waits for the answer. Offers still wait,
    /// so a slow relay allocation isn't left out.
    gathering_timeout_ms: u32 = 3000,
    drop_unreliable_on_pressure: bool = true,
    unreliable_reserve_bytes: usize = framing.maximum_segment_payload + 1,
    unreliable_reserve_entries: usize = 1,
    spill_bytes: usize = 1024 * 1024,
    /// SCTP accounts for small messages with overhead, so a paused 1 MiB receive window holds a few thousand.
    spill_entries: usize = 4096,
};

/// Runs on native threads with the peer locked, so keep it short and never call into the peer from it.
pub const Callback = struct {
    context: *anyopaque,
    call: *const fn (*anyopaque) void,
};

pub const Peer = struct {
    pub fn enableNativeTrace() void {
        c.rtcInitLogger(c.RTC_LOG_DEBUG, onNativeLog);
    }

    /// Sets libdatachannel's worker count, by default the CPU count up to four.
    /// It is read when libdatachannel starts, so call it before creating peers.
    pub fn setNativeThreadPoolSize(count: u32) !void {
        if (count == 0) return error.InvalidConfiguration;
        try check(c.rtcSetThreadPoolSize(count));
        native_pool_configured.store(true, .release);
    }

    pub const SctpTimers = struct {
        minimum_retransmit_timeout_ms: u31 = 0,
        initial_retransmit_timeout_ms: u31 = 0,
        /// Negative sends every acknowledgement at once.
        delayed_ack_ms: i32 = 0,
    };

    pub fn processStats() ProcessStats {
        return .{
            .live_peers = live_peers.load(.monotonic),
            .dropped_unreliable_packets = dropped_unreliable_total.load(.monotonic),
            .receive_pauses = receive_pauses_total.load(.monotonic),
            .spill_overflows = spill_overflows_total.load(.monotonic),
        };
    }

    /// Zero keeps libdatachannel's default. Applies process wide to peers created afterwards.
    pub fn setSctpTimers(timers: SctpTimers) !void {
        var settings = std.mem.zeroes(c.rtcSctpSettings);
        settings.congestionControlModule = -1;
        settings.minRetransmitTimeoutMs = timers.minimum_retransmit_timeout_ms;
        settings.initialRetransmitTimeoutMs = timers.initial_retransmit_timeout_ms;
        settings.delayedSackTimeMs = timers.delayed_ack_ms;
        try check(c.rtcSetSctpSettings(&settings));
    }

    var native_pool_configured: std.atomic.Value(bool) = .init(false);

    fn configureNativePool() void {
        if (native_pool_configured.swap(true, .acq_rel)) return;
        const count = @min(std.Thread.getCpuCount() catch 4, 4);
        _ = c.rtcSetThreadPoolSize(@intCast(count));
    }

    allocator: std.mem.Allocator,
    io: std.Io,

    id: c_int = -1,
    channels: [2]c_int = .{ -1, -1 },
    mutex: std.Io.Mutex = .init,
    native_condition: std.Io.Condition = .init,
    active_native_queries: usize = 0,
    native_delete_complete: bool = false,
    queue_pop_test_hook: if (builtin.is_test) ?*const fn (*Peer) void else void =
        if (builtin.is_test) null else {},
    remote_description_test_hook: if (builtin.is_test) ?*const fn ([]const u8) void else void =
        if (builtin.is_test) null else {},

    wakeup: Wakeup = .{},
    subscriber: ?*Wakeup = null,
    callback: ?Callback = null,
    idle_sequence: ?Wakeup.Token = null,

    state: State = .new,
    stopping: bool = false,
    drain_queued_on_close: bool = false,
    send_stopped: bool = false,
    gathered: bool = false,
    channels_open: bool = false,
    ice_state: IceState = .new,
    ice_connected: bool = false,
    ice_unreachable: bool = false,
    gathering_state: GatheringState = .new,
    description_sent: bool = false,
    description_kind: enum { offer, answer } = .offer,
    /// Set while a full-ICE answer waits on gathering, see `Options.gathering_timeout_ms`.
    gathering_deadline: ?std.Io.Timestamp = null,

    options: Options,
    queue: Queue,
    spill: ?Queue = null,
    queued_signals: usize = 0,
    dropped_unreliable_packets: u64 = 0,
    receive_paused: bool = false,
    receive_pauses: u64 = 0,
    spilled_messages: u64 = 0,
    spill_overflows: u64 = 0,
    active_sends: usize = 0,
    /// At least what each channel's native send queue holds. Only `send` touches it, and callers serialize sends.
    buffered_bound: [2]usize = .{ 0, 0 },
    segment_payload: std.atomic.Value(usize) = .init(0),
    /// Awake-clock nanoseconds when the last send finished, zero before any.
    last_send: std.atomic.Value(i64) = .init(0),

    pub fn create(allocator: std.mem.Allocator, io: std.Io, options: Options) !*Peer {
        if (options.queue_bytes < framing.maximum_segment_payload + 1 or
            options.queue_entries < 2 or
            options.maximum_buffered_send == 0 or
            options.ice_servers.len > 64 or
            (options.port_range_begin == 0) != (options.port_range_end == 0) or
            options.port_range_begin > options.port_range_end or
            (options.bind_address != null and options.bind_address.?.len == 0) or
            (options.drop_unreliable_on_pressure and
                (options.unreliable_reserve_bytes > options.queue_bytes or
                    options.unreliable_reserve_entries >= options.queue_entries)))
        {
            return error.InvalidConfiguration;
        }

        const self = try allocator.create(Peer);
        errdefer allocator.destroy(self);

        const queue_bytes = try allocLazy(allocator, options.queue_bytes);
        errdefer freeLazy(allocator, queue_bytes);

        const queue_entries = try allocator.alloc(
            Queue.Entry,
            options.queue_entries,
        );
        errdefer allocator.free(queue_entries);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .options = options,
            .queue = try Queue.init(queue_bytes, queue_entries),
        };

        var config = std.mem.zeroes(c.rtcConfiguration);
        config.disableAutoNegotiation = true;
        config.maxMessageSize = maximum_sctp_message;
        config.mtu = 1200;
        config.iceServers = @ptrCast(@constCast(options.ice_servers.ptr));
        config.iceServersCount = @intCast(options.ice_servers.len);
        config.portRangeBegin = options.port_range_begin;
        config.portRangeEnd = options.port_range_end;
        config.enableIceUdpMux = options.enable_ice_udp_mux;
        if (options.bind_address) |address| config.bindAddress = address.ptr;
        if (options.trace) {
            std.debug.print("nethernet WebRTC: config mtu={d}, maxMessageSize={d}, iceTcp={any}, udpMux={any}, autoNegotiation={any}\n", .{
                config.mtu,             config.maxMessageSize,          config.enableIceTcp,
                config.enableIceUdpMux, !config.disableAutoNegotiation,
            });
        }

        configureNativePool();
        self.id = c.rtcCreatePeerConnection(&config);
        if (self.id < 0) return error.WebRtcFailure;
        errdefer _ = c.rtcDeletePeerConnection(self.id);

        c.rtcSetUserPointer(self.id, self);

        try check(c.rtcSetStateChangeCallback(self.id, onState));
        try check(c.rtcSetIceStateChangeCallback(self.id, onIceState));
        try check(c.rtcSetGatheringStateChangeCallback(self.id, onGathered));
        try check(c.rtcSetLocalDescriptionCallback(self.id, onDescription));
        try check(c.rtcSetLocalCandidateCallback(self.id, onCandidate));
        try check(c.rtcSetDataChannelCallback(self.id, onChannel));

        _ = live_peers.fetchAdd(1, .monotonic);
        return self;
    }

    pub fn close(self: *Peer) void {
        const zone = trace.zone(@src(), "peer.close");
        defer zone.end();
        self.mutex.lockUncancelable(self.io);

        if (self.stopping) {
            while (!self.native_delete_complete)
                self.native_condition.waitUncancelable(self.io, &self.mutex);
            self.mutex.unlock(self.io);
            return;
        }

        self.stopping = true;
        self.send_stopped = true;
        self.state = .closed;
        self.drain_queued_on_close = false;
        self.notify();
        while (self.active_native_queries != 0)
            self.native_condition.waitUncancelable(self.io, &self.mutex);
        const id = self.id;
        const channels = self.channels;
        self.id = -1;
        self.channels = .{ -1, -1 };
        self.mutex.unlock(self.io);

        const delete_zone = trace.zone(@src(), "rtcDeletePeerConnection");
        if (id >= 0) {
            // Deleting only starts an async stop, but clearing a callback waits for a running call.
            _ = c.rtcSetStateChangeCallback(id, null);
            _ = c.rtcSetIceStateChangeCallback(id, null);
            _ = c.rtcSetGatheringStateChangeCallback(id, null);
            _ = c.rtcSetLocalDescriptionCallback(id, null);
            _ = c.rtcSetLocalCandidateCallback(id, null);
            _ = c.rtcSetDataChannelCallback(id, null);
        }
        // Channels go first so the async peer close cannot race their deletion. A channel the native side
        // already closed skips the callback reset on delete, so clear them here to wait out a running one.
        for (channels) |channel| {
            if (channel < 0) continue;
            _ = c.rtcSetOpenCallback(channel, null);
            _ = c.rtcSetMessageCallback(channel, null);
            _ = c.rtcSetClosedCallback(channel, null);
            _ = c.rtcSetErrorCallback(channel, null);
            _ = c.rtcSetBufferedAmountLowCallback(channel, null);
            _ = c.rtcDeleteDataChannel(channel);
        }
        if (id >= 0) _ = c.rtcDeletePeerConnection(id);
        delete_zone.end();

        self.mutex.lockUncancelable(self.io);
        self.native_delete_complete = true;
        self.native_condition.broadcast(self.io);
        self.mutex.unlock(self.io);
    }

    pub fn closeGracefully(self: *Peer, timeout_ms: u32) !void {
        if (timeout_ms == 0) return error.InvalidConfiguration;
        return gracefulDrain(Peer, self, self.io, timeout_ms);
    }

    /// Also waits out a send already under way, so a drain sees what it sent.
    fn stopSends(self: *Peer) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.send_stopped = true;
        self.notify();
        while (self.active_sends != 0) self.native_condition.waitUncancelable(self.io, &self.mutex);
    }

    fn lastSend(self: *Peer) ?std.Io.Timestamp {
        const nanoseconds = self.last_send.load(.acquire);
        return if (nanoseconds == 0) null else .{ .nanoseconds = nanoseconds };
    }

    fn drainStatus(self: *Peer) enum { open, closed, failed } {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.state == .closed) return .closed;
        if (self.state == .failed) return .failed;
        return .open;
    }

    pub fn bufferedAmount(self: *Peer) !usize {
        const handles = self.acquireNativeHandles() orelse
            return error.ConnectionClosed;
        defer self.releaseNativeHandles();

        var total: usize = 0;
        for (handles.channels) |channel| {
            if (channel < 0) continue;
            const amount = c.rtcGetBufferedAmount(channel);
            try check(amount);
            total +|= @intCast(amount);
        }
        return total;
    }

    /// What SCTP still holds until the far end acknowledges it, which the close would otherwise drop.
    pub fn unackedAmount(self: *Peer) usize {
        const handles = self.acquireNativeHandles() orelse return 0;
        defer self.releaseNativeHandles();
        return @intCast(@max(c.rtcGetSctpUnackedAmount(handles.id), 0));
    }

    /// Starts libdatachannel's own close. Its teardown aborts SCTP, so anything not yet acknowledged
    /// is lost; wait for `unackedAmount` to reach zero first. Never blocks; the state change is notified.
    pub fn shutdown(self: *Peer) void {
        const handles = self.acquireNativeHandles() orelse return;
        defer self.releaseNativeHandles();
        _ = c.rtcClosePeerConnection(handles.id);
    }

    pub fn destroy(self: *Peer) void {
        self.close();

        _ = live_peers.fetchSub(1, .monotonic);
        const allocator = self.allocator;
        freeLazy(allocator, self.queue.bytes);
        allocator.free(self.queue.entries);
        if (self.spill) |spill| {
            freeLazy(allocator, spill.bytes);
            allocator.free(spill.entries);
        }
        allocator.destroy(self);
    }

    pub fn subscribe(self: *Peer, wakeup: ?*Wakeup) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.subscriber = wakeup;
        self.notify();
    }

    /// Calls back once right away. Once this returns with null, no call is running or will start.
    pub fn setCallback(self: *Peer, callback: ?Callback) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.callback = callback;
        self.notify();
    }

    fn notify(self: *Peer) void {
        const zone = trace.zone(@src(), "peer.notify");
        defer zone.end();
        self.wakeup.signal(self.io);
        if (self.subscriber) |wakeup| wakeup.signal(self.io);
        if (self.callback) |callback| callback.call(callback.context);
    }

    pub fn hasPending(self: *Peer, signals_only: bool) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return if (signals_only) self.queued_signals != 0 else self.pendingLocked() != 0;
    }

    fn pendingLocked(self: *const Peer) usize {
        return self.queue.count + if (self.spill) |spill| spill.count else 0;
    }

    pub fn needsNegotiationBuffer(self: *Peer) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (!self.gathered) return true;
        if (self.options.disable_trickle and !self.description_sent) return true;
        return self.queued_signals != 0;
    }

    pub fn callbackStats(self: *Peer) CallbackStats {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return .{
            .dropped_unreliable_packets = self.dropped_unreliable_packets,
            .receive_pauses = self.receive_pauses,
            .spilled_messages = self.spilled_messages,
            .spill_overflows = self.spill_overflows,
            .queue_high_water_bytes = self.queue.high_water_bytes,
            .queue_high_water_entries = self.queue.high_water_entries,
        };
    }

    pub fn diagnostics(self: *Peer) Diagnostics {
        self.mutex.lockUncancelable(self.io);
        const ice_state = self.ice_state;
        const gathering_state = self.gathering_state;
        self.mutex.unlock(self.io);

        const handles = self.acquireNativeHandles() orelse return .{
            .ice_state = ice_state,
            .gathering_state = gathering_state,
            .reliable = channelDiagnostics(-1),
            .unreliable = channelDiagnostics(-1),
        };
        defer self.releaseNativeHandles();

        return .{
            .ice_state = ice_state,
            .gathering_state = gathering_state,
            .reliable = channelDiagnostics(handles.channels[0]),
            .unreliable = channelDiagnostics(handles.channels[1]),
        };
    }

    const NativeHandles = struct {
        id: c_int,
        channels: [2]c_int,
        open: bool = false,
    };

    fn acquireNativeHandles(self: *Peer) ?NativeHandles {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.id < 0) return null;
        self.active_native_queries += 1;
        return .{ .id = self.id, .channels = self.channels };
    }

    fn acquireReadyChannels(self: *Peer) ?NativeHandles {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.acquireReadyChannelsLocked();
    }

    fn acquireSend(self: *Peer) ?NativeHandles {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const handles = self.acquireReadyChannelsLocked() orelse return null;
        self.active_sends += 1;
        return handles;
    }

    fn releaseSend(self: *Peer) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.active_sends -= 1;
        self.active_native_queries -= 1;
        if (self.active_sends == 0 or self.active_native_queries == 0) self.native_condition.broadcast(self.io);
    }

    fn acquireReadyChannelsLocked(self: *Peer) ?NativeHandles {
        if (self.stopping or self.send_stopped or
            self.state != .connected or self.id < 0)
        {
            return null;
        }

        self.active_native_queries += 1;
        return .{ .id = self.id, .channels = self.channels, .open = self.channels_open };
    }

    // Channel state sits behind libdatachannel's global lock, so it is only queried until both open.
    fn channelsOpen(self: *Peer, handles: NativeHandles) bool {
        if (handles.open) return true;
        if (handles.channels[0] < 0 or handles.channels[1] < 0 or
            !c.rtcIsOpen(handles.channels[0]) or !c.rtcIsOpen(handles.channels[1])) return false;
        self.mutex.lockUncancelable(self.io);
        self.channels_open = true;
        self.mutex.unlock(self.io);
        return true;
    }

    fn negotiatedSegmentPayload(self: *Peer, id: c_int) !usize {
        const cached = self.segment_payload.load(.acquire);
        if (cached != 0) return cached;

        const negotiated = c.rtcGetRemoteMaxMessageSize(id);
        try check(negotiated);
        if (negotiated <= 1) return error.InvalidState;

        const segment = @min(
            @as(usize, @intCast(negotiated)),
            framing.maximum_segment_payload + 1,
        ) - 1;

        self.segment_payload.store(segment, .release);
        return segment;
    }

    fn releaseNativeHandles(self: *Peer) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        std.debug.assert(self.active_native_queries != 0);
        self.active_native_queries -= 1;
        if (self.active_native_queries == 0) self.native_condition.broadcast(self.io);
    }

    fn channelDiagnostics(channel: c_int) ChannelDiagnostics {
        if (channel < 0) return .{
            .state = .unavailable,
            .buffered_outgoing_bytes = null,
        };

        const buffered = c.rtcGetBufferedAmount(channel);
        return .{
            .state = if (c.rtcIsOpen(channel))
                .open
            else if (c.rtcIsClosed(channel))
                .closed
            else
                .connecting,
            .buffered_outgoing_bytes = if (buffered < 0)
                null
            else
                @intCast(buffered),
        };
    }

    pub fn selectedIceAddresses(
        self: *Peer,
        local_buffer: []u8,
        remote_buffer: []u8,
    ) !?SelectedIceAddresses {
        if (local_buffer.len == 0 or remote_buffer.len == 0 or
            local_buffer.len > std.math.maxInt(c_int) or
            remote_buffer.len > std.math.maxInt(c_int))
        {
            return error.InvalidConfiguration;
        }

        const handles = self.acquireNativeHandles() orelse return null;
        defer self.releaseNativeHandles();

        const local_length = c.rtcGetLocalAddress(
            handles.id,
            local_buffer.ptr,
            @intCast(local_buffer.len),
        );
        if (local_length == c.RTC_ERR_NOT_AVAIL) return null;
        if (local_length == c.RTC_ERR_TOO_SMALL) return error.NoSpaceLeft;
        try check(local_length);

        const remote_length = c.rtcGetRemoteAddress(
            handles.id,
            remote_buffer.ptr,
            @intCast(remote_buffer.len),
        );
        if (remote_length == c.RTC_ERR_NOT_AVAIL) return null;
        if (remote_length == c.RTC_ERR_TOO_SMALL) return error.NoSpaceLeft;
        try check(remote_length);

        if (local_length < 1 or remote_length < 1 or
            local_length > local_buffer.len or
            remote_length > remote_buffer.len)
        {
            return error.WebRtcFailure;
        }

        return .{
            .local = local_buffer[0 .. @as(usize, @intCast(local_length)) - 1],
            .remote = remote_buffer[0 .. @as(usize, @intCast(remote_length)) - 1],
        };
    }

    pub fn getState(self: *Peer) State {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        return self.state;
    }

    pub fn ready(self: *Peer) bool {
        const handles = self.acquireReadyChannels() orelse return false;
        defer self.releaseNativeHandles();
        return self.channelsOpen(handles);
    }

    pub fn offer(self: *Peer) !void {
        if (self.getState() != .new) return error.InvalidState;

        const handles = self.acquireNativeHandles() orelse
            return error.ConnectionClosed;
        var handles_acquired = true;
        defer if (handles_acquired) self.releaseNativeHandles();

        for ([_][:0]const u8{
            "ReliableDataChannel",
            "UnreliableDataChannel",
        }, 0..) |label, index| {
            var init = std.mem.zeroes(c.rtcDataChannelInit);
            init.reliability.unordered = index == 1;
            init.reliability.unreliable = index == 1;
            init.reliability.maxRetransmits = 0;

            const channel = c.rtcCreateDataChannelEx(handles.id, label, &init);

            if (channel < 0) {
                self.releaseNativeHandles();
                handles_acquired = false;
                self.close();
                return error.WebRtcFailure;
            }

            self.attach(channel) catch |err| {
                self.releaseNativeHandles();
                handles_acquired = false;
                self.close();
                return err;
            };
        }

        self.description_kind = .offer;

        self.mutex.lockUncancelable(self.io);
        if (!self.stopping and self.state == .new) self.state = .connecting;
        self.notify();
        self.mutex.unlock(self.io);

        const local_result = c.rtcSetLocalDescription(handles.id, "offer");
        if (self.options.trace) std.debug.print("nethernet WebRTC: set local offer result={d}\n", .{local_result});
        try check(local_result);
    }

    pub fn remoteDescription(
        self: *Peer,
        sdp: [:0]const u8,
        kind: enum { offer, answer },
    ) !void {
        const state = self.getState();

        if ((kind == .offer and state != .new) or
            (kind == .answer and state != .connecting))
        {
            return error.InvalidState;
        }

        if (sdp.len == 0 or
            sdp.len > maximum_signal_size or
            std.mem.indexOfScalar(u8, sdp, 0) != null)
        {
            return error.MalformedSignal;
        }

        if (builtin.is_test) {
            if (self.remote_description_test_hook) |hook| hook(sdp);
        }

        const handles = self.acquireNativeHandles() orelse
            return error.ConnectionClosed;
        defer self.releaseNativeHandles();

        const result = c.rtcSetRemoteDescription(
            handles.id,
            sdp,
            if (kind == .offer) "offer" else "answer",
        );
        if (result == c.RTC_ERR_INVALID) return error.MalformedSignal;
        if (self.options.trace) std.debug.print("nethernet WebRTC: set remote {s} result={d}\n", .{ if (kind == .offer) "offer" else "answer", result });
        try check(result);

        if (kind == .offer) {
            self.description_kind = .answer;

            self.mutex.lockUncancelable(self.io);
            if (!self.stopping and self.state == .new) self.state = .connecting;
            self.notify();
            self.mutex.unlock(self.io);

            const local_result = c.rtcSetLocalDescription(handles.id, "answer");
            if (self.options.trace) std.debug.print("nethernet WebRTC: set local answer result={d}\n", .{local_result});
            try check(local_result);

            // Armed once the description exists, so an early poll can't find it missing and give up on the budget.
            self.mutex.lockUncancelable(self.io);
            if (self.options.disable_trickle) self.gathering_deadline = std.Io.Clock.awake.now(self.io)
                .addDuration(.fromMilliseconds(self.options.gathering_timeout_ms));
            self.notify();
            self.mutex.unlock(self.io);
        }
    }

    pub fn remoteCandidate(self: *Peer, candidate: [:0]const u8) !void {
        if (candidate.len > 16384 or
            std.mem.indexOfScalar(u8, candidate, 0) != null)
        {
            return error.MalformedSignal;
        }

        const handles = self.acquireNativeHandles() orelse
            return error.ConnectionClosed;
        defer self.releaseNativeHandles();

        const result = c.rtcAddRemoteCandidate(handles.id, candidate, "0");
        if (self.options.trace) std.debug.print("nethernet WebRTC: remote candidate {s}; result={d}\n", .{ candidate, result });
        try check(result);
    }

    pub fn poll(self: *Peer, output: []u8) !?Event {
        return self.pollRestricted(output, false);
    }

    pub fn pollRestricted(
        self: *Peer,
        output: []u8,
        signals_only: bool,
    ) !?Event {
        if (builtin.is_test) {
            if (self.queue_pop_test_hook) |hook| hook(self);
        }

        // Every enqueue bumps the sequence, so an unchanged one means still empty.
        const sequence = self.wakeup.sequence.load(.acquire);
        if (self.idle_sequence == sequence) return null;

        const lock_zone = trace.zone(@src(), "peer.poll.lock");
        self.mutex.lockUncancelable(self.io);
        lock_zone.end();

        if (!self.canPollLocked(signals_only)) {
            self.mutex.unlock(self.io);
            return error.ConnectionClosed;
        }

        const complete = self.gathered;
        if (!self.options.disable_trickle or self.description_sent or
            (!complete and !self.gatheringExpiredLocked()))
        {
            defer self.mutex.unlock(self.io);
            const event = try self.dequeueLocked(output, signals_only);
            if (event == null and self.pendingLocked() == 0 and self.gathering_deadline == null)
                self.idle_sequence = sequence;
            return event;
        }
        self.mutex.unlock(self.io);

        if (output.len > std.math.maxInt(c_int)) {
            return error.InvalidConfiguration;
        }

        const handles = self.acquireNativeHandles() orelse
            return error.ConnectionClosed;
        defer self.releaseNativeHandles();

        const result = c.rtcGetLocalDescription(
            handles.id,
            output.ptr,
            @intCast(output.len),
        );

        if (result == c.RTC_ERR_TOO_SMALL) return error.NoSpaceLeft;
        // Too early for a usable description, so it waits for gathering to complete after all.
        if (!complete and (result <= 0 or result > output.len or
            !hasUsableLocalCandidate(output[0 .. @as(usize, @intCast(result)) - 1])))
        {
            self.mutex.lockUncancelable(self.io);
            self.gathering_deadline = null;
            self.mutex.unlock(self.io);
            return null;
        }

        try check(result);

        if (result == 0 or result > output.len) {
            return error.WebRtcFailure;
        }

        const data = output[0 .. @as(usize, @intCast(result)) - 1];
        if (self.options.trace) traceSdp("native local gathered", data);
        if (!hasUsableLocalCandidate(data)) return error.NoLocalIceCandidate;
        if (!complete and self.options.trace)
            std.debug.print("nethernet WebRTC: gathering still running after {d} ms, sending candidates gathered so far\n", .{self.options.gathering_timeout_ms});
        self.mutex.lockUncancelable(self.io);
        self.description_sent = true;
        self.gathering_deadline = null;
        self.mutex.unlock(self.io);
        uppercaseLocalFingerprintDigests(data);

        return if (self.description_kind == .offer)
            .{ .offer = data }
        else
            .{ .answer = data };
    }

    fn gatheringExpiredLocked(self: *Peer) bool {
        const deadline = self.gathering_deadline orelse return false;
        return std.Io.Clock.awake.now(self.io).nanoseconds >= deadline.nanoseconds;
    }

    /// When a full-ICE description stops waiting on gathering, so a waiting caller can poll it then.
    pub fn gatheringDeadline(self: *Peer) std.Io.Timeout {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.gathered or self.description_sent) return .none;
        const deadline = self.gathering_deadline orelse return .none;
        return .{ .deadline = .{ .raw = deadline, .clock = .awake } };
    }

    fn dequeueLocked(self: *Peer, output: []u8, signals_only: bool) !?Event {
        const zone = if (signals_only) trace.zone(@src(), "peer.dequeue.priority") else trace.zone(@src(), "peer.dequeue");
        defer zone.end();

        const entry = (if (!signals_only)
            try self.popLocked(output)
        else if (self.queued_signals != 0)
            try self.queue.popFirstTagBelow(3, output)
        else
            null) orelse return null;

        if (entry.tag < 3) self.queued_signals -= 1;
        self.resumeReceiveLocked();
        if (entry.tag <= 1) uppercaseLocalFingerprintDigests(output[0..entry.data.len]);
        return switch (entry.tag) {
            0 => .{ .offer = entry.data },
            1 => .{ .answer = entry.data },
            2 => .{ .candidate = entry.data },
            3 => .{ .reliable_fragment = entry.data },
            4 => .{ .unreliable_fragment = entry.data },
            else => unreachable,
        };
    }

    fn canPollLocked(self: *Peer, signals_only: bool) bool {
        const closed = self.stopping or self.state == .closed or
            self.state == .failed;
        if (!closed) return true;
        return !self.stopping and !signals_only and
            self.drain_queued_on_close and self.pendingLocked() != 0;
    }

    fn popLocked(self: *Peer, output: []u8) !?Queue.Popped {
        if (try self.queue.pop(output)) |entry| return entry;
        if (self.spill) |*spill| return spill.pop(output);
        return null;
    }

    pub fn send(
        self: *Peer,
        data: []const u8,
        reliability: framing.Reliability,
        scratch: []u8,
    ) !void {
        const zone = trace.zone(@src(), "peer.send");
        defer zone.end();
        const handles = self.acquireSend() orelse
            return error.InvalidState;
        var handles_acquired = true;
        defer if (handles_acquired) self.releaseSend();

        const channels = handles.channels;
        if (!self.channelsOpen(handles)) return error.InvalidState;

        const segment = try self.negotiatedSegmentPayload(handles.id);

        var encoder = try framing.Encoder.init(
            data,
            reliability,
            self.options.maximum_message_size,
            segment,
        );

        const channel = channels[@backingInt(reliability)];
        const fragment_count = if (data.len == 0)
            0
        else
            (data.len - 1) / segment + 1;

        const send_size = data.len + fragment_count;
        const limit = self.options.maximum_buffered_send;
        const bound = &self.buffered_bound[@backingInt(reliability)];

        // The queue only grows by what we send, so the bound can skip the native lookup until it nears the limit
        if (bound.* > limit or send_size > limit - bound.*) {
            const buffered_zone = trace.zone(@src(), "rtcGetBufferedAmount");
            const buffered = c.rtcGetBufferedAmount(channel);
            buffered_zone.end();
            try check(buffered);
            bound.* = @intCast(buffered);
            if (bound.* > limit or send_size > limit - bound.*) return error.Backpressure;
        }

        if (data.len != 0 and
            scratch.len < @as(usize, @min(data.len, segment)) + 1)
        {
            return error.NoSpaceLeft;
        }

        while (try encoder.next(scratch)) |fragment| {
            const send_zone = trace.zone(@src(), "rtcSendMessage");
            defer send_zone.end();
            check(c.rtcSendMessage(
                channel,
                fragment.ptr,
                @intCast(fragment.len),
            )) catch |err| {
                // A partly sent message would corrupt the stream, but what already arrived can still be read
                self.releaseSend();
                handles_acquired = false;
                self.stopSends();
                return err;
            };
        }
        bound.* += send_size;
        self.last_send.store(@intCast(std.Io.Clock.awake.now(self.io).nanoseconds), .release);
    }

    fn attach(self: *Peer, channel: c_int) !void {
        var transferred = false;
        errdefer if (!transferred) {
            _ = c.rtcDeleteDataChannel(channel);
        };
        if (self.acquireNativeHandles() == null) return error.ConnectionClosed;
        defer self.releaseNativeHandles();

        var label_buffer: [64]u8 = undefined;
        const length = c.rtcGetDataChannelLabel(
            channel,
            &label_buffer,
            label_buffer.len,
        );

        try check(length);

        if (length < 1 or length > label_buffer.len) {
            return error.InvalidChannel;
        }

        const label = label_buffer[0 .. @as(usize, @intCast(length)) - 1];

        const index: usize =
            if (std.mem.eql(u8, label, "ReliableDataChannel"))
                0
            else if (std.mem.eql(u8, label, "UnreliableDataChannel"))
                1
            else
                return error.InvalidChannel;

        var protocol: [1]u8 = undefined;
        const protocol_length = c.rtcGetDataChannelProtocol(channel, &protocol, protocol.len);
        if (protocol_length == c.RTC_ERR_TOO_SMALL) return error.InvalidChannel;
        try check(protocol_length);
        if (protocol_length != 1 or protocol[0] != 0) return error.InvalidChannel;

        var reliability: c.rtcReliability = undefined;
        try check(c.rtcGetDataChannelReliability(channel, &reliability));
        if (reliability.unordered != (index == 1) or
            reliability.unreliable != (index == 1) or
            reliability.maxPacketLifeTime != 0 or
            reliability.maxRetransmits != 0)
        {
            return error.InvalidChannel;
        }
        if (self.options.trace) std.debug.print("nethernet WebRTC: channel label={s}, unordered={any}, unreliable={any}, maxRetransmits={d}, maxPacketLifeTime={d}\n", .{
            label,                      reliability.unordered,         reliability.unreliable,
            reliability.maxRetransmits, reliability.maxPacketLifeTime,
        });

        self.mutex.lockUncancelable(self.io);

        if (self.stopping or self.state == .closed or self.state == .failed or
            self.channels[index] >= 0)
        {
            self.mutex.unlock(self.io);
            return error.InvalidChannel;
        }

        self.channels[index] = channel;
        transferred = true;
        self.mutex.unlock(self.io);

        c.rtcSetUserPointer(channel, self);

        try check(c.rtcSetOpenCallback(channel, onOpen));
        try check(c.rtcSetMessageCallback(channel, onMessage));
        try check(c.rtcSetClosedCallback(channel, onClosed));
        try check(c.rtcSetErrorCallback(channel, onError));
        try check(c.rtcSetBufferedAmountLowThreshold(channel, @intCast(@min(self.options.buffered_amount_low_threshold, std.math.maxInt(c_int)))));
        try check(c.rtcSetBufferedAmountLowCallback(channel, onBufferedAmountLow));
        self.mutex.lockUncancelable(self.io);
        self.notify();
        self.mutex.unlock(self.io);
    }

    fn from(ptr: ?*anyopaque) *Peer {
        return @ptrCast(@alignCast(ptr.?));
    }

    fn enqueue(self: *Peer, tag: u8, data: []const u8) void {
        const lock_zone = trace.zone(@src(), "peer.enqueue.lock");
        self.mutex.lockUncancelable(self.io);
        lock_zone.end();
        defer self.mutex.unlock(self.io);
        self.enqueueLocked(tag, data);
    }

    fn enqueueLocked(self: *Peer, tag: u8, data: []const u8) void {
        const zone = trace.zone(@src(), "peer.enqueue");
        defer zone.end();

        if (self.stopping or self.state == .failed or self.state == .closed) return;

        if (tag == 4 and self.options.drop_unreliable_on_pressure and data.len >= 2) {
            self.queue.pushWithReserve(
                tag,
                data,
                self.options.unreliable_reserve_bytes,
                self.options.unreliable_reserve_entries,
            ) catch {
                self.dropped_unreliable_packets +|= 1;
                _ = dropped_unreliable_total.fetchAdd(1, .monotonic);
            };
        } else if (self.pushLocked(tag, data)) {
            if (tag < 3) self.queued_signals += 1;
        } else |_| if (tag == 2 and self.channels_open) {
            // A candidate gathered after the channels opened is of no use, so a full ring just drops it.
        } else if (tag >= 3 and self.spill != null) {
            // Nothing after this is taken, so what's queued is still an unbroken prefix worth reading.
            self.spill_overflows +|= 1;
            _ = spill_overflows_total.fetchAdd(1, .monotonic);
            self.state = .failed;
            self.drain_queued_on_close = true;
        } else {
            self.state = .failed;
            self.drain_queued_on_close = false;
        }
        self.pauseReceiveLocked();
        self.notify();
    }

    // A close delivers what SCTP held during the pause, more than the ring can take. Nothing else
    // overflows it, since the pause leaves room for one more message.
    fn pushLocked(self: *Peer, tag: u8, data: []const u8) !void {
        if (tag >= 3) if (self.spill) |*spill| if (spill.count != 0) return self.spillLocked(tag, data);
        self.queue.push(tag, data) catch |err| {
            if (tag < 3 or err != error.QueueFull) return err;
            if (self.spill == null) try self.allocateSpill();
            return self.spillLocked(tag, data);
        };
    }

    fn spillLocked(self: *Peer, tag: u8, data: []const u8) !void {
        try self.spill.?.push(tag, data);
        self.spilled_messages +|= 1;
    }

    fn allocateSpill(self: *Peer) !void {
        const options = self.options;
        if (options.spill_bytes < maximum_sctp_message or options.spill_entries == 0) return error.QueueFull;
        const bytes = try allocLazy(self.allocator, options.spill_bytes);
        errdefer freeLazy(self.allocator, bytes);
        const entries = try self.allocator.alloc(Queue.Entry, options.spill_entries);
        errdefer self.allocator.free(entries);
        self.spill = try Queue.init(bytes, entries);
    }

    // Pausing SCTP reads lets the receive window throttle the sender instead of overflowing the queue.
    // The native calls stay under the lock so a pause and resume cannot reorder.
    fn pauseReceiveLocked(self: *Peer) void {
        if (self.receive_paused or self.id < 0 or
            (!self.spilling() and
                self.queue.bytes.len - self.queue.used_bytes >= maximum_sctp_message and
                self.queue.entries.len - self.queue.count >= 2)) return;
        self.receive_paused = true;
        self.receive_pauses +|= 1;
        _ = receive_pauses_total.fetchAdd(1, .monotonic);
        _ = c.rtcSetSctpReceivePaused(self.id, true);
    }

    // New fragments queue behind the spill, so reading resumes only once it's empty.
    fn spilling(self: *const Peer) bool {
        return if (self.spill) |spill| spill.count != 0 else false;
    }

    fn resumeReceiveLocked(self: *Peer) void {
        if (!self.receive_paused or self.stopping or self.id < 0 or self.spilling() or
            self.queue.bytes.len - self.queue.used_bytes < @max(self.queue.bytes.len / 2, maximum_sctp_message) or
            self.queue.entries.len - self.queue.count < @max(self.queue.entries.len / 2, 2)) return;
        self.receive_paused = false;
        _ = c.rtcSetSctpReceivePaused(self.id, false);
    }

    fn onDescription(
        _: c_int,
        sdp: [*c]const u8,
        kind: [*c]const u8,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const self = from(ptr);

        if (self.options.trace) traceSdp("native local callback", std.mem.span(sdp));

        if (!self.options.disable_trickle) {
            self.enqueue(
                if (std.mem.eql(u8, std.mem.span(kind), "offer")) 0 else 1,
                std.mem.span(sdp),
            );
        }
    }

    fn onCandidate(
        _: c_int,
        value: [*c]const u8,
        _: [*c]const u8,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const self = from(ptr);

        if (self.options.trace) std.debug.print("nethernet WebRTC: local candidate {s}\n", .{std.mem.span(value)});

        if (!self.options.disable_trickle) {
            self.enqueue(2, std.mem.span(value));
        }
    }

    fn onState(
        _: c_int,
        state: c.rtcState,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const self = from(ptr);
        const mapped: State = switch (state) {
            c.RTC_NEW => .new,
            c.RTC_CONNECTING => .connecting,
            c.RTC_CONNECTED => .connected,
            c.RTC_DISCONNECTED => .disconnected,
            c.RTC_FAILED => .failed,
            else => .closed,
        };
        if (self.options.trace) std.debug.print("nethernet WebRTC: peer state={s}\n", .{@tagName(mapped)});

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.stopping) return;
        if (state == c.RTC_FAILED) {
            self.drain_queued_on_close = false;
        } else if ((mapped == .closed or mapped == .disconnected) and self.state != .failed) {
            // A clean remote close can report this before the channels' own close, keep what already arrived
            self.drain_queued_on_close = true;
        }
        if (self.state != .failed and self.state != .closed) {
            self.state = mapped;
            self.notify();
        }
    }

    fn onIceState(
        _: c_int,
        state: c.rtcIceState,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const self = from(ptr);
        const mapped: IceState = switch (state) {
            c.RTC_ICE_NEW => .new,
            c.RTC_ICE_CHECKING => .checking,
            c.RTC_ICE_CONNECTED => .connected,
            c.RTC_ICE_COMPLETED => .completed,
            c.RTC_ICE_FAILED => .failed,
            c.RTC_ICE_DISCONNECTED => .disconnected,
            else => .closed,
        };
        if (self.options.trace) std.debug.print("nethernet WebRTC: ICE state={s}\n", .{@tagName(mapped)});

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.stopping) return;
        self.ice_state = mapped;
        if (mapped == .connected or mapped == .completed) self.ice_connected = true;
        if (mapped == .failed and !self.ice_connected) self.ice_unreachable = true;
        self.notify();
    }

    /// ICE gave up without ever finding a path, so the remote was unreachable over WebRTC.
    pub fn iceUnreachable(self: *Peer) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.ice_unreachable;
    }

    fn onGathered(
        _: c_int,
        state: c.rtcGatheringState,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const self = from(ptr);
        const mapped: GatheringState = switch (state) {
            c.RTC_GATHERING_NEW => .new,
            c.RTC_GATHERING_INPROGRESS => .in_progress,
            else => .complete,
        };
        if (self.options.trace) std.debug.print("nethernet WebRTC: gathering state={s}\n", .{@tagName(mapped)});

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.stopping) return;
        self.gathered = state == c.RTC_GATHERING_COMPLETE;
        self.gathering_state = mapped;
        self.notify();
    }

    fn onChannel(
        _: c_int,
        channel: c_int,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const self = from(ptr);

        self.attach(channel) catch {
            self.mutex.lockUncancelable(self.io);
            if (!self.stopping and self.state != .closed) {
                self.state = .failed;
                self.drain_queued_on_close = false;
                self.notify();
            }
            self.mutex.unlock(self.io);
        };
    }

    fn onMessage(
        channel: c_int,
        data: [*c]const u8,
        size: c_int,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const zone = trace.zone(@src(), "native.onMessage");
        defer zone.end();
        if (size < 0) return;

        const self = from(ptr);

        const lock_zone = trace.zone(@src(), "peer.enqueue.lock");
        self.mutex.lockUncancelable(self.io);
        lock_zone.end();
        defer self.mutex.unlock(self.io);

        const tag: u8 = if (self.channels[0] == channel)
            3
        else if (self.channels[1] == channel)
            4
        else {
            if (!self.stopping) {
                self.state = .failed;
                self.drain_queued_on_close = false;
                self.notify();
            }
            return;
        };
        self.enqueueLocked(tag, data[0..@intCast(size)]);
    }

    fn onBufferedAmountLow(_: c_int, ptr: ?*anyopaque) callconv(.c) void {
        const zone = trace.zone(@src(), "native.onBufferedAmountLow");
        defer zone.end();
        const self = from(ptr);
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.notify();
    }
    fn onOpen(_: c_int, ptr: ?*anyopaque) callconv(.c) void {
        const self = from(ptr);
        if (self.options.trace) std.debug.print("nethernet WebRTC: channel open\n", .{});
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.notify();
    }

    fn onClosed(channel: c_int, ptr: ?*anyopaque) callconv(.c) void {
        const self = from(ptr);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.stopping or self.state == .closed) return;

        const known_channel = self.channels[0] == channel or self.channels[1] == channel;
        if (!known_channel) {
            self.state = .failed;
            self.drain_queued_on_close = false;
            self.notify();
        } else if (self.state != .failed) {
            self.state = .failed;
            self.drain_queued_on_close = true;
            self.notify();
        }
    }

    fn onError(
        _: c_int,
        message: [*c]const u8,
        ptr: ?*anyopaque,
    ) callconv(.c) void {
        const self = from(ptr);
        if (self.options.trace) std.debug.print("nethernet WebRTC: channel error={s}\n", .{std.mem.span(message)});
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.state == .closed) return;
        self.state = .failed;
        self.drain_queued_on_close = false;
        self.notify();
    }
};

test "local fingerprint normalization preserves algorithms and other SDP text" {
    const sdp =
        "v=0\r\n" ++
        "a=fingerprint:sha-256 ab:0c:DE\r\n" ++
        "a=x:face\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
        "a=fingerprint:sha-512 01:fe:02\r\n" ++
        "a=fingerprint:sha-384 aa:bb trailing-face\r\n";
    var buffer = sdp.*;
    uppercaseLocalFingerprintDigests(&buffer);
    try std.testing.expectEqualStrings(
        "v=0\r\n" ++
            "a=fingerprint:sha-256 AB:0C:DE\r\n" ++
            "a=x:face\r\n" ++
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n" ++
            "a=fingerprint:sha-512 01:FE:02\r\n" ++
            "a=fingerprint:sha-384 AA:BB trailing-face\r\n",
        &buffer,
    );
}

test "non-trickle SDP requires a usable local ICE candidate" {
    try std.testing.expect(!hasUsableLocalCandidate(""));
    try std.testing.expect(!hasUsableLocalCandidate(
        "a=candidate:1 2 UDP 1 127.0.0.1 40000 typ host\r\n" ++
            "a=candidate:2 1 TCP 1 127.0.0.1 40001 typ host\r\n" ++
            "a=candidate:3 1 UDP 1 host.local 40002 typ host\r\n" ++
            "a=candidate:4 1 UDP 1 0.0.0.0 40003 typ host\r\n" ++
            "a=candidate:5 1 UDP 1 127.0.0.1 0 typ relay\r\n" ++
            "a=candidate:6 1 UDP invalid 127.0.0.1 40004 typ host\r\n",
    ));
    try std.testing.expect(hasUsableLocalCandidate(
        "a=candidate:1 1 UDP 1 192.0.2.1 40000 typ host\r\n",
    ));
    try std.testing.expect(hasUsableLocalCandidate(
        "a=candidate:1 1 udp 1 2001:db8::1 40000 typ relay\r\n",
    ));
    try std.testing.expect(hasUsableLocalCandidate(
        "a=candidate:1 1 UDP 1 192.0.2.1 40000 typ srflx\r\n",
    ));
}

const unacked_poll_ms = 5;
/// The acknowledgement can come milliseconds after delivery, and a vanilla client that sees the close in the
/// same frame as a final message such as a disconnect may never read it, so the transport stays up this long.
const close_linger_ms = 100;

fn gracefulDrain(
    comptime T: type,
    target: *T,
    io: std.Io,
    timeout_ms: u32,
) !void {
    target.stopSends();
    errdefer target.close();

    const started = std.Io.Clock.awake.now(io);
    const timeout = wake.deadline(started, timeout_ms);
    var shut = false;
    var awaited_ack = false;
    var linger_end: ?std.Io.Timestamp = null;
    while (true) {
        const token = target.wakeup.prepare();
        const status = target.drainStatus();
        // Once our own shutdown finishes, the channels closing is how it ends
        if (shut and status != .open) {
            target.close();
            return;
        }
        switch (status) {
            .open => {},
            .closed => return,
            .failed => return error.ConnectionClosed,
        }
        var wait = timeout;
        if (!shut and try target.bufferedAmount() == 0) {
            const now = std.Io.Clock.awake.now(io);
            if (target.unackedAmount() != 0) {
                awaited_ack = true;
                // Acknowledgements raise no event, so look again shortly
                wait = wake.earliest(timeout, wake.deadline(now, unacked_poll_ms));
            } else {
                // Linger from the acknowledgement just seen, or what remains since the last send.
                const end = linger_end orelse if (awaited_ack)
                    now.addDuration(.fromMilliseconds(close_linger_ms))
                else if (target.lastSend()) |sent|
                    sent.addDuration(.fromMilliseconds(close_linger_ms))
                else
                    now;
                linger_end = end;
                // A linger that would outlast the timeout is skipped, leaving the shutdown its time.
                if (now.nanoseconds >= end.nanoseconds or end.nanoseconds >= timeout.deadline.raw.nanoseconds) {
                    target.shutdown();
                    shut = true;
                    continue;
                }
                wait = wake.earliest(timeout, .{ .deadline = .{ .raw = end, .clock = .awake } });
            }
        } else if (!shut) awaited_ack = true;
        if (std.Io.Clock.awake.now(io).nanoseconds >= timeout.deadline.raw.nanoseconds)
            return error.Timeout;
        try target.wakeup.wait(io, token, wait);
    }
}

fn check(result: c_int) error{WebRtcFailure}!void {
    if (result < 0) return error.WebRtcFailure;
}

const DrainHarness = struct {
    io: std.Io,
    wakeup: Wakeup = .{},
    observed: std.Io.Event = .unset,
    awaiting_ack: std.Io.Event = .unset,
    buffered: std.atomic.Value(usize) = .init(0),
    unacked: std.atomic.Value(usize) = .init(0),
    status: std.atomic.Value(u8) = .init(0),
    closed: std.atomic.Value(bool) = .init(false),
    shut: std.atomic.Value(bool) = .init(false),
    sends_stopped: std.atomic.Value(bool) = .init(false),
    last_send: ?std.Io.Timestamp = null,

    fn lastSend(self: *DrainHarness) ?std.Io.Timestamp {
        return self.last_send;
    }

    fn stopSends(self: *DrainHarness) void {
        self.sends_stopped.store(true, .release);
        self.wakeup.signal(self.io);
    }

    fn drainStatus(self: *DrainHarness) enum { open, closed, failed } {
        if (self.closed.load(.acquire)) return .closed;
        return if (self.status.load(.acquire) == 0) .open else .failed;
    }

    fn bufferedAmount(self: *DrainHarness) !usize {
        self.observed.set(self.io);
        return self.buffered.load(.acquire);
    }

    fn unackedAmount(self: *DrainHarness) usize {
        const amount = self.unacked.load(.acquire);
        if (amount != 0) self.awaiting_ack.set(self.io);
        return amount;
    }

    fn close(self: *DrainHarness) void {
        self.closed.store(true, .release);
        self.wakeup.signal(self.io);
    }

    fn shutdown(self: *DrainHarness) void {
        self.shut.store(true, .release);
        self.status.store(1, .release);
        self.wakeup.signal(self.io);
    }

    fn drain(self: *DrainHarness, timeout_ms: u32) !void {
        try gracefulDrain(DrainHarness, self, self.io, timeout_ms);
    }

    fn release(self: *DrainHarness) !void {
        try self.observed.wait(self.io);
        self.buffered.store(0, .release);
        self.wakeup.signal(self.io);
    }

    fn fail(self: *DrainHarness) !void {
        try self.observed.wait(self.io);
        self.status.store(1, .release);
        self.wakeup.signal(self.io);
    }
};

test "graceful drain closes empty buffers and is repeatable" {
    var harness: DrainHarness = .{ .io = std.testing.io };
    try harness.drain(100);
    try harness.drain(100);
    try std.testing.expect(harness.sends_stopped.load(.acquire));
    try std.testing.expect(harness.shut.load(.acquire));
    try std.testing.expect(harness.closed.load(.acquire));
}

test "graceful drain waits for buffered-low wakeup" {
    const io = std.testing.io;
    var harness: DrainHarness = .{ .io = io };
    harness.buffered.store(1, .release);
    var release = try io.concurrent(DrainHarness.release, .{&harness});
    defer release.cancel(io) catch {};
    try harness.drain(1000);
    try release.await(io);
    try std.testing.expect(harness.closed.load(.acquire));
}

test "graceful drain waits for SCTP to have everything acknowledged" {
    const io = std.testing.io;
    var harness: DrainHarness = .{ .io = io };
    harness.unacked.store(1, .release);
    var draining = try io.concurrent(DrainHarness.drain, .{ &harness, @as(u32, 1000) });
    defer draining.cancel(io) catch {};
    try io.sleep(.fromMilliseconds(4 * unacked_poll_ms), .awake);
    try std.testing.expect(!harness.shut.load(.acquire));
    harness.unacked.store(0, .release);
    try draining.await(io);
    try std.testing.expect(harness.shut.load(.acquire));
    try std.testing.expect(harness.closed.load(.acquire));
}

test "graceful drain force closes on timeout" {
    var harness: DrainHarness = .{ .io = std.testing.io };
    harness.buffered.store(1, .release);
    try std.testing.expectError(error.Timeout, harness.drain(1));
    try std.testing.expect(harness.closed.load(.acquire));
}

test "graceful drain force closes on cancellation" {
    const io = std.testing.io;
    var harness: DrainHarness = .{ .io = io };
    harness.buffered.store(1, .release);
    var draining = try io.concurrent(DrainHarness.drain, .{ &harness, @as(u32, 1000) });
    try harness.observed.wait(io);
    try std.testing.expectError(error.Canceled, draining.cancel(io));
    try std.testing.expect(harness.closed.load(.acquire));
}

test "graceful drain force closes on native failure" {
    const io = std.testing.io;
    var harness: DrainHarness = .{ .io = io };
    harness.buffered.store(1, .release);
    var failure = try io.concurrent(DrainHarness.fail, .{&harness});
    defer failure.cancel(io) catch {};
    try std.testing.expectError(error.ConnectionClosed, harness.drain(1000));
    try failure.await(io);
    try std.testing.expect(harness.closed.load(.acquire));
}

fn elapsedMs(io: std.Io, since: std.Io.Timestamp) i64 {
    return since.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds();
}

test "graceful drain lingers after the final acknowledgement" {
    const io = std.testing.io;
    var harness: DrainHarness = .{ .io = io };
    harness.unacked.store(1, .release);
    var draining = try io.concurrent(DrainHarness.drain, .{ &harness, @as(u32, 2000) });
    defer draining.cancel(io) catch {};
    // The drain must have seen the data unacknowledged, or it has nothing to linger after.
    try harness.awaiting_ack.wait(io);
    const acknowledged = std.Io.Clock.awake.now(io);
    harness.unacked.store(0, .release);
    try draining.await(io);
    try std.testing.expect(elapsedMs(io, acknowledged) >= close_linger_ms);
    try std.testing.expect(harness.shut.load(.acquire));
}

test "graceful drain lingers what remains since an already acknowledged send" {
    const io = std.testing.io;
    var harness: DrainHarness = .{ .io = io, .last_send = std.Io.Clock.awake.now(io) };
    try harness.drain(2000);
    try std.testing.expect(elapsedMs(io, harness.last_send.?) >= close_linger_ms);
    try std.testing.expect(harness.shut.load(.acquire));

    // A send long before the close needs no linger, and one that cannot fit the timeout is skipped.
    harness = .{ .io = io, .last_send = std.Io.Clock.awake.now(io).subDuration(.fromSeconds(1)) };
    try harness.drain(2000);
    try std.testing.expect(harness.shut.load(.acquire));
    harness = .{ .io = io, .last_send = std.Io.Clock.awake.now(io) };
    try harness.drain(5);
    try std.testing.expect(harness.shut.load(.acquire));
}

test "a remote close ends the linger without shutting down" {
    const io = std.testing.io;
    var harness: DrainHarness = .{ .io = io, .last_send = std.Io.Clock.awake.now(io).addDuration(.fromSeconds(60)) };
    var draining = try io.concurrent(DrainHarness.drain, .{ &harness, @as(u32, 120_000) });
    defer draining.cancel(io) catch {};
    try harness.observed.wait(io);
    harness.close();
    try draining.await(io);
    try std.testing.expect(!harness.shut.load(.acquire));
}

test "graceful close handles an empty native buffer and repeated close" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    try peer.closeGracefully(100);
    try peer.closeGracefully(100);
    peer.close();
    peer.close();
    try std.testing.expectEqual(State.closed, peer.getState());
}

fn testDataChannel(peer: *Peer, label: [:0]const u8) !c_int {
    const channel = c.rtcCreateDataChannel(peer.id, label);
    try check(channel);
    return channel;
}

fn testAttachedChannel(peer: *Peer) !c_int {
    const channel = try testDataChannel(peer, "ReliableDataChannel");
    try peer.attach(channel);
    return channel;
}

fn expectChannelDeleted(channel: c_int) !void {
    var label: [64]u8 = undefined;
    try std.testing.expect(c.rtcGetDataChannelLabel(channel, &label, label.len) < 0);
}

test "unknown remote data channel is deleted and fails the peer" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testDataChannel(peer, "UnknownDataChannel");
    Peer.onChannel(peer.id, channel, peer);
    try expectChannelDeleted(channel);
    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expectEqualSlices(c_int, &.{ -1, -1 }, &peer.channels);
}

test "data channels require vanilla reliability and protocol" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();

    var init = std.mem.zeroes(c.rtcDataChannelInit);
    init.reliability.unordered = true;
    const wrong_reliable = c.rtcCreateDataChannelEx(peer.id, "ReliableDataChannel", &init);
    try check(wrong_reliable);
    try std.testing.expectError(error.InvalidChannel, peer.attach(wrong_reliable));
    try expectChannelDeleted(wrong_reliable);

    const wrong_unreliable = try testDataChannel(peer, "UnreliableDataChannel");
    try std.testing.expectError(error.InvalidChannel, peer.attach(wrong_unreliable));
    try expectChannelDeleted(wrong_unreliable);

    init = std.mem.zeroes(c.rtcDataChannelInit);
    init.protocol = "other";
    const wrong_protocol = c.rtcCreateDataChannelEx(peer.id, "ReliableDataChannel", &init);
    try check(wrong_protocol);
    try std.testing.expectError(error.InvalidChannel, peer.attach(wrong_protocol));
    try expectChannelDeleted(wrong_protocol);

    init = std.mem.zeroes(c.rtcDataChannelInit);
    init.reliability.unordered = true;
    init.reliability.unreliable = true;
    init.reliability.maxRetransmits = 1;
    const retransmitting = c.rtcCreateDataChannelEx(peer.id, "UnreliableDataChannel", &init);
    try check(retransmitting);
    try std.testing.expectError(error.InvalidChannel, peer.attach(retransmitting));
    try expectChannelDeleted(retransmitting);

    init.reliability.maxRetransmits = 0;
    const valid = c.rtcCreateDataChannelEx(peer.id, "UnreliableDataChannel", &init);
    try check(valid);
    try peer.attach(valid);
    try std.testing.expectEqual(valid, peer.channels[1]);
}

test "message callback rejects an unregistered channel" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();

    const fragment = [_]u8{ 0, 42 };
    Peer.onMessage(123456, &fragment, fragment.len, peer);

    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expectEqual(@as(usize, 0), peer.queue.count);
}

test "queued fragments remain readable after a channel closes" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testAttachedChannel(peer);

    peer.enqueue(3, &.{ 0, 42 });
    Peer.onClosed(channel, peer);

    var output: [2]u8 = undefined;
    const event = (try peer.poll(&output)).?;
    try std.testing.expectEqualSlices(u8, &.{ 0, 42 }, event.reliable_fragment);
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "local close stops draining queued fragments" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testAttachedChannel(peer);

    peer.enqueue(3, &.{ 0, 42 });
    Peer.onClosed(channel, peer);
    peer.close();

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "channel close does not permit draining after queue failure" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{
        .queue_entries = 2,
        .spill_entries = 0,
    });
    defer peer.destroy();
    const channel = try testAttachedChannel(peer);

    peer.enqueue(3, &.{ 0, 42 });
    peer.enqueue(3, &.{ 0, 43 });
    peer.enqueue(3, &.{ 0, 44 });
    Peer.onClosed(channel, peer);

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "unknown channel after closure invalidates pending drain" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testAttachedChannel(peer);

    peer.enqueue(3, &.{ 0, 42 });
    Peer.onClosed(channel, peer);
    const fragment = [_]u8{ 0, 43 };
    Peer.onMessage(123456, &fragment, fragment.len, peer);

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "state failure before channel close forbids draining" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testAttachedChannel(peer);

    peer.enqueue(3, &.{ 0, 42 });
    Peer.onState(peer.id, c.RTC_FAILED, peer);
    Peer.onClosed(channel, peer);

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "state failure after channel close revokes queued drain" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testAttachedChannel(peer);

    peer.enqueue(3, &.{ 0, 42 });
    Peer.onClosed(channel, peer);
    Peer.onState(peer.id, c.RTC_FAILED, peer);

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "a transient disconnection keeps the connection usable" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    _ = try testAttachedChannel(peer);

    Peer.onState(peer.id, c.RTC_CONNECTED, peer);
    try std.testing.expectEqual(State.connected, peer.getState());

    Peer.onState(peer.id, c.RTC_DISCONNECTED, peer);
    try std.testing.expectEqual(State.disconnected, peer.getState());

    peer.enqueue(3, &.{ 0, 42 });
    var output: [2]u8 = undefined;
    const event = (try peer.poll(&output)).?;
    try std.testing.expectEqualSlices(u8, &.{ 0, 42 }, event.reliable_fragment);
    try std.testing.expect((try peer.poll(&output)) == null);

    try std.testing.expectError(
        error.InvalidState,
        peer.send("x", .reliable, &output),
    );

    Peer.onState(peer.id, c.RTC_CONNECTED, peer);
    try std.testing.expectEqual(State.connected, peer.getState());
    try std.testing.expect(peer.acquireReadyChannels() != null);
    peer.releaseNativeHandles();
}

test "failure and close stay terminal after a disconnection" {
    for ([_]c.rtcState{ c.RTC_FAILED, c.RTC_CLOSED }) |terminal| {
        const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
        defer peer.destroy();
        _ = try testAttachedChannel(peer);

        Peer.onState(peer.id, c.RTC_CONNECTED, peer);
        Peer.onState(peer.id, c.RTC_DISCONNECTED, peer);
        Peer.onState(peer.id, terminal, peer);

        peer.enqueue(3, &.{ 0, 42 });
        var output: [2]u8 = undefined;
        try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));

        Peer.onState(peer.id, c.RTC_CONNECTED, peer);
        try std.testing.expectEqual(
            if (terminal == c.RTC_FAILED) State.failed else State.closed,
            peer.getState(),
        );
        try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
    }
}

test "channel error before or after close forbids queued drain" {
    inline for (.{ true, false }) |error_first| {
        const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
        defer peer.destroy();
        const channel = try testAttachedChannel(peer);

        peer.enqueue(3, &.{ 0, 42 });
        if (error_first) {
            Peer.onError(channel, null, peer);
            Peer.onClosed(channel, peer);
        } else {
            Peer.onClosed(channel, peer);
            Peer.onError(channel, null, peer);
        }

        var output: [2]u8 = undefined;
        try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
    }
}

test "late callbacks cannot revive or extend a closed channel drain" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testDataChannel(peer, "ReliableDataChannel");
    try peer.attach(channel);

    peer.enqueue(3, &.{ 0, 42 });
    Peer.onClosed(channel, peer);
    Peer.onState(peer.id, c.RTC_CONNECTED, peer);
    const late = [_]u8{ 0, 43 };
    Peer.onMessage(channel, &late, late.len, peer);

    var output: [2]u8 = undefined;
    const event = (try peer.poll(&output)).?;
    try std.testing.expectEqualSlices(u8, &.{ 0, 42 }, event.reliable_fragment);
    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "callback failure before a poll prevents queued drain" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const channel = try testAttachedChannel(peer);
    peer.enqueue(3, &.{ 0, 42 });
    Peer.onClosed(channel, peer);

    peer.queue_pop_test_hook = struct {
        fn invalidate(target: *Peer) void {
            const fragment = [_]u8{ 0, 43 };
            Peer.onMessage(123456, &fragment, fragment.len, target);
        }
    }.invalidate;

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
    try std.testing.expectEqual(@as(usize, 1), peer.queue.count);
}

test "rejected remote channel cannot enable queued drain" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    peer.enqueue(3, &.{ 0, 42 });

    const channel = try testDataChannel(peer, "UnknownDataChannel");
    Peer.onChannel(peer.id, channel, peer);
    try expectChannelDeleted(channel);

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "unknown close callback cannot enable queued drain" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    peer.enqueue(3, &.{ 0, 42 });

    Peer.onClosed(123456, peer);

    var output: [2]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "native handle lease keeps handles live until close can delete them" {
    const io = std.testing.io;
    const peer = try Peer.create(std.testing.allocator, io, .{});
    defer peer.destroy();

    const handles = peer.acquireNativeHandles().?;
    var released = false;
    const token = peer.wakeup.prepare();
    var closing = try io.concurrent(Peer.close, .{peer});
    var closing_done = false;
    defer if (!closing_done) {
        if (!released) peer.releaseNativeHandles();
        closing.await(io);
    };

    try peer.wakeup.wait(io, token, wake.deadline(std.Io.Clock.awake.now(io), 1000));
    try std.testing.expectEqual(State.closed, peer.getState());
    try std.testing.expectEqual(handles.id, peer.id);

    peer.releaseNativeHandles();
    released = true;
    closing.await(io);
    closing_done = true;
    try std.testing.expectEqual(@as(c_int, -1), peer.id);
}

test "native queries report unavailable after close" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const before = peer.diagnostics();
    peer.close();
    peer.close();
    Peer.onState(-1, c.RTC_CONNECTED, peer);
    Peer.onIceState(-1, c.RTC_ICE_CONNECTED, peer);
    Peer.onGathered(-1, c.RTC_GATHERING_COMPLETE, peer);
    Peer.onBufferedAmountLow(-1, peer);

    const diagnostics = peer.diagnostics();
    try std.testing.expectEqual(State.closed, peer.getState());
    try std.testing.expectEqual(before.ice_state, diagnostics.ice_state);
    try std.testing.expectEqual(before.gathering_state, diagnostics.gathering_state);
    try std.testing.expectEqual(ChannelState.unavailable, diagnostics.reliable.state);
    try std.testing.expectEqual(ChannelState.unavailable, diagnostics.unreliable.state);

    var local: [128]u8 = undefined;
    var remote: [128]u8 = undefined;
    try std.testing.expect((try peer.selectedIceAddresses(&local, &remote)) == null);
}

test "duplicate remote data channel is deleted and fails the peer" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    const accepted = try testDataChannel(peer, "ReliableDataChannel");
    try peer.attach(accepted);
    const duplicate = try testDataChannel(peer, "ReliableDataChannel");
    Peer.onChannel(peer.id, duplicate, peer);
    try expectChannelDeleted(duplicate);
    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expectEqual(accepted, peer.channels[0]);
    try std.testing.expectEqual(@as(c_int, -1), peer.channels[1]);
}

test "late remote channel cannot revive a closed peer" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();

    Peer.onState(peer.id, c.RTC_CLOSED, peer);
    const channel = try testDataChannel(peer, "ReliableDataChannel");
    Peer.onChannel(peer.id, channel, peer);

    try expectChannelDeleted(channel);
    try std.testing.expectEqual(State.closed, peer.getState());
    try std.testing.expectEqualSlices(c_int, &.{ -1, -1 }, &peer.channels);
}

test "remote data channel flood retains no rejected C API handles" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    for (0..256) |_| {
        const channel = try testDataChannel(peer, "FloodDataChannel");
        Peer.onChannel(peer.id, channel, peer);
        try expectChannelDeleted(channel);
    }
    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expectEqualSlices(c_int, &.{ -1, -1 }, &peer.channels);
}

test "native callback queue exhaustion fails closed with bounded storage" {
    const peer = try Peer.create(
        std.testing.allocator,
        std.testing.io,
        .{
            .queue_entries = 2,
            .queue_bytes = framing.maximum_segment_payload + 1,
            .spill_entries = 0,
        },
    );
    defer peer.destroy();

    peer.enqueue(3, "a");
    peer.enqueue(3, "b");
    const token = peer.wakeup.prepare();
    peer.enqueue(3, "c");
    try std.testing.expect(peer.wakeup.signaled(token));

    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expectEqual(@as(usize, 2), peer.queue.count);

    var output: [16]u8 = undefined;
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "state changes and errors wake subscribers" {
    const io = std.testing.io;
    const peer = try Peer.create(std.testing.allocator, io, .{});
    defer peer.destroy();
    var wakeup: Wakeup = .{};
    peer.subscribe(&wakeup);
    defer peer.subscribe(null);
    var token = wakeup.prepare();
    Peer.onGathered(0, c.RTC_GATHERING_COMPLETE, peer);
    try std.testing.expect(wakeup.signaled(token));
    token = wakeup.prepare();
    Peer.onState(0, c.RTC_CONNECTING, peer);
    try std.testing.expect(wakeup.signaled(token));
    token = wakeup.prepare();
    Peer.onOpen(0, peer);
    try std.testing.expect(wakeup.signaled(token));
    token = wakeup.prepare();
    Peer.onBufferedAmountLow(0, peer);
    try std.testing.expect(wakeup.signaled(token));
    token = wakeup.prepare();
    Peer.onError(0, null, peer);
    try std.testing.expect(wakeup.signaled(token));
    try std.testing.expectEqual(State.failed, peer.getState());
    token = wakeup.prepare();
    peer.close();
    try std.testing.expect(wakeup.signaled(token));
}

test "unreliable drops preserve capacity for reliable traffic" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{
        .queue_bytes = framing.maximum_segment_payload + 1,
        .queue_entries = 3,
        .unreliable_reserve_bytes = 8,
        .unreliable_reserve_entries = 1,
        .spill_entries = 0,
    });
    defer peer.destroy();

    const unreliable = [_]u8{0} ++ @as([framing.maximum_segment_payload - 8]u8, @splat(42));
    peer.enqueue(4, &unreliable);
    peer.enqueue(4, &.{ 0, 1 });
    peer.enqueue(3, "reliable");

    try std.testing.expectEqual(State.new, peer.getState());
    const stats = peer.callbackStats();
    try std.testing.expectEqual(@as(u64, 1), stats.dropped_unreliable_packets);
    try std.testing.expectEqual(framing.maximum_segment_payload + 1, stats.queue_high_water_bytes);
    try std.testing.expectEqual(@as(usize, 2), stats.queue_high_water_entries);

    peer.enqueue(3, "x");
    try std.testing.expectEqual(State.failed, peer.getState());
}

test "reliable pressure pauses receive before overflow and resumes after draining half" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{
        .queue_bytes = 2 * maximum_sctp_message,
        .queue_entries = 8,
    });
    defer peer.destroy();
    var output: [maximum_sctp_message]u8 = undefined;

    for (0..6) |_| peer.enqueue(3, &.{ 0, 42 });
    try std.testing.expect(!peer.receive_paused);
    peer.enqueue(3, &.{ 0, 43 });
    try std.testing.expect(peer.receive_paused);
    peer.enqueue(3, &.{ 0, 44 });
    try std.testing.expectEqual(State.new, peer.getState());

    for (0..3) |_| _ = (try peer.poll(&output)).?;
    try std.testing.expect(peer.receive_paused);
    _ = (try peer.poll(&output)).?;
    try std.testing.expect(!peer.receive_paused);

    const large = try std.testing.allocator.alloc(u8, maximum_sctp_message);
    defer std.testing.allocator.free(large);
    @memset(large, 0);
    peer.enqueue(3, large[0..2]);
    peer.enqueue(3, large);
    try std.testing.expect(peer.receive_paused);
    try std.testing.expectEqual(@as(u64, 2), peer.callbackStats().receive_pauses);
    while (try peer.poll(&output)) |_| {}
    try std.testing.expect(!peer.receive_paused);
    try std.testing.expectEqual(State.new, peer.getState());
}

test "idle polls notice every later callback" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    var output: [16]u8 = undefined;

    try std.testing.expect((try peer.poll(&output)) == null);
    try std.testing.expect(peer.idle_sequence != null);
    peer.enqueue(3, &.{ 0, 42 });
    try std.testing.expectEqualSlices(u8, &.{ 0, 42 }, (try peer.poll(&output)).?.reliable_fragment);

    peer.enqueue(3, &.{ 0, 43 });
    try std.testing.expect((try peer.pollRestricted(&output, true)) == null);
    try std.testing.expectEqualSlices(u8, &.{ 0, 43 }, (try peer.poll(&output)).?.reliable_fragment);
    try std.testing.expect((try peer.poll(&output)) == null);

    peer.enqueue(2, "candidate");
    try std.testing.expectEqualStrings("candidate", (try peer.pollRestricted(&output, true)).?.candidate);
    try std.testing.expect((try peer.pollRestricted(&output, true)) == null);

    Peer.onError(0, null, peer);
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "concurrent producers are never missed by an idle poller and keep channel order" {
    const io = std.testing.io;
    const count = 20_000;
    const peer = try Peer.create(std.testing.allocator, io, .{ .queue_entries = 2 * count + 1 });
    defer peer.destroy();

    const Producer = struct {
        fn run(target: *Peer, tag: u8) !void {
            for (0..count) |i| {
                const sequence: u16 = @intCast(i);
                target.enqueue(tag, &([_]u8{0} ++ std.mem.toBytes(sequence)));
            }
        }
    };
    var reliable = try io.concurrent(Producer.run, .{ peer, 3 });
    defer reliable.cancel(io) catch {};
    var unreliable = try io.concurrent(Producer.run, .{ peer, 4 });
    defer unreliable.cancel(io) catch {};

    var output: [16]u8 = undefined;
    var received = [2]u16{ 0, 0 };
    while (received[0] < count or received[1] < count) {
        const token = peer.wakeup.prepare();
        if (try peer.poll(&output)) |event| {
            const index: usize, const fragment = switch (event) {
                .reliable_fragment => |data| .{ 0, data },
                .unreliable_fragment => |data| .{ 1, data },
                else => return error.UnexpectedEvent,
            };
            try std.testing.expectEqual(received[index], std.mem.bytesToValue(u16, fragment[1..3]));
            received[index] += 1;
            continue;
        }
        try peer.wakeup.wait(io, token, wake.deadline(std.Io.Clock.awake.now(io), 10_000));
        if (!peer.wakeup.signaled(token)) try std.testing.expect(!peer.hasPending(false));
    }
    try reliable.await(io);
    try unreliable.await(io);
    try std.testing.expectEqual(@as(u64, 0), peer.callbackStats().dropped_unreliable_packets);
}

test "default callback queue accepts a maximum-sized signaling event" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();

    const signal = try std.testing.allocator.alloc(u8, maximum_signal_size);
    defer std.testing.allocator.free(signal);
    @memset(signal, 's');

    peer.enqueue(0, signal);
    try std.testing.expectEqual(State.new, peer.getState());
    try std.testing.expectEqual(maximum_signal_size, peer.queue.used_bytes);
}

test "ICE port ranges and bind addresses are validated" {
    const allocator = std.testing.allocator;

    try std.testing.expectError(error.InvalidConfiguration, Peer.create(
        allocator,
        undefined,
        .{ .port_range_begin = 30000 },
    ));
    try std.testing.expectError(error.InvalidConfiguration, Peer.create(
        allocator,
        undefined,
        .{ .port_range_end = 30000 },
    ));
    try std.testing.expectError(error.InvalidConfiguration, Peer.create(
        allocator,
        undefined,
        .{ .port_range_begin = 30010, .port_range_end = 30000 },
    ));
    try std.testing.expectError(error.InvalidConfiguration, Peer.create(
        allocator,
        undefined,
        .{ .bind_address = "" },
    ));
}

test "ICE that fails before ever connecting marks the remote unreachable" {
    for ([_]bool{ false, true }) |connected_first| {
        const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
        defer peer.destroy();
        Peer.onIceState(-1, c.RTC_ICE_CHECKING, peer);
        if (connected_first) Peer.onIceState(-1, c.RTC_ICE_CONNECTED, peer);
        Peer.onIceState(-1, c.RTC_ICE_FAILED, peer);
        try std.testing.expectEqual(!connected_first, peer.iceUnreachable());
    }
}

test "late ICE and channel callbacks leave a closed peer terminal" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    peer.close();
    const ice_state = peer.ice_state;
    const gathering_state = peer.gathering_state;

    Peer.onState(-1, c.RTC_CONNECTED, peer);
    Peer.onIceState(-1, c.RTC_ICE_CONNECTED, peer);
    Peer.onGathered(-1, c.RTC_GATHERING_COMPLETE, peer);
    Peer.onCandidate(-1, "candidate:1 1 udp 1 127.0.0.1 9999 typ host", "0", peer);
    Peer.onDescription(-1, "v=0\r\n", "answer", peer);
    Peer.onBufferedAmountLow(-1, peer);
    Peer.onOpen(-1, peer);
    Peer.onClosed(-1, peer);
    Peer.onError(-1, "late failure", peer);
    peer.close();

    try std.testing.expectEqual(State.closed, peer.getState());
    try std.testing.expectEqual(ice_state, peer.ice_state);
    try std.testing.expectEqual(gathering_state, peer.gathering_state);
    try std.testing.expectEqual(@as(usize, 0), peer.queue.count);
    try std.testing.expectEqual(@as(c_int, -1), peer.id);
}

test "bounded ICE mutations and callback sequences preserve terminal states" {
    const source = "a=candidate:1 1 UDP 1 192.0.2.1 40000 typ host\r\n";
    for (0..source.len) |offset| {
        for ([_]u8{ 0, 10, 13, 32, 58, 127, 255 }) |value| {
            var damaged = source.*;
            damaged[offset] = value;
            _ = hasUsableLocalCandidate(&damaged);
            _ = hasUsableLocalCandidate(damaged[0..offset]);
        }
    }

    var random = std.Random.DefaultPrng.init(0xCA11BAC);
    for (0..16) |_| {
        const peer = try Peer.create(std.testing.allocator, std.testing.io, .{ .queue_entries = 4 });
        defer peer.destroy();
        var data: [256]u8 = undefined;
        for (0..128) |step| {
            const before = peer.getState();
            switch (random.random().uintLessThan(u8, 6)) {
                0 => Peer.onState(0, random.random().uintLessThan(c.rtcState, 6), peer),
                1 => Peer.onIceState(0, random.random().uintLessThan(c.rtcIceState, 7), peer),
                2 => Peer.onGathered(0, random.random().uintLessThan(c.rtcGatheringState, 3), peer),
                3 => Peer.onBufferedAmountLow(0, peer),
                4 => {
                    random.random().bytes(&data);
                    peer.enqueue(3, data[0..random.random().uintLessThan(usize, data.len + 1)]);
                },
                else => Peer.onError(0, null, peer),
            }
            if (before == .failed or before == .closed)
                try std.testing.expectEqual(before, peer.getState());
            try std.testing.expect(peer.queue.count <= peer.queue.entries.len);
            try std.testing.expect(peer.queue.used_bytes <= peer.queue.bytes.len);
            if (step == 64) peer.close();
        }
        try std.testing.expectEqual(State.closed, peer.getState());
    }
}

test "a close hands the ring more than it holds, kept in order and bounded" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{
        .queue_bytes = 2 * maximum_sctp_message,
        .queue_entries = 4,
        .spill_bytes = 2 * maximum_sctp_message,
        .spill_entries = 4,
    });
    defer peer.destroy();

    var output: [16]u8 = undefined;
    var next: u8 = 0;
    for (0..6) |_| {
        peer.enqueue(3, &.{ 0, next });
        next += 1;
    }
    try std.testing.expectEqual(@as(usize, 4), peer.queue.count);
    try std.testing.expectEqual(@as(usize, 2), peer.spill.?.count);
    try std.testing.expect(peer.hasPending(false));
    try std.testing.expectEqual(@as(u8, 0), (try peer.poll(&output)).?.reliable_fragment[1]);
    peer.enqueue(3, &.{ 0, next });
    next += 1;
    try std.testing.expectEqual(@as(usize, 3), peer.spill.?.count);
    for (1..7) |expected| try std.testing.expectEqual(@as(u8, @intCast(expected)), (try peer.poll(&output)).?.reliable_fragment[1]);
    try std.testing.expect((try peer.poll(&output)) == null);
    try std.testing.expect(!peer.hasPending(false));
    peer.enqueue(3, &.{ 0, next });
    try std.testing.expectEqual(@as(usize, 1), peer.queue.count);
    try std.testing.expectEqual(@as(usize, 0), peer.spill.?.count);
    try std.testing.expectEqual(@as(u8, 7), (try peer.poll(&output)).?.reliable_fragment[1]);
    try std.testing.expectEqual(@as(u64, 3), peer.callbackStats().spilled_messages);

    for (0..8) |_| peer.enqueue(3, &.{ 0, 9 });
    try std.testing.expectEqual(State.new, peer.getState());
    peer.enqueue(3, &.{ 0, 9 });
    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expect(peer.drain_queued_on_close);
    try std.testing.expectEqual(@as(u64, 1), peer.callbackStats().spill_overflows);
}

test "receive stays paused while the spill holds data and signals can pause it" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{
        .queue_bytes = 2 * maximum_sctp_message,
        .queue_entries = 4,
        .spill_bytes = 2 * maximum_sctp_message,
        .spill_entries = 4,
    });
    defer peer.destroy();
    var output: [16]u8 = undefined;

    peer.channels_open = true;
    peer.enqueue(3, &.{ 0, 0 });
    peer.enqueue(3, &.{ 0, 1 });
    try std.testing.expect(!peer.receive_paused);
    // A late local candidate takes ring space too, so it has to pause as well.
    peer.enqueue(2, "candidate");
    try std.testing.expect(peer.receive_paused);
    _ = try peer.poll(&output);
    _ = try peer.poll(&output);
    _ = try peer.poll(&output);
    try std.testing.expect(!peer.receive_paused);

    for (2..8) |i| peer.enqueue(3, &.{ 0, @intCast(i) });
    try std.testing.expectEqual(@as(usize, 2), peer.spill.?.count);
    // Draining the ring alone must not resume, or every new fragment lands in the unpaused spill.
    for (2..6) |i| {
        try std.testing.expectEqual(@as(u8, @intCast(i)), (try peer.poll(&output)).?.reliable_fragment[1]);
        try std.testing.expect(peer.receive_paused);
    }
    try std.testing.expectEqual(@as(u8, 6), (try peer.poll(&output)).?.reliable_fragment[1]);
    try std.testing.expect(peer.receive_paused);
    try std.testing.expectEqual(@as(u8, 7), (try peer.poll(&output)).?.reliable_fragment[1]);
    try std.testing.expect(!peer.receive_paused);
}

test "an overflowing spill keeps what it already took, in order" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{
        .queue_bytes = 2 * maximum_sctp_message,
        .queue_entries = 2,
        .spill_bytes = 2 * maximum_sctp_message,
        .spill_entries = 2,
    });
    defer peer.destroy();
    var output: [16]u8 = undefined;

    for (0..6) |i| peer.enqueue(3, &.{ 0, @intCast(i) });
    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expectEqual(@as(u64, 1), peer.callbackStats().spill_overflows);
    for (0..4) |i| try std.testing.expectEqual(@as(u8, @intCast(i)), (try peer.poll(&output)).?.reliable_fragment[1]);
    try std.testing.expectError(error.ConnectionClosed, peer.poll(&output));
}

test "stopping sends waits for one already under way" {
    const io = std.testing.io;
    const peer = try Peer.create(std.testing.allocator, io, .{});
    defer peer.destroy();
    peer.state = .connected;
    _ = peer.acquireSend().?;
    var released = false;
    defer if (!released) peer.releaseSend();

    const Stop = struct {
        fn run(target: *Peer, done: *std.atomic.Value(bool)) void {
            target.stopSends();
            done.store(true, .release);
        }
    };
    var done: std.atomic.Value(bool) = .init(false);
    var stopping = try io.concurrent(Stop.run, .{ peer, &done });
    try std.Io.sleep(io, .fromMilliseconds(50), .awake);
    try std.testing.expect(!done.load(.acquire));
    peer.releaseSend();
    released = true;
    stopping.await(io);
    try std.testing.expect(done.load(.acquire));
    try std.testing.expect(peer.acquireSend() == null);
}

test "signals never spill and a disabled spill fails the peer as before" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{
        .queue_bytes = 2 * maximum_sctp_message,
        .queue_entries = 2,
        .spill_entries = 0,
    });
    defer peer.destroy();
    peer.enqueue(2, "candidate");
    peer.enqueue(3, &.{ 0, 1 });
    peer.enqueue(2, "candidate");
    try std.testing.expectEqual(State.failed, peer.getState());
    try std.testing.expect(peer.spill == null);
}
