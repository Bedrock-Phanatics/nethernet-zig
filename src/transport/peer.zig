const std = @import("std");
const builtin = @import("builtin");

const Queue = @import("../internal/queue.zig").Queue;
const trace = @import("../internal/trace.zig");
const wake = @import("../internal/wakeup.zig");
const Wakeup = wake.Wakeup;
const framing = @import("framing.zig");

const rtc = @import("rtc");
const runtime = @import("runtime.zig");
const ice = @import("ice.zig");
const Channel = rtc.Peer.Channel;
const Runtime = rtc.Runtime;
const Address = rtc.IpAddress;
const reliable_label = "ReliableDataChannel";
const unreliable_label = "UnreliableDataChannel";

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
    interleaving: bool = true,
    connect_timeout_ms: u32 = 30000,
    close_timeout_ms: u32 = 3000,
    maximum_remote_candidates: u16 = 32,
    queue_bytes: usize = maximum_signal_size,
    queue_entries: usize = 512,
    maximum_buffered_send: usize = framing.default_maximum_message_size + framing.maximum_segments,
    buffered_amount_low_threshold: usize = 0,
    maximum_message_size: usize = framing.default_maximum_message_size,
    ice_servers: []const [*:0]const u8 = &.{},
    bind_address: ?[:0]const u8 = null,
    port_range_begin: u16 = 0,
    port_range_end: u16 = 0,
    enable_ice_udp_mux: bool = false,
    ice_udp_mux_shards: u8 = 1,
    disable_trickle: bool = false,
    /// A full-ICE answer goes out with what was gathered by then, once usable. An unanswered STUN server keeps
    /// gathering open for over 20 seconds, longer than a vanilla client waits for the answer. Offers still wait,
    /// so a slow relay allocation isn't left out.
    gathering_timeout_ms: u32 = 3000,
    drop_unreliable_on_pressure: bool = true,
    unreliable_reserve_bytes: usize = framing.maximum_segment_payload + 1,
    unreliable_reserve_entries: usize = 1,
    /// Retained for compatibility. Paused receives stay with SCTP.
    spill_bytes: usize = 1024 * 1024,
    spill_entries: usize = 4096,
};

/// Runs on native threads with the peer locked, so keep it short and never call into the peer from it.
pub const Callback = struct {
    context: *anyopaque,
    call: *const fn (*anyopaque) void,
};

pub const Peer = struct {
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

    var native_trace: std.atomic.Value(bool) = .init(false);
    var timer_mutex: std.atomic.Mutex = .unlocked;
    var timer_settings: SctpTimers = .{};

    fn getTimers() SctpTimers {
        while (!timer_mutex.tryLock()) std.atomic.spinLoopHint();
        defer timer_mutex.unlock();
        return timer_settings;
    }

    pub fn enableNativeTrace() void {
        native_trace.store(true, .release);
    }

    pub fn setNativeThreadPoolSize(count: u32) !void {
        try runtime.setThreadCount(count);
    }

    pub fn setSctpTimers(value: SctpTimers) !void {
        const max_rto = (rtc.SctpConfig{}).timing.rto_max_ms;
        if (value.minimum_retransmit_timeout_ms > max_rto or value.initial_retransmit_timeout_ms > max_rto)
            return error.InvalidConfiguration;
        while (!timer_mutex.tryLock()) std.atomic.spinLoopHint();
        defer timer_mutex.unlock();
        timer_settings = value;
    }

    allocator: std.mem.Allocator,
    io: std.Io,
    options: Options,
    worker: *runtime.Worker,
    handle: Runtime.Handle = undefined,
    connection: *rtc.Connection = undefined,
    servers: ice.Servers,
    arena: std.heap.ArenaAllocator,
    wakeup: Wakeup = .{},
    subscriber: ?*Wakeup = null,
    callback: ?Callback = null,
    idle_sequence: ?Wakeup.Token = null,
    mutex: std.Io.Mutex = .init,
    state: State = .new,
    ice_state: IceState = .new,
    ice_connected: bool = false,
    offerer: bool = false,
    gathered: bool = false,
    description_sent: bool = false,
    gathering_deadline: ?std.Io.Timestamp = null,
    stopping: bool = false,
    closing: bool = false,
    channels: [2]?Channel = .{ null, null },
    opened: [2]bool = .{ false, false },
    segment: usize = 0,
    queue: Queue,
    signal_scratch: []u8 = &.{},
    pauses: u64 = 0,
    drops: u64 = 0,
    remote_description_test_hook: if (builtin.is_test) ?*const fn ([]const u8) void else void = if (builtin.is_test) null else {},

    pub fn create(allocator: std.mem.Allocator, io: std.Io, options: Options) !*Peer {
        if (options.queue_bytes < maximum_sctp_message or options.queue_bytes > std.math.maxInt(u32) - 4096 or
            options.queue_entries < 2 or options.queue_entries > std.math.maxInt(u32) or
            options.maximum_message_size == 0 or options.maximum_message_size > framing.maximum_reliable_message_size or
            options.maximum_buffered_send == 0 or options.maximum_buffered_send > std.math.maxInt(u32) or
            options.ice_servers.len > 64 or
            (options.port_range_begin == 0) != (options.port_range_end == 0) or
            options.port_range_begin > options.port_range_end or
            (options.drop_unreliable_on_pressure and
                (options.unreliable_reserve_bytes > options.queue_bytes or
                    options.unreliable_reserve_entries >= options.queue_entries))) return error.InvalidConfiguration;
        const bind: Address = if (options.bind_address) |addr|
            Address.parse(addr, 0) catch return error.InvalidConfiguration
        else
            .{ .ip6 = .unspecified(0) };
        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const servers = try ice.Servers.init(arena.allocator(), io, options.ice_servers, bind);
        const self = try allocator.create(Peer);
        errdefer allocator.destroy(self);
        const bytes = try allocLazy(allocator, if (builtin.is_test) options.queue_bytes else 64 * 1024);
        errdefer freeLazy(allocator, bytes);
        const entries = try allocator.alloc(Queue.Entry, 128);
        errdefer allocator.free(entries);
        const worker = try runtime.Worker.acquire(io, bind, options);
        errdefer worker.release();
        self.* = .{
            .allocator = allocator,
            .io = io,
            .options = options,
            .worker = worker,
            .queue = try Queue.init(bytes, entries),
            .arena = arena,
            .servers = servers,
        };
        try self.request(.create);
        _ = live_peers.fetchAdd(1, .monotonic);
        return self;
    }

    const Addresses = struct { local: Address, remote: ?Address };
    const Operation = union(enum) {
        create,
        destroy,
        offer,
        snapshot,
        description: struct { text: []const u8, kind: rtc.Peer.DescriptionKind },
        candidate: []const u8,
        addresses: *Addresses,
    };
    const Request = struct {
        task: Runtime.Task = .{ .run = run },
        owner: *Peer,
        op: Operation,
        done: std.Io.Event = .unset,
        result: anyerror!void = {},

        fn run(task: *Runtime.Task, rt: *Runtime) void {
            const req: *Request = @fieldParentPtr("task", task);
            req.result = req.owner.execute(rt, req.op);
            req.done.set(req.owner.io);
        }
    };

    // The worker borrows the request and its slices until completion, even on cancellation.
    fn request(self: *Peer, op: Operation) !void {
        var req: Request = .{ .owner = self, .op = op };
        self.worker.rt.post(&req.task);
        req.done.waitUncancelable(self.io);
        return req.result;
    }

    fn attach(self: *Peer, rt: *Runtime) !void {
        const opts = self.options;
        const limit = @min(opts.maximum_buffered_send, (std.math.maxInt(u32) / 2) - 64 * 1024);
        const budget: u32 = @intCast(@max(1 << 20, 2 * (limit + 64 * 1024)));
        var sctp: rtc.SctpConfig = .{ .send_buffer = budget, .interleaving = opts.interleaving };
        const settings = getTimers();
        if (settings.minimum_retransmit_timeout_ms != 0) sctp.timing.rto_min_ms = settings.minimum_retransmit_timeout_ms;
        if (settings.initial_retransmit_timeout_ms != 0) sctp.timing.rto_initial_ms = settings.initial_retransmit_timeout_ms;
        if (settings.delayed_ack_ms != 0) sctp.delayed_ack_ms = @intCast(@max(settings.delayed_ack_ms, 0));
        self.handle = try rt.createPeer(.{
            .certificate = &self.worker.certificate,
            .candidate_policy = if (opts.disable_trickle) .complete else .trickle,
            .seed = undefined,
            .ice = .{ .stun_servers = self.servers.stun, .turn_servers = self.servers.turn, .max_remote_candidates = opts.maximum_remote_candidates },
            .sctp = sctp,
            .max_message_size = maximum_sctp_message,
            .max_channels = 3,
            .connect_timeout_ms = opts.connect_timeout_ms,
            .close_timeout_ms = opts.close_timeout_ms,
        }, .{ .context = self, .dedicated_socket = !opts.enable_ice_udp_mux, .port_range_begin = opts.port_range_begin, .port_range_end = opts.port_range_end });
        errdefer rt.destroyPeer(self.handle);
        self.connection = try rt.attach(self.handle, .{
            .notify = .{ .context = self, .call = onWake },
            .send_queue = budget,
            .initial_send_queue = @min(budget, 1 << 20),
            .receive_queue = @intCast(opts.queue_bytes + 4096),
            .receive_messages = @intCast(opts.queue_entries),
            .reliable_reserve_bytes = if (opts.drop_unreliable_on_pressure) @intCast(opts.unreliable_reserve_bytes) else 0,
            .reliable_reserve_messages = if (opts.drop_unreliable_on_pressure) @intCast(opts.unreliable_reserve_entries) else 0,
            .channel_limit = @intCast(opts.maximum_buffered_send),
        });
    }

    fn execute(self: *Peer, rt: *Runtime, op: Operation) !void {
        if (op == .create) return self.attach(rt);
        if (op == .destroy) return rt.destroyPeer(self.handle);
        const p = rt.peer(self.handle) orelse return error.ConnectionClosed;
        switch (op) {
            .create, .destroy => unreachable,
            .addresses => |out| out.* = .{ .local = rt.peerAddress(self.handle).?, .remote = p.stats().selected_remote },
            .candidate => |line| try p.addRemoteCandidate(line),
            .offer => {
                const reliable = try p.createChannel(.{ .label = reliable_label });
                const unreliable = try p.createChannel(.{ .label = unreliable_label, .ordered = false, .max_retransmits = 0 });
                self.mutex.lockUncancelable(self.io);
                self.offerer = true;
                self.channels = .{ reliable, unreliable };
                self.mutex.unlock(self.io);
                try self.describe(p, .offer);
            },
            .description => |desc| {
                try p.setRemoteDescription(rt.now(), desc.kind, desc.text);
                if (desc.kind == .offer) try self.describe(p, .answer);
            },
            .snapshot => try self.describe(p, .snapshot),
        }
    }

    fn describe(self: *Peer, p: *rtc.Peer, kind: enum { offer, answer, snapshot }) !void {
        var buffer: [64 * 1024]u8 = undefined;
        var writer: std.Io.Writer = .fixed(&buffer);
        const now = self.worker.rt.now();
        switch (kind) {
            .offer => try p.createOffer(now, &writer),
            .answer => try p.createAnswer(now, &writer),
            .snapshot => try p.writeLocalDescription(&writer),
        }
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.description_sent) return;
        const offerer = self.offerer;
        if (self.options.disable_trickle and kind != .snapshot and !self.gathered) {
            if (kind == .answer) self.gathering_deadline = std.Io.Clock.awake.now(self.io).addDuration(.fromMilliseconds(self.options.gathering_timeout_ms));
            return;
        }
        const sdp = writer.buffered();
        if (self.options.disable_trickle and !hasUsableLocalCandidate(sdp)) return error.NoLocalIceCandidate;
        try self.queue.push(if (offerer) 0 else 1, sdp);
        self.description_sent = true;
        self.gathering_deadline = null;
        self.notify();
    }

    fn onWake(context: *anyopaque) void {
        const self: *Peer = @ptrCast(@alignCast(context));
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.notify();
    }

    pub fn handleEvent(self: *Peer, p: *rtc.Peer, event: rtc.Peer.Event) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.state == .failed or self.state == .closed) return;
        if (self.options.trace or native_trace.load(.acquire)) std.debug.print("nethernet rtc: {s}\n", .{@tagName(event)});
        self.processEvent(p, event) catch {
            self.state = .failed;
            p.abort();
        };
        self.notify();
    }

    fn processEvent(self: *Peer, p: *rtc.Peer, event: rtc.Peer.Event) !void {
        switch (event) {
            .candidate => |candidate| {
                if (self.options.disable_trickle or !self.description_sent) return;
                var text: [512]u8 = undefined;
                var out: std.Io.Writer = .fixed(&text);
                try rtc.sdp.formatCandidate(&candidate, &out);
                try self.queue.push(2, out.buffered());
            },
            .gathering_complete => self.gathered = true,
            .ice_state => |state| {
                self.ice_state = switch (state) {
                    .new => .new,
                    .checking => .checking,
                    .connected => .connected,
                    .disconnected => .disconnected,
                    .failed => .failed,
                    .closed => .closed,
                };
                if (state == .connected) {
                    self.ice_connected = true;
                    if (self.state == .disconnected) self.state = .connected;
                } else if (state == .disconnected and self.state == .connected) self.state = .disconnected;
            },
            .connected => self.state = .connected,
            .channel_open => |ch| {
                const info = p.channelInfo(ch) orelse return error.InvalidChannel;
                const i = try channelIndex(info);
                if (self.opened[i] or (self.channels[i] != null and !same(self.channels[i].?, ch))) return error.InvalidChannel;
                const limit = p.remoteMaxMessageSize() orelse return error.InvalidState;
                if (limit == 1) return error.InvalidState;
                self.segment = if (limit == 0) framing.maximum_segment_payload else @intCast(@min(limit, maximum_sctp_message) - 1);
                try p.setBufferedAmountLowThreshold(ch, self.options.buffered_amount_low_threshold);
                self.channels[i] = ch;
                self.opened[i] = true;
            },
            .channel_closed => self.state = .closed,
            .closed => |reason| self.state = if (reason == .closed) .closed else .failed,
            .buffered_amount_low => {},
            .message => unreachable,
        }
    }

    fn same(a: Channel, b: Channel) bool {
        return a.index == b.index and a.generation == b.generation;
    }

    fn channelIndex(info: rtc.Peer.ChannelInfo) !usize {
        if (info.protocol.len != 0 or info.max_lifetime_ms != null) return error.InvalidChannel;
        if (std.mem.eql(u8, info.label, reliable_label) and info.ordered and info.max_retransmits == null) return 0;
        if (std.mem.eql(u8, info.label, unreliable_label) and !info.ordered and info.max_retransmits == 0) return 1;
        return error.InvalidChannel;
    }

    pub fn offer(self: *Peer) !void {
        self.mutex.lockUncancelable(self.io);
        if (self.state != .new) {
            self.mutex.unlock(self.io);
            return error.InvalidState;
        }
        self.state = .connecting;
        self.mutex.unlock(self.io);
        errdefer self.close();
        try self.request(.offer);
    }

    pub fn remoteDescription(self: *Peer, sdp: []const u8, kind: rtc.Peer.DescriptionKind) !void {
        if (builtin.is_test) if (self.remote_description_test_hook) |hook| hook(sdp);
        self.mutex.lockUncancelable(self.io);
        const valid = self.state == if (kind == .offer) State.new else State.connecting;
        if (valid) self.state = .connecting;
        self.mutex.unlock(self.io);
        if (!valid) return error.InvalidState;
        errdefer self.close();
        try self.request(.{ .description = .{ .text = sdp, .kind = kind } });
    }

    pub fn remoteCandidate(self: *Peer, line: []const u8) !void {
        if (line.len > 16384 or std.mem.indexOfScalar(u8, line, 0) != null) return error.MalformedSignal;
        try self.request(.{ .candidate = line });
    }

    pub fn close(self: *Peer) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping) return;
        self.stopping = true;
        self.state = .closed;
        self.connection.abort();
        self.notify();
    }

    pub fn shutdown(self: *Peer) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.closing or self.stopping) return;
        self.closing = true;
        self.connection.close();
        self.notify();
    }

    pub fn closeGracefully(self: *Peer, timeout_ms: u32) !void {
        if (timeout_ms == 0) return error.InvalidConfiguration;
        const deadline = wake.deadline(std.Io.Clock.awake.now(self.io), timeout_ms);
        self.shutdown();
        defer self.close();
        while (true) {
            const token = self.wakeup.prepare();
            const state = self.getState();
            if (state == .closed or state == .failed) {
                const stats = self.connection.stats();
                if (stats.terminal_reason == .timeout) return error.Timeout;
                if (state == .failed or stats.abandoned != 0 or
                    (stats.terminal_reason != null and stats.terminal_reason != .closed)) return error.WebRtcFailure;
                return;
            }
            if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline.deadline.raw.nanoseconds) return error.Timeout;
            try self.wakeup.wait(self.io, token, deadline);
        }
    }

    pub fn destroy(self: *Peer) void {
        self.close();
        self.request(.destroy) catch unreachable;
        self.worker.release();
        _ = self.callbackStats();
        self.connection.release();
        self.arena.deinit();
        _ = live_peers.fetchSub(1, .monotonic);
        self.allocator.free(self.signal_scratch);
        freeLazy(self.allocator, self.queue.bytes);
        self.allocator.free(self.queue.entries);
        self.allocator.destroy(self);
    }

    pub fn getState(self: *Peer) State {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if ((self.state == .connected or self.state == .disconnected) and self.connection.stats().ended) return .closed;
        return self.state;
    }

    pub fn ready(self: *Peer) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.readyLocked();
    }

    fn readyLocked(self: *Peer) bool {
        return (self.state == .connected or self.state == .disconnected) and self.opened[0] and self.opened[1] and !self.closing;
    }

    pub fn iceUnreachable(self: *Peer) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return !self.ice_connected and self.ice_state == .failed;
    }

    pub fn callbackStats(self: *Peer) CallbackStats {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const stats = self.connection.stats();
        if (stats.receive_pauses != self.pauses) _ = receive_pauses_total.fetchAdd(stats.receive_pauses - self.pauses, .monotonic);
        if (stats.dropped_unreliable != self.drops) _ = dropped_unreliable_total.fetchAdd(stats.dropped_unreliable - self.drops, .monotonic);
        self.pauses = stats.receive_pauses;
        self.drops = stats.dropped_unreliable;
        return .{ .dropped_unreliable_packets = stats.dropped_unreliable, .receive_pauses = stats.receive_pauses, .spilled_messages = 0, .spill_overflows = 0, .queue_high_water_bytes = stats.peak_bytes, .queue_high_water_entries = stats.peak_messages };
    }

    pub fn diagnostics(self: *Peer) Diagnostics {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return .{ .ice_state = if (self.stopping) .closed else self.ice_state, .gathering_state = if (self.gathered) .complete else if (self.state == .new) .new else .in_progress, .reliable = self.channelDiagnostics(0), .unreliable = self.channelDiagnostics(1) };
    }

    fn channelDiagnostics(self: *Peer, i: usize) ChannelDiagnostics {
        if (self.state == .closed or self.state == .failed) return .{ .state = .closed, .buffered_outgoing_bytes = null };
        const ch = self.channels[i] orelse return .{ .state = .unavailable, .buffered_outgoing_bytes = null };
        return .{ .state = if (self.opened[i]) .open else .connecting, .buffered_outgoing_bytes = self.connection.bufferedAmountOf(ch) };
    }

    pub fn bufferedAmount(self: *Peer) !usize {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.stopping) return error.ConnectionClosed;
        var amount: usize = 0;
        for (self.channels) |maybe| if (maybe) |ch| {
            amount += self.connection.bufferedAmountOf(ch);
        };
        return amount;
    }

    pub fn unackedAmount(self: *Peer) usize {
        return self.connection.stats().unacknowledged;
    }

    pub fn selectedIceAddresses(self: *Peer, local: []u8, remote: []u8) !?SelectedIceAddresses {
        if (local.len == 0 or remote.len == 0) return error.InvalidConfiguration;
        if (self.getState() == .closed) return null;
        var addresses: Addresses = undefined;
        try self.request(.{ .addresses = &addresses });
        const selected = addresses.remote orelse return null;
        return .{ .local = try std.fmt.bufPrint(local, "{f}", .{addresses.local}), .remote = try std.fmt.bufPrint(remote, "{f}", .{selected}) };
    }

    fn descriptionDue(self: *Peer) bool {
        if (!self.options.disable_trickle or self.description_sent or self.state == .new) return false;
        if (self.gathered) return true;
        const deadline = self.gathering_deadline orelse return false;
        return std.Io.Clock.awake.now(self.io).nanoseconds >= deadline.nanoseconds;
    }

    pub fn gatheringDeadline(self: *Peer) std.Io.Timeout {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const deadline = self.gathering_deadline orelse return .none;
        return .{ .deadline = .{ .raw = deadline, .clock = .awake } };
    }

    pub fn needsNegotiationBuffer(self: *Peer) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return !self.gathered or self.queue.count != 0 or self.descriptionDue();
    }

    pub fn hasPending(self: *Peer, signals_only: bool) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.queue.count != 0 or self.descriptionDue() or self.state == .closed or self.state == .failed or
            (!signals_only and self.connection.hasPending());
    }

    pub fn poll(self: *Peer, output: []u8) !?Event {
        return self.pollRestricted(output, false);
    }

    pub fn pollRestricted(self: *Peer, output: []u8, signals_only: bool) !?Event {
        const event = try self.pollWithin(output, signals_only, output.len) orelse return null;
        switch (event) {
            .reliable_fragment, .unreliable_fragment => |data| {
                if (output.ptr != data.ptr) @memcpy(output[0..data.len], data);
                return if (event == .reliable_fragment) .{ .reliable_fragment = output[0..data.len] } else .{ .unreliable_fragment = output[0..data.len] };
            },
            else => return event,
        }
    }

    pub fn pollBorrowed(self: *Peer, signals_only: bool) !?Event {
        return self.pollWithin(null, signals_only, std.math.maxInt(usize));
    }

    fn pollWithin(self: *Peer, destination: ?[]u8, signals_only: bool, limit: usize) !?Event {
        self.mutex.lockUncancelable(self.io);
        if (self.descriptionDue() and !self.stopping) {
            self.mutex.unlock(self.io);
            try self.request(.snapshot);
            self.mutex.lockUncancelable(self.io);
        }
        defer self.mutex.unlock(self.io);
        if (self.stopping or self.state == .failed) return error.ConnectionClosed;
        if (self.queue.count == 0 and self.gathered and self.signal_scratch.len != 0) {
            self.allocator.free(self.signal_scratch);
            self.signal_scratch = &.{};
        }
        if (self.queue.count != 0) {
            const output = destination orelse blk: {
                const len = self.queue.entries[self.queue.head].len;
                if (len > self.signal_scratch.len)
                    self.signal_scratch = try self.allocator.realloc(self.signal_scratch, len);
                break :blk self.signal_scratch;
            };
            const entry = (try self.queue.pop(output)).?;
            if (entry.tag < 2) uppercaseLocalFingerprintDigests(output[0..entry.data.len]);
            return switch (entry.tag) {
                0 => .{ .offer = entry.data },
                1 => .{ .answer = entry.data },
                2 => .{ .candidate = entry.data },
                3 => .{ .reliable_fragment = entry.data },
                4 => .{ .unreliable_fragment = entry.data },
                else => unreachable,
            };
        }
        if (!signals_only) {
            while (try self.connection.receiveWithin(limit)) |event| switch (event) {
                .message => |msg| {
                    if (!msg.binary) return error.MalformedFragment;
                    if (self.channels[0]) |ch| if (same(ch, msg.channel)) return .{ .reliable_fragment = msg.data };
                    if (self.channels[1]) |ch| if (same(ch, msg.channel)) return .{ .unreliable_fragment = msg.data };
                    return error.InvalidChannel;
                },
                .closed, .channel_closed => return error.ConnectionClosed,
                else => {},
            };
            self.idle_sequence = self.wakeup.prepare();
        }
        if (self.state == .closed) return error.ConnectionClosed;
        return null;
    }

    pub fn send(self: *Peer, data: []const u8, reliability: framing.Reliability, _: []u8) !void {
        self.mutex.lockUncancelable(self.io);
        if (!self.readyLocked()) {
            self.mutex.unlock(self.io);
            return error.InvalidState;
        }
        const segment = self.segment;
        const ch = self.channels[@backingInt(reliability)].?;
        self.mutex.unlock(self.io);
        try framing.validateMessageSize(data.len, reliability, self.options.maximum_message_size, segment);
        if (data.len == 0) return;
        const count = (data.len - 1) / segment + 1;
        var prefixes: [framing.maximum_segments]u8 = undefined;
        var batch: [framing.maximum_segments]rtc.Connection.Parts = undefined;
        for (batch[0..count], 0..) |*part, i| {
            prefixes[i] = @intCast(count - i - 1);
            part.* = .{ .prefix = prefixes[i..][0..1], .payload = data[i * segment .. @min(data.len, (i + 1) * segment)] };
        }
        self.connection.sendBatchParts(ch, batch[0..count], true) catch |err| switch (err) {
            error.WouldBlock => return error.Backpressure,
            error.InvalidChannel, error.Closed => return error.InvalidState,
            else => return err,
        };
    }
};

test "SCTP timer overrides respect the retransmission ceiling" {
    try std.testing.expectError(error.InvalidConfiguration, Peer.setSctpTimers(.{ .minimum_retransmit_timeout_ms = 10001 }));
    try std.testing.expectError(error.InvalidConfiguration, Peer.setSctpTimers(.{ .initial_retransmit_timeout_ms = 10001 }));
}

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

test "graceful close handles an empty native buffer and repeated close" {
    const peer = try Peer.create(std.testing.allocator, std.testing.io, .{});
    defer peer.destroy();
    try peer.closeGracefully(100);
    try peer.closeGracefully(100);
    peer.close();
    peer.close();
    try std.testing.expectEqual(State.closed, peer.getState());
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
