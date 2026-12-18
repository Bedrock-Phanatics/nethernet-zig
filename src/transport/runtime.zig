const std = @import("std");
const builtin = @import("builtin");
const rtc = @import("rtc");
const ice = @import("ice.zig");
const transport = @import("peer.zig");
const alloc = std.heap.c_allocator;

var mutex: std.Io.Mutex = .init;
var pools: ?*Pool = null;
var thread_count: std.atomic.Value(u32) = .init(0);

pub fn setThreadCount(n: u32) !void {
    if (n == 0 or n > 64) return error.InvalidConfiguration;
    thread_count.store(n, .release);
}

const Pool = struct {
    next: ?*Pool,
    io: std.Io,
    bind: rtc.IpAddress,
    last_port: u16,
    mux: bool,
    runtimes: []rtc.Runtime,
    workers: []Worker,
    refs: usize = 0,
    cursor: usize = 0,

    fn create(io: std.Io, address: rtc.IpAddress, last_port: u16, mux: bool, shards: u8) !*Pool {
        const requested = thread_count.load(.acquire);
        const count = if (mux)
            shards
        else if (requested == 0) @min(std.Thread.getCpuCount() catch 1, 4) else requested;
        const pool = try alloc.create(Pool);
        errdefer alloc.destroy(pool);
        const workers = try alloc.alloc(Worker, count);
        errdefer alloc.free(workers);
        const runtimes = try alloc.alloc(rtc.Runtime, count);
        errdefer alloc.free(runtimes);
        pool.* = .{ .next = pools, .io = io, .mux = mux, .bind = address, .last_port = last_port, .workers = workers, .runtimes = runtimes };
        var hosts: [16]rtc.IpAddress = undefined;
        var config: rtc.Runtime.Config = .{ .bind = address, .host_addresses = ice.hosts(address, &hosts) };
        var initialized: usize = 0;
        errdefer for (runtimes[0..initialized]) |*rt| rt.deinit();
        if (mux) {
            while (true) {
                const result = if (count > 1) rtc.Runtime.initShards(runtimes, alloc, io, config) else runtimes[0].init(alloc, io, config);
                result catch |err| {
                    if (err != error.AddressInUse or config.bind.getPort() >= last_port) return err;
                    config.bind.setPort(config.bind.getPort() + 1);
                    continue;
                };
                break;
            }
            initialized = count;
        } else {
            for (runtimes) |*rt| {
                try rt.init(alloc, io, config);
                initialized += 1;
            }
        }
        var running: usize = 0;
        errdefer for (workers[0..running]) |*worker| worker.stop();
        for (workers, runtimes) |*worker, *rt| {
            worker.* = .{ .pool = pool, .rt = rt };
            var seed: [32]u8 = undefined;
            try io.randomSecure(&seed);
            var csprng: std.Random.DefaultCsprng = .init(seed);
            try worker.certificate.generate(csprng.random());
            errdefer worker.certificate.deinit();
            worker.thread = try std.Thread.spawn(.{}, Worker.run, .{worker});
            running += 1;
        }
        pools = pool;
        return pool;
    }

    fn take(pool: *Pool) *Worker {
        const worker = &pool.workers[pool.cursor];
        pool.cursor = (pool.cursor + 1) % pool.workers.len;
        pool.refs += 1;
        return worker;
    }
};

pub const Worker = struct {
    pool: *Pool,
    rt: *rtc.Runtime,
    certificate: rtc.Certificate = undefined,
    thread: std.Thread = undefined,
    stopped: std.atomic.Value(bool) = .init(false),

    pub fn acquire(io: std.Io, bind: rtc.IpAddress, options: transport.Options) !*Worker {
        var address = bind;
        const mux = options.enable_ice_udp_mux;
        const shards = options.ice_udp_mux_shards;
        if (shards == 0 or shards > rtc.Runtime.Shard.max or
            (shards > 1 and (builtin.os.tag != .linux or !mux))) return error.InvalidConfiguration;
        if (mux) address.setPort(options.port_range_begin);
        const last = if (mux) options.port_range_end else 0;
        mutex.lockUncancelable(io);
        defer mutex.unlock(io);
        var it = pools;
        while (it) |pool| : (it = pool.next) {
            if (pool.io.userdata == io.userdata and pool.io.vtable == io.vtable and
                pool.bind.eql(&address) and pool.mux == mux and pool.last_port == last)
            {
                if (mux and pool.workers.len != shards) return error.InvalidConfiguration;
                return pool.take();
            }
        }
        return (try Pool.create(io, address, last, mux, shards)).take();
    }

    pub fn release(worker: *Worker) void {
        const pool = worker.pool;
        const io = pool.io;
        mutex.lockUncancelable(io);
        defer mutex.unlock(io);
        pool.refs -= 1;
        if (pool.refs != 0) return;
        var link = &pools;
        while (link.*.? != pool) link = &link.*.?.next;
        link.* = pool.next;
        for (pool.workers) |*w| w.stop();
        for (pool.runtimes) |*rt| rt.deinit();
        alloc.free(pool.workers);
        alloc.free(pool.runtimes);
        alloc.destroy(pool);
    }

    fn stop(worker: *Worker) void {
        worker.stopped.store(true, .release);
        worker.rt.wake();
        worker.thread.join();
        worker.certificate.deinit();
    }

    fn run(worker: *Worker) void {
        const rt = worker.rt;
        while (!worker.stopped.load(.acquire)) {
            rt.poll(null) catch |err| {
                std.log.warn("RTC poll failed ({t})", .{err});
                std.Io.sleep(worker.pool.io, .fromMilliseconds(10), .awake) catch {};
            };
            while (rt.pollEvent()) |event| {
                const owner: *transport.Peer = @ptrCast(@alignCast(event.context.?));
                owner.handleEvent(rt.peer(event.peer).?, event.event);
            }
        }
    }
};
