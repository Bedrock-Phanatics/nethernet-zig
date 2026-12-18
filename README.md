# NetherNet

A Zig implementation of Minecraft Bedrock's NetherNet transport, built on
[rtc-zig](https://github.com/TrixNEW/rtc-zig).

Vanilla Bedrock over Microsoft signaling and TURN remains a release gate for this backend.

## Build

Use Zig 0.17.0 on x86_64 Linux or Windows. Zig builds the pinned rtc-zig
and Mbed TLS dependencies. Use `-Dlocal-rtc=true` for a sibling rtc-zig checkout. No external WebRTC
installation is needed. The deprecated `-Dnative-prefix` option is ignored.

```sh
zig build -Doptimize=ReleaseSafe
```

## Usage

```zig
var authority = nethernet.identity_issuer.Authority.init(gpa, io);
defer authority.deinit();
try authority.refresh();

const listener = try nethernet.EndpointListener.listen(gpa, io, address, .{
    .connection = .{
        .server_identity_key = try nethernet.identity_file.loadOrCreate(io, gpa, "identity.der"),
        .verify_client = authority.verifier(),
    },
    .status_provider = .{ .context = &status, .get = Status.get },
});
defer listener.destroy();

const connection = try listener.accept();
defer connection.destroy();

const message = try connection.receive();
try connection.send(message.data, message.reliability);
```

Keep the identity file across restarts so players only confirm the server once.

A dial fails with `error.NoAnswer` when no answer arrives within `negotiation_timeout_ms` of sending the
offer (10 seconds, like vanilla), and with `error.IceConnectFailed` when ICE never finds a path, so a
caller can fall back to another transport. HTTP joins the server refuses fail with `error.Forbidden`,
`error.ServiceUnavailable` or `error.HttpFailure`. Once the remote description is set, ICE, DTLS and SCTP
get `connection_timeout_ms` (15 seconds, a vanilla client's ICE window), and `request_timeout_ms` (20
seconds) bounds a whole HTTP join. LAN hosts send their candidates in the answer, as vanilla hosts do.
Like vanilla, LAN answers carry no identity and drop their last candidates to stay within the 1140 bytes
a discovery message declares, since Xbox consoles lose an answer split into IP fragments. go-nethernet before
its LAN fit change rejects such answers; `LanListenerOptions.sign_answers` signs them for those clients. Without
`verify_server`, `dialLan` accepts an answer without an identity, and still verifies one that has it.


| API | Purpose |
| --- | --- |
| `EndpointListener` | HTTP signaling server, `accept` returns established connections |
| `dialEndpoint` | Connects to an HTTP signaling server |
| `probeEndpoint` | Optional vanilla `GET /v1/join` probe, returns the server status |
| `LanListener`, `dialLan` | LAN discovery and signaling, including 26.70 reliable messages |
| `Connection` | `send`, `receive`, `poll`, `wait`, `shutdown`, `closeGracefully`, `bufferedAmount`, `diagnostics` |
| `Wakeup` | One wait across many connections via `connection.peer.subscribe` |
| `Callback` | `connection.setCallback` runs a function instead, for hosts with their own scheduler |
| `identity_issuer.Authority` | Verifies client identities against Minecraft's keys |
| `Peer.setNativeThreadPoolSize` | Native worker count, at most four by default |
| `Peer.setSctpTimers` | Process-wide SCTP retransmission and acknowledgement timers for peers created afterwards |

Messages returned by `receive` and `poll` are borrowed until the next call. Poll a connection from
one thread. A callback may run on the runtime worker or the calling thread under
the peer lock. Only signal your own consumer from it. After `setCallback(null)` returns,
no callback is running. `shutdown` requests graceful close and `closeGracefully` waits
up to the configured deadline. `close` aborts immediately and can discard pending sends.
Stop all users of a connection before calling `destroy`.

`EndpointListener` caps concurrent negotiations and open HTTP connections per client IP with
`maximum_negotiations_per_address` (4) and `maximum_connections_per_address` (8), null lifts them.
IPv6 clients count per /64 and loopback is exempt. Forwarding headers aren't trusted, so behind a remote
reverse proxy every client shares its address and these caps should be lifted.

 `request_read_timeout_ms` bounds how long a request may take to arrive. An offer has to look like a data channel
description, refused with 400, before it takes a slot. Joins that fail fast, such as one with a bad identity, never hold
a slot for long, so an address may also have only `maximum_joins_per_second_per_address` (4) offers a second checked
once a burst of `join_burst_per_address` (16) is spent, refused with 429 and lifted along with
`maximum_negotiations_per_address`, and all addresses share `maximum_joins_per_second` (128) checks, refused with 503.
A join that reaches `accept` gives both tokens back, so players behind one carrier NAT or a proxy reconnecting at once
are only bounded by the negotiation caps. An offer has to pass its identity check before the answer is signed or a native
peer is created. `listener.metrics()` returns
totals and current counts, with rejections by `EndpointListenerRejection` reason, and is cheap enough to sample often.

`LanListener` accepts at most `maximum_offers_per_second` new offers and, since senders choose their network IDs,
counts pending offers by source address too with `maximum_negotiations_per_address` (4). An offer that doesn't look
like a data channel description is dropped without spending that budget, and one that does has its identity checked
before its peer is created. A connection ignores a repeated offer or answer instead of failing. Discovery
replies cost a token per started KiB, 64 a second overall and 4 a second per destination after a burst of 8, so a
spoofed request can't aim the port at one host, and a full `maximum_servers` table forgets the peer heard from least
recently. A `Discovery` that only answers can set `keep_responses = false`. `Authority.verifier()` downloads Minecraft's keys when it meets an unknown one,
while `cachedVerifier()` never waits and refreshes in the background, for threads that serve other
connections. Set `allow_anonymous = true` to accept clients without an identity, for testing.

`Connection.processStats()` adds up live peers, queue pressure and reassembly memory across the process.
`Connection.setReassemblyBudget` caps what all connections together hold for partly received messages, 1 GiB by
default, and a connection whose next fragment would pass it fails with `error.ReassemblyBudgetExceeded`.

Reliable fragments enter the send queue together. On `error.Backpressure` retry the
whole message after the connection wakes. A message that can never fit the
configured send limit returns `error.MessageTooLarge`. Unreliable sends are limited to one
NetherNet segment. Slow readers apply SCTP flow control through a bounded receive
queue. The old spill settings and counters are retained for source compatibility.
DTLS verifies the remote certificate against the SDP fingerprint.

## Networking

| Port | Protocol | Purpose |
| --- | --- | --- |
| 19132 | TCP | HTTP signaling |
| Negotiated | UDP | WebRTC, fixed with `port_range_begin`/`port_range_end` |
| 7551 | UDP | LAN discovery |

Like vanilla, a LAN host holds 7551 alone, since a shared port hands each unicast signal to just one of its
sockets. A second host on the machine gets `error.AddressInUse`, and a client can bind port 0 instead.

Connections use dedicated UDP sockets by default. Workers share an RTC runtime
and certificate across peers with compatible settings. Enable `enable_ice_udp_mux`
to share one port and worker. Linux also supports opt-in `ice_udp_mux_shards`
for a shared port across workers. Test NAT port reuse before enabling sharding.
Configure UDP STUN and up to four usable UDP TURN servers in `ice_servers`. TCP and TLS relays are
unsupported. Include a UDP alternative when using Microsoft relay lists.

A server behind NAT only gathers its private addresses. A STUN server in `ice_servers` finds the public
mapping, and answers stop waiting on gathering after `gathering_timeout_ms`, 3 seconds by default, so an
unanswered one can't run past the 10 seconds a vanilla client waits. Where the NAT is a fixed 1:1 or port
forward and STUN isn't wanted, `advertise_addresses` on the endpoint listener names the public IP literals:

```zig
.{
    .connection = .{ .native = .{ .port_range_begin = 19200, .port_range_end = 19263 } },
    .advertise_addresses = &.{ "203.0.113.7", "2001:db8::7" },
}
```

Each becomes a server-reflexive candidate beside the gathered ones, unless one already offers it, on the ICE
socket's own port. External ports must be forwarded unchanged, `-p 19200-19263:19200-19263/udp` above. Each
connection holds one port of the range, the mux shares a single one. A family with no gathered socket is
skipped. Hostnames and ports are refused, and nothing is taken from request headers.

## Examples

```sh
zig build
./zig-out/bin/minecraft --trace   # listen for a vanilla client on port 19132
./zig-out/bin/server              # echo server for ./zig-out/bin/client
```

## Tests

```sh
zig build test
zig build test-integration -Doptimize=ReleaseSafe
zig build fuzz
zig build stress -Doptimize=ReleaseFast -- --connections 100 --duration-ms 10000
zig build bench-join -Doptimize=ReleaseFast  # join latency, alone and under a junk flood
sh tests/interop/run.sh            # needs Go
```

`tools/stress-diagnostics.sh tsan|valgrind` runs the stress harness under sanitizers
on Linux, `perf` and `massif` profile its CPU and native heap, or the integration tests with `NETHERNET_DIAGNOSTICS_STEP=test-integration`. `tools/bench-server.sh` measures a server, such as
`zig-out/bin/nethernet-echo` from `zig build echo-install`, against go-nethernet clients from another process.
`tools/bench-matrix.sh` runs the stress workloads against separately named stress binaries, alternating them so drift
affects each alike.

## License

Apache-2.0. Native dependencies are listed in [NOTICE](NOTICE).
