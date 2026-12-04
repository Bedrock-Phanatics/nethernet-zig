const std = @import("std");
const build_options = @import("build_options");
const core = @import("nethernet_core");
const discovery = core.discovery_codec;
const framing = core.framing;
const Signal = core.Signal;
const ServerData = core.ServerData;
const identity = core.identity;
const sdp_identity = core.sdp_identity;
const identity_file = core.identity_file;

pub fn exercise(input: []u8) void {
    var scratch: [4096]u8 = undefined;
    const codec = discovery.Codec.init();
    _ = codec.decode(input, &scratch) catch {};
    _ = Signal.parse(input) catch {};
    _ = core.signal.plausibleDescription(input);
    _ = std.http.Server.Request.Head.parse(input) catch {};
    _ = ServerData.decode(input) catch {};
    var decoder = framing.Reassembler.init(&scratch, .reliable);
    var offset: usize = 0;
    while (offset < input.len) {
        const len: usize = @min(@as(usize, input[offset]) + 1, input.len - offset);
        _ = decoder.push(input[offset..][0..len]) catch {};
        offset += len;
    }
    _ = discovery.decodePayload(input) catch {};

    const allocator = std.testing.allocator;
    if (identity.decode64(allocator, input)) |decoded| {
        allocator.free(decoded);
    } else |_| {}

    if (identity.parse(allocator, input)) |parsed| {
        parsed.deinit();
    } else |_| {}

    if (core.identity_issuer.Keys.init(allocator, input, "https://issuer.test/", "test-audience")) |keys| {
        defer keys.deinit();
        _ = keys.verify(allocator, input, 1000) catch {};
    } else |_| {}

    if (sdp_identity.fingerprintPayload(allocator, input)) |payload| {
        allocator.free(payload);
    } else |_| {}

    _ = identity_file.decode(input) catch {};

    _ = core.advertise.Addresses.parse(&.{input}) catch {};
    addCandidates(input);

    for ([_]identity.IdentityKind{ .server, .client }) |kind| {
        _ = identity.claimPublicKey(allocator, input, 1000, kind) catch {};
        if (sdp_identity.verify(allocator, input, 1000, kind, null)) |_| {} else |_| {}
    }

    if (Signal.parse(input)) |signal| {
        var buffer: [8192]u8 = undefined;
        if (signal.encode(&buffer)) |encoded| {
            const reparsed = Signal.parse(encoded) catch unreachable;
            std.debug.assert(std.mem.eql(u8, signal.kind, reparsed.kind));
            std.debug.assert(signal.connection_id == reparsed.connection_id);
            std.debug.assert(std.mem.eql(u8, signal.data, reparsed.data));
            std.debug.assert(std.mem.eql(u8, signal.network_id, reparsed.network_id));
        } else |_| {}
    } else |_| {}
}

const advertised_addresses = [_][]const u8{ "203.0.113.7", "2001:db8::7" };

fn addCandidates(input: []const u8) void {
    const allocator = std.testing.allocator;
    const advertised = core.advertise.Addresses.parse(&advertised_addresses) catch unreachable;
    const result = core.advertise.addCandidates(allocator, input, advertised.slice()) catch return;
    defer allocator.free(result.sdp);

    // Taking the added lines out gives back the input byte for byte, and each names a configured address.
    var added: usize = 0;
    var original: usize = 0;
    var lines = std.mem.splitScalar(u8, result.sdp, '\n');
    while (lines.next()) |raw| {
        if (std.mem.startsWith(u8, raw, "a=candidate:adv")) {
            added += 1;
            var fields = std.mem.tokenizeScalar(u8, raw, ' ');
            for (0..4) |_| _ = fields.next().?;
            const address = std.Io.net.IpAddress.parse(fields.next().?, 0) catch unreachable;
            var listed = false;
            for (advertised.slice()) |allowed| listed = listed or allowed.eql(&address);
            std.debug.assert(listed);
            continue;
        }
        const line = if (lines.index != null) result.sdp[lines.index.? - raw.len - 1 .. lines.index.?] else raw;
        std.debug.assert(std.mem.eql(u8, input[original..][0..line.len], line));
        original += line.len;
    }
    std.debug.assert(original == input.len and added == result.added);
}

test "advertised candidates survive mutations of a gathered answer" {
    const answer =
        "v=0\r\no=rtc 1 0 IN IP4 127.0.0.1\r\na=fingerprint:sha-256 AB:CD\r\n" ++
        "m=application 19134 UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 172.19.0.2\r\n" ++
        "a=candidate:1 1 UDP 2122317823 172.19.0.2 19134 typ host\r\n" ++
        "a=candidate:2 1 UDP 2122317567 fdba:17c8:6c95::1 19134 typ host\r\n" ++
        "a=candidate:3 1 UDP 1686052607 203.0.113.7 61000 typ srflx raddr 172.19.0.2 rport 19134\r\n" ++
        "a=candidate:4 1 UDP 16777215 192.0.2.9 3478 typ relay raddr 0.0.0.0 rport 0\r\n" ++
        "a=end-of-candidates\r\n";
    const hostile = [_]u8{ 0, ' ', '\r', '\n', '\t', '0', '1', '9', ':', '.', '%', 'a', 'f', 0xff };
    for (0..answer.len) |offset| {
        for (hostile) |value| {
            var damaged = answer.*;
            damaged[offset] = value;
            addCandidates(&damaged);
        }
        addCandidates(answer[0..offset]);
    }
}

fn fuzzOne(_: void, smith: *std.testing.Smith) !void {
    var bytes: [4096]u8 = undefined;
    const len = smith.sliceWithHash(&bytes, 0x74129);
    exercise(bytes[0..len]);
}

test "fuzz protocol parsers and fragment state transitions" {
    try std.testing.fuzz({}, fuzzOne, .{ .corpus = &.{ "", "CONNECTREQUEST 7 v=0\r\n", &.{ 1, 2, 0, 3 } } });
}

test "deterministic malformed input campaign" {
    var random = std.Random.DefaultPrng.init(0xBEdBEd);
    var bytes: [4096]u8 = undefined;
    for (0..build_options.fuzz_iterations) |i| {
        const len = i % (bytes.len + 1);
        random.random().bytes(bytes[0..len]);
        exercise(bytes[0..len]);
    }
}

test "identity decoder survives mutations of a valid key" {
    var encoded: [identity_file.encoded_size]u8 = undefined;
    _ = identity_file.encode(
        try identity_file.KeyPair.generateDeterministic(@splat(9)),
        &encoded,
    );

    const hostile_bytes = [_]u8{ 0x00, 0x01, 0x02, 0x04, 0x06, 0x30, 0x31, 0x7f, 0x80, 0x81, 0x84, 0x88, 0xfe, 0xff };

    for (0..encoded.len) |offset| {
        for (hostile_bytes) |value| {
            var damaged = encoded;
            damaged[offset] = value;
            _ = identity_file.decode(&damaged) catch {};
            _ = identity_file.decode(damaged[0 .. offset + 1]) catch {};
        }
    }

    var extended: [identity_file.encoded_size * 2]u8 = undefined;
    @memset(&extended, 0xff);
    for (0..encoded.len + 1) |len| {
        @memcpy(extended[0..len], encoded[0..len]);
        for (0..8) |extra| {
            _ = identity_file.decode(extended[0 .. len + extra]) catch {};
        }
    }

    const hostile = [_][]const u8{
        &.{ 0x30, 0x80 },
        &.{ 0x30, 0x81 },
        &.{ 0x30, 0x81, 0xff },
        &.{ 0x30, 0x84, 0xff, 0xff, 0xff, 0xff },
        &.{ 0x30, 0x88, 0, 0, 0, 0, 0, 0, 0, 0 },
        &.{ 0x30, 0xff },
        &.{ 0x30, 0xfe, 0xff },
        &.{0x30},
        &.{ 0x30, 0x02, 0x02, 0x81 },
        &.{ 0x30, 0x06, 0x02, 0x01, 0x00, 0x30, 0x81, 0xff },
    };
    for (hostile) |case| _ = identity_file.decode(case) catch {};

    var random = std.Random.DefaultPrng.init(0xA11CE);
    var buffer: [identity_file.encoded_size]u8 = undefined;
    for (0..@min(build_options.fuzz_iterations, 2000)) |i| {
        buffer = encoded;
        const keep = i % encoded.len;
        random.random().bytes(buffer[keep..]);
        _ = identity_file.decode(&buffer) catch {};
        _ = identity_file.decode(buffer[0 .. keep + 1]) catch {};
    }
}

test "SDP identity verifier survives mutations of a signed assertion" {
    const allocator = std.testing.allocator;

    const key = try identity.Scheme.KeyPair.generateDeterministic(@splat(3));
    const token = try identity.serverToken(allocator, key, 1000);
    defer allocator.free(token);

    const source =
        "v=0\r\n" ++
        "a=fingerprint:sha-256 00:11:22:33\r\n" ++
        "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";

    const signed = try sdp_identity.add(allocator, source, .{
        .key = key,
        .token = token,
    });
    defer allocator.free(signed);

    if ((try sdp_identity.verify(allocator, signed, 1000, .server, null)) == null) {
        return error.ValidAssertionRejected;
    }

    const damaged = try allocator.alloc(u8, signed.len);
    defer allocator.free(damaged);

    const hostile_bytes = [_]u8{ 0, 0x22, 0x5c, 0x7b, 0x7d, '.', '=', ':', 0x0d, 0x0a, 'A', 0xff };

    for (0..signed.len) |offset| {
        for (hostile_bytes) |value| {
            @memcpy(damaged, signed);
            damaged[offset] = value;
            if (sdp_identity.verify(allocator, damaged, 1000, .server, null)) |_| {} else |_| {}
        }
    }

    // Only fingerprint lines are signed, so other edits may still verify.
    const line = std.mem.indexOf(u8, signed, "a=fingerprint:").?;
    const line_end = std.mem.indexOfScalarPos(u8, signed, line, '\r').?;

    for (line..line_end) |offset| {
        for (hostile_bytes) |value| {
            if (signed[offset] == value) continue;

            @memcpy(damaged, signed);
            damaged[offset] = value;

            if (sdp_identity.verify(allocator, damaged, 1000, .server, null)) |result| {
                if (result != null) return error.TamperedFingerprintAccepted;
            } else |_| {}
        }
    }

    for (0..signed.len) |len| {
        if (sdp_identity.verify(allocator, signed[0..len], 1000, .server, null)) |_| {} else |_| {}
    }

    const doubled = try std.fmt.allocPrint(allocator, "{s}{s}", .{ signed, signed });
    defer allocator.free(doubled);
    if (sdp_identity.verify(allocator, doubled, 1000, .server, null)) |_| {
        return error.DuplicateAssertionAccepted;
    } else |_| {}

    for ([_]i64{ std.math.minInt(i64), -1, 0, 999, 1000, 1001, std.math.maxInt(i64) }) |now| {
        if (sdp_identity.verify(allocator, signed, now, .server, null)) |_| {} else |_| {}
        if (sdp_identity.verify(allocator, signed, now, .client, null)) |_| {} else |_| {}
    }
}

test "HTTP request head mutations remain bounded" {
    const source = "POST /v1/join/opaque%2Fid HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\n\r\n";
    for (0..source.len) |offset| {
        for ([_]u8{ 0, 10, 13, 32, 37, 58, 127, 255 }) |value| {
            var damaged = source.*;
            damaged[offset] = value;
            _ = std.http.Server.Request.Head.parse(&damaged) catch {};
            _ = std.http.Server.Request.Head.parse(damaged[0..offset]) catch {};
        }
    }
}
