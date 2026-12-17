const std = @import("std");

pub const rfc6455_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub const WsError = error{
    HandshakeFailed,
    InvalidHandshakeResponse,
    InvalidAcceptKey,
    ConnectionClosed,
    MessageTooLarge,
    InvalidFrame,
    UnexpectedContinuation,
    ControlFrameTooLarge,
    OutOfMemory,
};

pub const Opcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,
    _,
};

pub const FrameHeader = struct {
    fin: bool,
    opcode: Opcode,
    masked: bool,
    payload_len: u64,
    mask_key: [4]u8 = .{ 0, 0, 0, 0 },
    header_len: usize,
};

/// Computes the RFC 6455 `Sec-WebSocket-Accept` header value from a `Sec-WebSocket-Key`.
pub fn computeAcceptKey(key: []const u8, out_buf: *[28]u8) []const u8 {
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(key);
    hasher.update(rfc6455_guid);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    return std.base64.standard.Encoder.encode(out_buf, &digest);
}

/// Applies or reverses the 4-byte RFC 6455 XOR mask in place.
pub fn applyMask(data: []u8, mask_key: [4]u8) void {
    for (data, 0..) |*b, i| {
        b.* ^= mask_key[i & 3];
    }
}

/// Encodes a single RFC 6455 WebSocket frame into a newly allocated buffer.
/// If `mask_key` is provided, the MASK bit is set and the payload is XOR-masked.
pub fn encodeFrameAlloc(
    allocator: std.mem.Allocator,
    fin: bool,
    opcode: Opcode,
    payload: []const u8,
    mask_key: ?[4]u8,
) ![]u8 {
    const ext_len: usize = if (payload.len < 126)
        0
    else if (payload.len <= 0xFFFF)
        2
    else
        8;
    const mask_len: usize = if (mask_key != null) 4 else 0;
    const total_len = 2 + ext_len + mask_len + payload.len;

    const out = try allocator.alloc(u8, total_len);
    var pos: usize = 0;

    const fin_bit: u8 = if (fin) 0x80 else 0x00;
    out[pos] = fin_bit | @as(u8, @intFromEnum(opcode));
    pos += 1;

    const mask_bit: u8 = if (mask_key != null) 0x80 else 0x00;
    if (payload.len < 126) {
        out[pos] = mask_bit | @as(u8, @intCast(payload.len));
        pos += 1;
    } else if (payload.len <= 0xFFFF) {
        out[pos] = mask_bit | 126;
        pos += 1;
        std.mem.writeInt(u16, out[pos..][0..2], @intCast(payload.len), .big);
        pos += 2;
    } else {
        out[pos] = mask_bit | 127;
        pos += 1;
        std.mem.writeInt(u64, out[pos..][0..8], @intCast(payload.len), .big);
        pos += 8;
    }

    if (mask_key) |mk| {
        @memcpy(out[pos..][0..4], &mk);
        pos += 4;
    }

    if (payload.len > 0) {
        @memcpy(out[pos..][0..payload.len], payload);
        if (mask_key) |mk| {
            applyMask(out[pos..][0..payload.len], mk);
        }
    }

    return out;
}

/// Decodes an RFC 6455 frame header from `buf`. Returns `null` if more bytes are needed.
pub fn decodeFrameHeader(buf: []const u8) WsError!?FrameHeader {
    if (buf.len < 2) return null;

    const b0 = buf[0];
    const b1 = buf[1];
    // RSV1/2/3 must be 0 when no extensions are negotiated.
    if ((b0 & 0x70) != 0) return error.InvalidFrame;

    const fin = (b0 & 0x80) != 0;
    const opcode: Opcode = @enumFromInt(@as(u4, @truncate(b0 & 0x0F)));
    const masked = (b1 & 0x80) != 0;
    const len7: u8 = b1 & 0x7F;

    var pos: usize = 2;
    var payload_len: u64 = len7;
    if (len7 == 126) {
        if (buf.len < pos + 2) return null;
        payload_len = std.mem.readInt(u16, buf[pos..][0..2], .big);
        pos += 2;
    } else if (len7 == 127) {
        if (buf.len < pos + 8) return null;
        payload_len = std.mem.readInt(u64, buf[pos..][0..8], .big);
        // Most significant bit MUST be 0 per RFC 6455 Section 5.2
        if ((payload_len & (@as(u64, 1) << 63)) != 0) return error.InvalidFrame;
        pos += 8;
    }

    var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
    if (masked) {
        if (buf.len < pos + 4) return null;
        @memcpy(&mask_key, buf[pos..][0..4]);
        pos += 4;
    }

    return .{
        .fin = fin,
        .opcode = opcode,
        .masked = masked,
        .payload_len = payload_len,
        .mask_key = mask_key,
        .header_len = pos,
    };
}

pub const WsClient = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    stream: std.Io.net.Stream,
    closed: std.atomic.Value(bool) = .init(false),
    stream_closed: std.atomic.Value(bool) = .init(false),
    write_mutex: std.Io.Mutex = .init,
    read_buf: [16384]u8 = undefined,
    read_pos: usize = 0,
    read_len: usize = 0,

    pub fn connect(
        allocator: std.mem.Allocator,
        io: std.Io,
        host: []const u8,
        port: u16,
        path: []const u8,
    ) !WsClient {
        const stream = try connectTcp(io, host, port);
        errdefer stream.close(io);

        var client = WsClient{
            .allocator = allocator,
            .io = io,
            .stream = stream,
        };

        // Generate 16-byte Sec-WebSocket-Key
        var nonce: [16]u8 = undefined;
        io.random(&nonce);
        var key_buf: [24]u8 = undefined;
        const ws_key = std.base64.standard.Encoder.encode(&key_buf, &nonce);

        var accept_buf: [28]u8 = undefined;
        const expected_accept = computeAcceptKey(ws_key, &accept_buf);

        const effective_path = if (path.len > 0) path else "/";
        const req = try std.fmt.allocPrint(
            allocator,
            "GET {s} HTTP/1.1\r\n" ++
                "Host: {s}:{d}\r\n" ++
                "Upgrade: websocket\r\n" ++
                "Connection: Upgrade\r\n" ++
                "Sec-WebSocket-Key: {s}\r\n" ++
                "Sec-WebSocket-Version: 13\r\n" ++
                "\r\n",
            .{ effective_path, host, port, ws_key },
        );
        defer allocator.free(req);

        try client.writeRawAll(req);
        try client.readAndVerifyHandshake(expected_accept);

        return client;
    }

    fn connectTcp(io: std.Io, host: []const u8, port: u16) !std.Io.net.Stream {
        if (std.Io.net.IpAddress.parse(host, port)) |addr| {
            return addr.connect(io, .{ .mode = .stream });
        } else |_| {}

        const hn = try std.Io.net.HostName.init(host);
        return hn.connect(io, port, .{ .mode = .stream });
    }

    fn writeRawAll(self: *WsClient, data: []const u8) !void {
        var wbuf: [4096]u8 = undefined;
        var writer = self.stream.writer(self.io, &wbuf);
        try writer.interface.writeAll(data);
        try writer.interface.flush();
    }

    fn refillReadBuf(self: *WsClient) !usize {
        if (self.read_pos > 0 and self.read_pos < self.read_len) {
            const rem = self.read_len - self.read_pos;
            std.mem.copyForwards(u8, self.read_buf[0..rem], self.read_buf[self.read_pos..self.read_len]);
            self.read_pos = 0;
            self.read_len = rem;
        } else if (self.read_pos == self.read_len) {
            self.read_pos = 0;
            self.read_len = 0;
        }

        if (self.read_len >= self.read_buf.len) return 0;

        var reader = self.stream.reader(self.io, &.{});
        var vec = [_][]u8{self.read_buf[self.read_len..]};
        const n = reader.interface.readVec(&vec) catch |err| switch (err) {
            error.EndOfStream => return error.ConnectionClosed,
            else => {
                if (reader.err) |net_err| return net_err;
                return err;
            },
        };
        if (n == 0) return error.ConnectionClosed;
        self.read_len += n;
        return n;
    }

    fn readExact(self: *WsClient, dest: []u8) !void {
        var filled: usize = 0;
        while (filled < dest.len) {
            const avail = self.read_len - self.read_pos;
            if (avail > 0) {
                const take = @min(avail, dest.len - filled);
                @memcpy(dest[filled..][0..take], self.read_buf[self.read_pos..][0..take]);
                self.read_pos += take;
                filled += take;
                continue;
            }

            // Large reads bypass the small internal buffer directly into dest.
            if (dest.len - filled >= self.read_buf.len) {
                var reader = self.stream.reader(self.io, &.{});
                var vec = [_][]u8{dest[filled..]};
                const n = reader.interface.readVec(&vec) catch |err| switch (err) {
                    error.EndOfStream => return error.ConnectionClosed,
                    else => {
                        if (reader.err) |net_err| return net_err;
                        return err;
                    },
                };
                if (n == 0) return error.ConnectionClosed;
                filled += n;
            } else {
                _ = try self.refillReadBuf();
            }
        }
    }

    fn readAndVerifyHandshake(self: *WsClient, expected_accept: []const u8) !void {
        // Read until "\r\n\r\n" appears in read_buf.
        var header_end: ?usize = null;
        while (true) {
            const slice = self.read_buf[self.read_pos..self.read_len];
            if (std.mem.indexOf(u8, slice, "\r\n\r\n")) |idx| {
                header_end = self.read_pos + idx;
                break;
            }
            if (self.read_len >= self.read_buf.len) return error.InvalidHandshakeResponse;
            _ = try self.refillReadBuf();
        }

        const hdr_bytes = self.read_buf[self.read_pos..header_end.?];
        // Advance read_pos past "\r\n\r\n" while preserving any trailing WS bytes!
        self.read_pos = header_end.? + 4;

        var lines = std.mem.splitSequence(u8, hdr_bytes, "\r\n");
        const status_line = lines.next() orelse return error.InvalidHandshakeResponse;
        if (!std.mem.startsWith(u8, status_line, "HTTP/1.1 101") and
            !std.mem.startsWith(u8, status_line, "HTTP/1.0 101"))
        {
            return error.HandshakeFailed;
        }

        var accept_matched = false;
        while (lines.next()) |line| {
            if (line.len == 0) continue;
            if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                const name = std.mem.trim(u8, line[0..colon], " \t");
                const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Accept")) {
                    if (std.mem.eql(u8, val, expected_accept)) {
                        accept_matched = true;
                    } else {
                        return error.InvalidAcceptKey;
                    }
                }
            }
        }

        if (!accept_matched) return error.InvalidAcceptKey;
    }

    fn sendFrame(self: *WsClient, opcode: Opcode, payload: []const u8) !void {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;

        var mask_key: [4]u8 = undefined;
        self.io.random(&mask_key);

        // Build small header on stack, stream masked payload in chunks to avoid huge allocations.
        var hdr: [14]u8 = undefined;
        var hlen: usize = 0;

        hdr[hlen] = 0x80 | @as(u8, @intFromEnum(opcode));
        hlen += 1;

        if (payload.len < 126) {
            hdr[hlen] = 0x80 | @as(u8, @intCast(payload.len));
            hlen += 1;
        } else if (payload.len <= 0xFFFF) {
            hdr[hlen] = 0x80 | 126;
            hlen += 1;
            std.mem.writeInt(u16, hdr[hlen..][0..2], @intCast(payload.len), .big);
            hlen += 2;
        } else {
            hdr[hlen] = 0x80 | 127;
            hlen += 1;
            std.mem.writeInt(u64, hdr[hlen..][0..8], @intCast(payload.len), .big);
            hlen += 8;
        }
        @memcpy(hdr[hlen..][0..4], &mask_key);
        hlen += 4;

        self.write_mutex.lockUncancelable(self.io);
        defer self.write_mutex.unlock(self.io);

        if (self.closed.load(.acquire)) return error.ConnectionClosed;

        var wbuf: [4096]u8 = undefined;
        var writer = self.stream.writer(self.io, &wbuf);
        const w = &writer.interface;

        try w.writeAll(hdr[0..hlen]);

        var chunk: [4096]u8 = undefined;
        var offset: usize = 0;
        while (offset < payload.len) {
            const n = @min(chunk.len, payload.len - offset);
            for (0..n) |j| {
                chunk[j] = payload[offset + j] ^ mask_key[(offset + j) & 3];
            }
            try w.writeAll(chunk[0..n]);
            offset += n;
        }
        try w.flush();
    }

    /// Sends a masked RFC 6455 text frame (`opcode = 0x1`). Thread-safe.
    pub fn sendText(self: *WsClient, payload: []const u8) !void {
        return self.sendFrame(.text, payload);
    }

    /// Reads the next complete WebSocket data message (handling fragmentation, Ping->Pong,
    /// and Close frames). Caller owns the returned slice.
    pub fn readMessageAlloc(self: *WsClient, allocator: std.mem.Allocator, max_bytes: usize) ![]u8 {
        var msg: std.ArrayList(u8) = .empty;
        errdefer msg.deinit(allocator);
        var in_fragment = false;

        while (true) {
            if (self.closed.load(.acquire)) return error.ConnectionClosed;

            var b2: [2]u8 = undefined;
            try self.readExact(&b2);

            const b0 = b2[0];
            const b1 = b2[1];
            if ((b0 & 0x70) != 0) return error.InvalidFrame;

            const fin = (b0 & 0x80) != 0;
            const opcode: Opcode = @enumFromInt(@as(u4, @truncate(b0 & 0x0F)));
            const masked = (b1 & 0x80) != 0;
            const len7: u8 = b1 & 0x7F;

            var payload_len: u64 = len7;
            if (len7 == 126) {
                var ext2: [2]u8 = undefined;
                try self.readExact(&ext2);
                payload_len = std.mem.readInt(u16, &ext2, .big);
            } else if (len7 == 127) {
                var ext8: [8]u8 = undefined;
                try self.readExact(&ext8);
                payload_len = std.mem.readInt(u64, &ext8, .big);
                if ((payload_len & (@as(u64, 1) << 63)) != 0) return error.InvalidFrame;
            }

            var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
            if (masked) {
                try self.readExact(&mask_key);
            }

            switch (opcode) {
                .ping, .pong, .close => {
                    if (!fin or payload_len > 125) return error.ControlFrameTooLarge;
                    var ctrl_buf: [125]u8 = undefined;
                    const clen: usize = @intCast(payload_len);
                    if (clen > 0) {
                        try self.readExact(ctrl_buf[0..clen]);
                        if (masked) applyMask(ctrl_buf[0..clen], mask_key);
                    }
                    switch (opcode) {
                        .ping => {
                            // Reply with Pong echoing the Ping payload.
                            self.sendFrame(.pong, ctrl_buf[0..clen]) catch {};
                        },
                        .pong => {},
                        .close => {
                            // Reply with Close frame best-effort, then mark closed.
                            self.sendFrame(.close, ctrl_buf[0..@min(clen, 2)]) catch {};
                            self.closed.store(true, .release);
                            return error.ConnectionClosed;
                        },
                        else => unreachable,
                    }
                },
                .text, .binary => {
                    if (in_fragment) return error.InvalidFrame;
                    if (payload_len > max_bytes) return error.MessageTooLarge;
                    const flen: usize = @intCast(payload_len);
                    if (msg.items.len + flen > max_bytes) return error.MessageTooLarge;

                    const start = msg.items.len;
                    try msg.resize(allocator, start + flen);
                    if (flen > 0) {
                        try self.readExact(msg.items[start .. start + flen]);
                        if (masked) applyMask(msg.items[start .. start + flen], mask_key);
                    }

                    if (fin) {
                        return msg.toOwnedSlice(allocator);
                    }
                    in_fragment = true;
                },
                .continuation => {
                    if (!in_fragment) return error.UnexpectedContinuation;
                    if (payload_len > max_bytes) return error.MessageTooLarge;
                    const flen: usize = @intCast(payload_len);
                    if (msg.items.len + flen > max_bytes) return error.MessageTooLarge;

                    const start = msg.items.len;
                    try msg.resize(allocator, start + flen);
                    if (flen > 0) {
                        try self.readExact(msg.items[start .. start + flen]);
                        if (masked) applyMask(msg.items[start .. start + flen], mask_key);
                    }

                    if (fin) {
                        return msg.toOwnedSlice(allocator);
                    }
                },
                _ => return error.InvalidFrame,
            }
        }
    }

    /// Shuts down the socket to unblock any concurrent reader thread without closing the fd yet.
    /// Call `close()` after the reader thread has joined to release the socket fd cleanly.
    pub fn shutdown(self: *WsClient) void {
        self.closed.store(true, .release);
        if (!self.stream_closed.load(.acquire)) {
            self.stream.shutdown(self.io, .both) catch {};
        }
    }

    /// Cleanly closes the WebSocket connection and underlying TCP stream.
    /// Safe to call multiple times.
    pub fn close(self: *WsClient) void {
        self.shutdown();
        if (self.stream_closed.swap(true, .acq_rel)) return;
        self.stream.close(self.io);
    }
};

test "RFC 6455 Sec-WebSocket-Accept key computation" {
    // Official RFC 6455 Section 1.3 test vector
    var out: [28]u8 = undefined;
    const accept = computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==", &out);
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", accept);
}

test "WebSocket frame encoding, masking, and decoding across 7-bit, 16-bit, and 64-bit lengths" {
    const alloc = std.testing.allocator;
    const mask = [4]u8{ 0x37, 0xfa, 0x21, 0x3d };

    // 1. Small payload (<126) masked
    {
        const payload = "Hello";
        const frame = try encodeFrameAlloc(alloc, true, .text, payload, mask);
        defer alloc.free(frame);

        // RFC 6455 Section 5.7 masked "Hello" example bytes
        try std.testing.expectEqual(@as(usize, 2 + 4 + 5), frame.len);
        try std.testing.expectEqual(@as(u8, 0x81), frame[0]);
        try std.testing.expectEqual(@as(u8, 0x85), frame[1]);
        try std.testing.expectEqualSlices(u8, &[_]u8{ 0x7f, 0x9f, 0x4d, 0x51, 0x58 }, frame[6..11]);

        const hdr = (try decodeFrameHeader(frame)) orelse return error.TestUnexpectedResult;
        try std.testing.expect(hdr.fin);
        try std.testing.expectEqual(Opcode.text, hdr.opcode);
        try std.testing.expect(hdr.masked);
        try std.testing.expectEqual(@as(u64, 5), hdr.payload_len);
        try std.testing.expectEqual(@as(usize, 6), hdr.header_len);

        var copy: [5]u8 = undefined;
        @memcpy(&copy, frame[hdr.header_len..]);
        applyMask(&copy, hdr.mask_key);
        try std.testing.expectEqualStrings("Hello", &copy);
    }

    // 2. Medium payload (126..65535) -> 16-bit extended length
    {
        const payload = try alloc.alloc(u8, 300);
        defer alloc.free(payload);
        @memset(payload, 'A');

        const frame = try encodeFrameAlloc(alloc, true, .text, payload, mask);
        defer alloc.free(frame);

        try std.testing.expectEqual(@as(u8, 0x80 | 126), frame[1]);
        const hdr = (try decodeFrameHeader(frame)) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u64, 300), hdr.payload_len);
        try std.testing.expectEqual(@as(usize, 2 + 2 + 4), hdr.header_len);
    }

    // 3. Large payload (>=65536) -> 64-bit extended length
    {
        const payload = try alloc.alloc(u8, 70_000);
        defer alloc.free(payload);
        for (payload, 0..) |*b, i| b.* = @truncate(i);

        const frame = try encodeFrameAlloc(alloc, true, .binary, payload, null);
        defer alloc.free(frame);

        try std.testing.expectEqual(@as(u8, 127), frame[1]);
        const hdr = (try decodeFrameHeader(frame)) orelse return error.TestUnexpectedResult;
        try std.testing.expect(!hdr.masked);
        try std.testing.expectEqual(@as(u64, 70_000), hdr.payload_len);
        try std.testing.expectEqual(@as(usize, 2 + 8), hdr.header_len);
        try std.testing.expectEqualSlices(u8, payload, frame[hdr.header_len..]);
    }
}

test "WsClient loopback handshake, fragmented read, ping->pong, and close" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const bind_addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try bind_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = server.socket.address.getPort();

    const ServerCtx = struct {
        srv: *std.Io.net.Server,
        io: std.Io,
        alloc: std.mem.Allocator,

        fn run(ctx: *@This()) void {
            var stream = ctx.srv.accept(ctx.io) catch return;
            defer stream.close(ctx.io);

            var rbuf: [4096]u8 = undefined;
            var s_reader = stream.reader(ctx.io, &rbuf);
            const r = &s_reader.interface;

            var ws_key_buf: [64]u8 = undefined;
            var ws_key_len: usize = 0;

            while (true) {
                const line_raw = (r.takeDelimiter('\n') catch return) orelse return;
                const line = std.mem.trimEnd(u8, line_raw, "\r");
                if (line.len == 0) break;
                if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                    const name = std.mem.trim(u8, line[0..colon], " \t");
                    const val = std.mem.trim(u8, line[colon + 1 ..], " \t");
                    if (std.ascii.eqlIgnoreCase(name, "Sec-WebSocket-Key") and val.len <= ws_key_buf.len) {
                        @memcpy(ws_key_buf[0..val.len], val);
                        ws_key_len = val.len;
                    }
                }
            }

            var accept_buf: [28]u8 = undefined;
            const accept = computeAcceptKey(ws_key_buf[0..ws_key_len], &accept_buf);

            var wbuf: [4096]u8 = undefined;
            var s_writer = stream.writer(ctx.io, &wbuf);
            const w = &s_writer.interface;

            w.print(
                "HTTP/1.1 101 Switching Protocols\r\n" ++
                    "Upgrade: websocket\r\n" ++
                    "Connection: Upgrade\r\n" ++
                    "Sec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept},
            ) catch return;
            w.flush() catch return;

            // Read 1 masked text frame from client ("ping-me")
            var hdr2: [2]u8 = undefined;
            r.readSliceAll(&hdr2) catch return;
            const plen: usize = hdr2[1] & 0x7F;
            var mask: [4]u8 = undefined;
            r.readSliceAll(&mask) catch return;
            var c_payload: [64]u8 = undefined;
            r.readSliceAll(c_payload[0..plen]) catch return;
            applyMask(c_payload[0..plen], mask);

            // Send a Ping frame first, then fragmented text frames ("hello " + "world")
            const ping_f = encodeFrameAlloc(ctx.alloc, true, .ping, "hi", null) catch return;
            defer ctx.alloc.free(ping_f);
            const frag1 = encodeFrameAlloc(ctx.alloc, false, .text, "hello ", null) catch return;
            defer ctx.alloc.free(frag1);
            const frag2 = encodeFrameAlloc(ctx.alloc, true, .continuation, c_payload[0..plen], null) catch return;
            defer ctx.alloc.free(frag2);

            w.writeAll(ping_f) catch return;
            w.writeAll(frag1) catch return;
            w.writeAll(frag2) catch return;
            w.flush() catch return;

            // Expect client's Pong reply
            var phdr: [2]u8 = undefined;
            r.readSliceAll(&phdr) catch return;
            const pmask_len: usize = phdr[1] & 0x7F;
            var pmask: [4]u8 = undefined;
            r.readSliceAll(&pmask) catch return;
            var ppayload: [16]u8 = undefined;
            r.readSliceAll(ppayload[0..pmask_len]) catch return;

            // Send Close frame
            const close_f = encodeFrameAlloc(ctx.alloc, true, .close, &.{ 0x03, 0xE8 }, null) catch return;
            defer ctx.alloc.free(close_f);
            w.writeAll(close_f) catch return;
            w.flush() catch return;
        }
    };

    var ctx = ServerCtx{ .srv = &server, .io = io, .alloc = alloc };
    const th = try std.Thread.spawn(.{}, ServerCtx.run, .{&ctx});
    defer th.join();

    var client = try WsClient.connect(alloc, io, "127.0.0.1", port, "/devtools/browser/test");
    defer client.close();

    try client.sendText("world");

    const msg = try client.readMessageAlloc(alloc, 1024 * 1024);
    defer alloc.free(msg);
    try std.testing.expectEqualStrings("hello world", msg);

    try std.testing.expectError(error.ConnectionClosed, client.readMessageAlloc(alloc, 1024));
}
