const std = @import("std");

pub const SecurityError = error{
    InvalidUrl,
    UnsupportedScheme,
    PrivateHostBlocked,
    OutOfMemory,
};

fn isPrivateIp4Bytes(b: [4]u8) bool {
    const a = b[0];
    const c = b[1];
    return a == 10 or
        a == 127 or
        a == 0 or
        (a == 172 and c >= 16 and c <= 31) or
        (a == 192 and c == 168) or
        (a == 169 and c == 254) or
        (a == 100 and c >= 64 and c <= 127) or
        a >= 224;
}

fn isPrivateIp6Bytes(b: [16]u8) bool {
    // :: (all zeros)
    var all_zero = true;
    for (b) |byte| {
        if (byte != 0) {
            all_zero = false;
            break;
        }
    }
    if (all_zero) return true;

    // ::1 (loopback)
    var prefix_zero = true;
    for (b[0..15]) |byte| {
        if (byte != 0) {
            prefix_zero = false;
            break;
        }
    }
    if (prefix_zero and b[15] == 1) return true;

    // ::ffff:0:0/96 (IPv4-mapped IPv6)
    var mapped = true;
    for (b[0..10]) |byte| {
        if (byte != 0) {
            mapped = false;
            break;
        }
    }
    if (mapped and b[10] == 0xff and b[11] == 0xff) {
        return isPrivateIp4Bytes(b[12..16].*);
    }

    // fc00::/7 (unique local: fc.. and fd..)
    if ((b[0] & 0xfe) == 0xfc) return true;

    // fe80::/10 (link-local: fe8.., fe9.., fea.., feb..)
    if (b[0] == 0xfe and (b[1] & 0xc0) == 0x80) return true;

    return false;
}

pub fn isPrivateIpAddress(addr: std.Io.net.IpAddress) bool {
    return switch (addr) {
        .ip4 => |v4| isPrivateIp4Bytes(v4.bytes),
        .ip6 => |v6| isPrivateIp6Bytes(v6.bytes),
    };
}

fn stripIpBracketsAndScope(raw: []const u8) []const u8 {
    var s = raw;
    if (s.len >= 2 and s[0] == '[' and s[s.len - 1] == ']') {
        s = s[1 .. s.len - 1];
    }
    if (std.mem.indexOfScalar(u8, s, '%')) |pct| {
        s = s[0..pct];
    }
    return s;
}

fn isIpLiteral(raw: []const u8) bool {
    const s = stripIpBracketsAndScope(raw);
    if (s.len == 0) return false;
    if (std.Io.net.Ip4Address.parse(s, 0)) |_| return true else |_| {}
    if (std.Io.net.Ip6Address.parse(s, 0)) |_| return true else |_| {}
    return false;
}

/// Checks whether an IPv4 or IPv6 literal belongs to a private, loopback,
/// link-local, CGNAT, multicast, or unspecified range.
pub fn isPrivateIp(ip: []const u8) bool {
    const s = stripIpBracketsAndScope(ip);
    if (s.len == 0) return false;

    if (std.Io.net.Ip4Address.parse(s, 0)) |v4| {
        return isPrivateIp4Bytes(v4.bytes);
    } else |_| {}

    if (std.Io.net.Ip6Address.parse(s, 0)) |v6| {
        return isPrivateIp6Bytes(v6.bytes);
    } else |_| {}

    // Fallback prefix checks for non-standard ::ffff: IPv4-mapped strings
    if (s.len > 7 and std.ascii.startsWithIgnoreCase(s, "::ffff:")) {
        return isPrivateIp(s[7..]);
    }
    return false;
}

pub const DnsGuard = struct {
    const cache_ttl_ms: i64 = 60_000;
    const max_cache_entries: usize = 1024;

    const CacheEntry = struct {
        blocked: bool,
        timestamp_ms: i64,
    };

    allocator: std.mem.Allocator,
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    cache: std.StringHashMapUnmanaged(CacheEntry) = .{},

    pub fn init(allocator: std.mem.Allocator, io: std.Io) DnsGuard {
        return .{
            .allocator = allocator,
            .io = io,
        };
    }

    pub fn deinit(self: *DnsGuard) void {
        var it = self.cache.iterator();
        while (it.next()) |entry| {
            self.allocator.free(entry.key_ptr.*);
        }
        self.cache.deinit(self.allocator);
    }

    pub fn hostBlocked(self: *DnsGuard, host_raw: []const u8) bool {
        var trimmed = host_raw;
        if (trimmed.len >= 2 and trimmed[0] == '[' and trimmed[trimmed.len - 1] == ']') {
            trimmed = trimmed[1 .. trimmed.len - 1];
        }
        // Strip trailing FQDN dot(s) so "localhost." cannot bypass checks.
        trimmed = std.mem.trimEnd(u8, trimmed, ".");
        if (trimmed.len == 0 or trimmed.len > 255) return true;

        var lower_buf: [256]u8 = undefined;
        for (trimmed, 0..) |c, idx| {
            lower_buf[idx] = std.ascii.toLower(c);
        }
        const host = lower_buf[0..trimmed.len];

        if (std.mem.eql(u8, host, "localhost") or
            std.mem.endsWith(u8, host, ".localhost") or
            std.mem.endsWith(u8, host, ".local") or
            std.mem.endsWith(u8, host, ".internal") or
            std.mem.endsWith(u8, host, ".lan"))
        {
            return true;
        }

        if (isIpLiteral(host)) {
            return isPrivateIp(host);
        }

        const now_ms = std.Io.Clock.awake.now(self.io).toMilliseconds();

        self.mutex.lockUncancelable(self.io);
        if (self.cache.get(host)) |hit| {
            if (now_ms - hit.timestamp_ms < cache_ttl_ms) {
                self.mutex.unlock(self.io);
                return hit.blocked;
            }
        }
        self.mutex.unlock(self.io);

        // Perform DNS resolution outside the lock.
        const blocked = self.resolveAndCheckPrivate(host);

        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.cache.getPtr(host)) |existing| {
            existing.* = .{ .blocked = blocked, .timestamp_ms = now_ms };
        } else {
            if (self.cache.count() >= max_cache_entries) {
                var it = self.cache.iterator();
                while (it.next()) |entry| {
                    self.allocator.free(entry.key_ptr.*);
                }
                self.cache.clearRetainingCapacity();
            }
            if (self.allocator.dupe(u8, host)) |key_dup| {
                self.cache.put(self.allocator, key_dup, .{
                    .blocked = blocked,
                    .timestamp_ms = now_ms,
                }) catch {
                    self.allocator.free(key_dup);
                };
            } else |_| {}
        }

        return blocked;
    }

    fn resolveAndCheckPrivate(self: *DnsGuard, host: []const u8) bool {
        const hn = std.Io.net.HostName.init(host) catch return false;
        var res_buf: [32]std.Io.net.HostName.LookupResult = undefined;
        var queue = std.Io.Queue(std.Io.net.HostName.LookupResult).init(&res_buf);

        hn.lookup(self.io, &queue, .{ .port = 80 }) catch {
            // Unresolvable host — Chrome won't be able to open it either.
            return false;
        };

        while (true) {
            const item = queue.getOne(self.io) catch break;
            switch (item) {
                .address => |addr| {
                    if (isPrivateIpAddress(addr)) return true;
                },
                .canonical_name => {},
            }
        }
        return false;
    }

    /// Validates that `raw` is an `http://` or `https://` URL with a valid host,
    /// and rejects private/local hosts when `block_private` is true.
    /// Caller owns the returned URL slice.
    pub fn checkUrl(
        self: *DnsGuard,
        allocator: std.mem.Allocator,
        raw: []const u8,
        block_private: bool,
    ) SecurityError![]u8 {
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        if (trimmed.len == 0) return error.InvalidUrl;

        const uri = std.Uri.parse(trimmed) catch return error.InvalidUrl;
        if (!std.ascii.eqlIgnoreCase(uri.scheme, "http") and
            !std.ascii.eqlIgnoreCase(uri.scheme, "https"))
        {
            return error.UnsupportedScheme;
        }

        const host_comp = uri.host orelse return error.InvalidUrl;
        var host_buf: [512]u8 = undefined;
        const host = host_comp.toRaw(&host_buf) catch return error.InvalidUrl;
        if (host.len == 0) return error.InvalidUrl;

        if (block_private and self.hostBlocked(host)) {
            return error.PrivateHostBlocked;
        }

        return try allocator.dupe(u8, trimmed);
    }
};

fn isSubdomainOrExact(host: []const u8, domain: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(host, domain)) return true;
    if (host.len > domain.len and std.ascii.endsWithIgnoreCase(host, domain)) {
        return host[host.len - domain.len - 1] == '.';
    }
    return false;
}

fn containsIgnoreCase(haystack: []const u8, needle: []const u8) bool {
    return indexOfIgnoreCase(haystack, 0, needle) != null;
}

fn indexOfIgnoreCase(haystack: []const u8, start: usize, needle: []const u8) ?usize {
    if (needle.len == 0) return start;
    if (start + needle.len > haystack.len) return null;
    var i: usize = start;
    while (i + needle.len <= haystack.len) : (i += 1) {
        if (std.ascii.eqlIgnoreCase(haystack[i .. i + needle.len], needle)) {
            return i;
        }
    }
    return null;
}

fn startsWithAnyIgnoreCase(s: []const u8, prefixes: []const []const u8) bool {
    for (prefixes) |p| {
        if (std.ascii.startsWithIgnoreCase(s, p)) return true;
    }
    return false;
}

const x_graphql_write_ops = [_][]const u8{
    "Create",
    "Delete",
    "Favorite",
    "Unfavorite",
    "Retweet",
    "Unretweet",
    "Pin",
    "Unpin",
    "Follow",
    "Unfollow",
    "Block",
    "Unblock",
    "Mute",
    "Unmute",
    "Bookmark",
    "Report",
    "Update",
    "Upload",
    "Send",
    "Join",
    "Leave",
    "Add",
    "Remove",
    "Edit",
    "Vote",
};

const x_rest_write_paths = [_][]const u8{
    "statuses/update",
    "statuses/retweet",
    "statuses/destroy",
    "favorites/create",
    "favorites/destroy",
    "friendships/create",
    "friendships/destroy",
    "friendships/update",
    "blocks",
    "mutes",
    "dm/",
    "direct_messages",
    "account/update",
    "account/settings",
    "media/upload",
    "lists/create",
    "lists/destroy",
    "lists/members",
    "report_spam",
};

const reddit_api_write_paths = [_][]const u8{
    "comment",
    "submit",
    "vote",
    "del",
    "editusertext",
    "subscribe",
    "friend",
    "unfriend",
    "block",
    "report",
    "save",
    "unsave",
    "hide",
    "compose",
    "sendreplies",
    "follow_post",
    "set_subreddit_sticky",
    "v1/me/prefs",
    "morechildren_write",
    "marknsfw",
    "spoiler",
    "lock",
};

const reddit_shreddit_write_tokens = [_][]const u8{
    "comment",
    "vote",
    "submit",
    "post-",
    "join",
    "follow",
    "award",
    "report",
    "save",
    "block",
    "composer",
    "chat",
};

const reddit_gql_write_ops = [_][]const u8{
    "Create",
    "Update",
    "Delete",
    "Vote",
    "Subscribe",
    "Follow",
    "Save",
    "Report",
    "Block",
    "Send",
};

fn matchesXWriteOps(pathname: []const u8) bool {
    const marker = "/i/api/graphql/";
    var pos: usize = 0;
    while (indexOfIgnoreCase(pathname, pos, marker)) |idx| {
        const after_marker = idx + marker.len;
        const slash = std.mem.indexOfScalarPos(u8, pathname, after_marker, '/') orelse break;
        // Require non-empty segment [^/]+
        if (slash > after_marker) {
            const op = pathname[slash + 1 ..];
            if (startsWithAnyIgnoreCase(op, &x_graphql_write_ops)) return true;
        }
        pos = after_marker;
    }
    return false;
}

fn matchesXWriteRest(pathname: []const u8) bool {
    const markers = [_][]const u8{ "/i/api/1.1/", "/1.1/" };
    for (markers) |marker| {
        var pos: usize = 0;
        while (indexOfIgnoreCase(pathname, pos, marker)) |idx| {
            const rest = pathname[idx + marker.len ..];
            if (startsWithAnyIgnoreCase(rest, &x_rest_write_paths)) return true;
            pos = idx + 1;
        }
    }
    return false;
}

fn matchesRedditWritePath(pathname: []const u8) bool {
    // /api/(comment|submit|...)
    {
        const marker = "/api/";
        var pos: usize = 0;
        while (indexOfIgnoreCase(pathname, pos, marker)) |idx| {
            const rest = pathname[idx + marker.len ..];
            if (startsWithAnyIgnoreCase(rest, &reddit_api_write_paths)) return true;
            pos = idx + 1;
        }
    }
    // /svc/shreddit/(.*(comment|vote|...))
    {
        const marker = "/svc/shreddit/";
        if (indexOfIgnoreCase(pathname, 0, marker)) |idx| {
            const rest = pathname[idx + marker.len ..];
            for (reddit_shreddit_write_tokens) |tok| {
                if (containsIgnoreCase(rest, tok)) return true;
            }
        }
    }
    return false;
}

fn matchesRedditGqlMutation(post_data: []const u8) bool {
    if (post_data.len == 0) return false;
    if (containsIgnoreCase(post_data, "mutation")) return true;

    // /"operationName"\s*:\s*"(Create|Update|Delete|Vote|Subscribe|Follow|Save|Report|Block|Send)/i
    const key = "\"operationName\"";
    var pos: usize = 0;
    while (indexOfIgnoreCase(post_data, pos, key)) |idx| {
        var i = idx + key.len;
        while (i < post_data.len and std.ascii.isWhitespace(post_data[i])) : (i += 1) {}
        if (i < post_data.len and post_data[i] == ':') {
            i += 1;
            while (i < post_data.len and std.ascii.isWhitespace(post_data[i])) : (i += 1) {}
            if (i < post_data.len and post_data[i] == '"') {
                const val = post_data[i + 1 ..];
                if (startsWithAnyIgnoreCase(val, &reddit_gql_write_ops)) return true;
            }
        }
        pos = idx + 1;
    }
    return false;
}

/// Returns true if an outgoing request is a social-media write/mutation on X/Twitter or Reddit.
pub fn isWriteRequest(method: []const u8, url: []const u8, post_data: []const u8) bool {
    if (std.ascii.eqlIgnoreCase(method, "GET") or
        std.ascii.eqlIgnoreCase(method, "HEAD") or
        std.ascii.eqlIgnoreCase(method, "OPTIONS"))
    {
        return false;
    }

    const uri = std.Uri.parse(url) catch return false;
    const host_comp = uri.host orelse return false;
    var host_buf: [512]u8 = undefined;
    const raw_host = host_comp.toRaw(&host_buf) catch return false;
    const host = std.mem.trimEnd(u8, stripIpBracketsAndScope(raw_host), ".");

    const pathname = switch (uri.path) {
        .raw => |s| s,
        .percent_encoded => |s| s,
    };

    if (isSubdomainOrExact(host, "x.com") or isSubdomainOrExact(host, "twitter.com")) {
        return matchesXWriteOps(pathname) or matchesXWriteRest(pathname);
    }

    if (isSubdomainOrExact(host, "reddit.com") or isSubdomainOrExact(host, "redd.it")) {
        if (matchesRedditWritePath(pathname)) return true;
        if (std.ascii.startsWithIgnoreCase(host, "gql")) {
            return matchesRedditGqlMutation(post_data);
        }
    }

    return false;
}

/// Resolves `file_path` via realpath and verifies it lies strictly inside one of the
/// resolved `allowed_roots`. Returns the resolved canonical path owned by `allocator`,
/// or `null` if the file does not exist or is outside all allowed roots.
pub fn isSafePathUnder(
    allocator: std.mem.Allocator,
    io: std.Io,
    file_path: []const u8,
    allowed_roots: []const []const u8,
) !?[]u8 {
    if (file_path.len == 0 or allowed_roots.len == 0) return null;

    const real_file_z = std.Io.Dir.cwd().realPathFileAlloc(io, file_path, allocator) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer allocator.free(real_file_z);
    const real_file: []const u8 = real_file_z;

    for (allowed_roots) |root| {
        if (root.len == 0) continue;
        const real_root_z = std.Io.Dir.cwd().realPathFileAlloc(io, root, allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => continue,
        };
        defer allocator.free(real_root_z);
        const real_root_raw: []const u8 = real_root_z;
        const real_root = if (real_root_raw.len > 1)
            std.mem.trimEnd(u8, real_root_raw, "/")
        else
            real_root_raw;

        const is_inside = if (std.mem.eql(u8, real_root, "/"))
            real_file.len > 1 and real_file[0] == '/'
        else
            real_file.len > real_root.len and
                std.mem.startsWith(u8, real_file, real_root) and
                real_file[real_root.len] == '/';

        if (is_inside) {
            return try allocator.dupe(u8, real_file);
        }
    }

    return null;
}

/// Returns true if `path` has a supported image file extension (case-insensitive).
pub fn hasImageExtension(path: []const u8) bool {
    const ext = std.fs.path.extension(path);
    return std.ascii.eqlIgnoreCase(ext, ".png") or
        std.ascii.eqlIgnoreCase(ext, ".jpg") or
        std.ascii.eqlIgnoreCase(ext, ".jpeg") or
        std.ascii.eqlIgnoreCase(ext, ".webp") or
        std.ascii.eqlIgnoreCase(ext, ".gif");
}

test "isPrivateIp matches all IPv4 and IPv6 private ranges" {
    // Private IPv4
    try std.testing.expect(isPrivateIp("10.0.0.1"));
    try std.testing.expect(isPrivateIp("127.0.0.1"));
    try std.testing.expect(isPrivateIp("0.0.0.0"));
    try std.testing.expect(isPrivateIp("172.16.0.1"));
    try std.testing.expect(isPrivateIp("172.31.255.254"));
    try std.testing.expect(isPrivateIp("192.168.1.1"));
    try std.testing.expect(isPrivateIp("169.254.169.254"));
    try std.testing.expect(isPrivateIp("100.64.0.1"));
    try std.testing.expect(isPrivateIp("100.127.255.255"));
    try std.testing.expect(isPrivateIp("224.0.0.1"));
    try std.testing.expect(isPrivateIp("255.255.255.255"));

    // Public IPv4
    try std.testing.expect(!isPrivateIp("1.1.1.1"));
    try std.testing.expect(!isPrivateIp("8.8.8.8"));
    try std.testing.expect(!isPrivateIp("172.15.0.1"));
    try std.testing.expect(!isPrivateIp("172.32.0.1"));
    try std.testing.expect(!isPrivateIp("100.63.255.255"));
    try std.testing.expect(!isPrivateIp("100.128.0.1"));
    try std.testing.expect(!isPrivateIp("223.255.255.255"));

    // Private IPv6
    try std.testing.expect(isPrivateIp("::1"));
    try std.testing.expect(isPrivateIp("[::1]"));
    try std.testing.expect(isPrivateIp("::"));
    try std.testing.expect(isPrivateIp("fc00::1"));
    try std.testing.expect(isPrivateIp("fd12:3456::1"));
    try std.testing.expect(isPrivateIp("fe80::1"));
    try std.testing.expect(isPrivateIp("febf::1234"));
    try std.testing.expect(isPrivateIp("::ffff:127.0.0.1"));
    try std.testing.expect(isPrivateIp("::ffff:192.168.0.5"));

    // Public IPv6
    try std.testing.expect(!isPrivateIp("2606:4700:4700::1111"));
    try std.testing.expect(!isPrivateIp("::ffff:8.8.8.8"));
}

test "DnsGuard blocks localhost, local domains, private IPs, and validates URLs" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var guard = DnsGuard.init(alloc, io);
    defer guard.deinit();

    try std.testing.expect(guard.hostBlocked("localhost"));
    try std.testing.expect(guard.hostBlocked("LOCALHOST."));
    try std.testing.expect(guard.hostBlocked("sub.localhost"));
    try std.testing.expect(guard.hostBlocked("printer.local"));
    try std.testing.expect(guard.hostBlocked("api.internal"));
    try std.testing.expect(guard.hostBlocked("router.lan"));
    try std.testing.expect(guard.hostBlocked("127.0.0.1"));
    try std.testing.expect(guard.hostBlocked("[::1]"));
    try std.testing.expect(guard.hostBlocked("192.168.10.2"));
    try std.testing.expect(!guard.hostBlocked("8.8.8.8"));
    try std.testing.expect(!guard.hostBlocked("1.1.1.1"));

    try std.testing.expectError(error.UnsupportedScheme, guard.checkUrl(alloc, "file:///etc/passwd", true));
    try std.testing.expectError(error.UnsupportedScheme, guard.checkUrl(alloc, "javascript:alert(1)", true));
    try std.testing.expectError(error.PrivateHostBlocked, guard.checkUrl(alloc, "http://127.0.0.1:9303/json", true));
    try std.testing.expectError(error.PrivateHostBlocked, guard.checkUrl(alloc, "https://metadata.internal/latest", true));

    const allowed_public = try guard.checkUrl(alloc, "https://1.1.1.1/dns-query", true);
    defer alloc.free(allowed_public);
    try std.testing.expectEqualStrings("https://1.1.1.1/dns-query", allowed_public);

    const allowed_when_disabled = try guard.checkUrl(alloc, "http://127.0.0.1:8080/ok", false);
    defer alloc.free(allowed_when_disabled);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080/ok", allowed_when_disabled);
}

test "isWriteRequest detects X/Twitter and Reddit mutations accurately" {
    // Safe read methods
    try std.testing.expect(!isWriteRequest("GET", "https://x.com/i/api/graphql/abc123/CreateTweet", ""));
    try std.testing.expect(!isWriteRequest("HEAD", "https://www.reddit.com/api/comment", ""));
    try std.testing.expect(!isWriteRequest("OPTIONS", "https://x.com/i/api/1.1/statuses/update.json", ""));

    // X/Twitter GraphQL mutations
    try std.testing.expect(isWriteRequest("POST", "https://x.com/i/api/graphql/abc123/CreateTweet", "{}"));
    try std.testing.expect(isWriteRequest("POST", "https://api.twitter.com/i/api/graphql/xyz/FavoriteTweet", "{}"));
    try std.testing.expect(isWriteRequest("POST", "https://x.com/i/api/graphql/q9/DeleteBookmark", "{}"));
    try std.testing.expect(!isWriteRequest("POST", "https://x.com/i/api/graphql/abc123/HomeTimeline", "{}"));

    // X/Twitter 1.1 REST writes
    try std.testing.expect(isWriteRequest("POST", "https://x.com/i/api/1.1/friendships/create.json", ""));
    try std.testing.expect(isWriteRequest("POST", "https://upload.twitter.com/1.1/media/upload.json", ""));
    try std.testing.expect(isWriteRequest("POST", "https://x.com/i/api/1.1/dm/new2.json", ""));
    try std.testing.expect(!isWriteRequest("POST", "https://x.com/i/api/1.1/onboarding/task.json", ""));

    // Reddit API & shreddit writes
    try std.testing.expect(isWriteRequest("POST", "https://www.reddit.com/api/comment", ""));
    try std.testing.expect(isWriteRequest("POST", "https://old.reddit.com/api/vote", ""));
    try std.testing.expect(isWriteRequest("POST", "https://www.reddit.com/svc/shreddit/comment-composer", ""));
    try std.testing.expect(isWriteRequest("POST", "https://www.reddit.com/svc/shreddit/vote-post", ""));
    try std.testing.expect(!isWriteRequest("POST", "https://www.reddit.com/svc/shreddit/feed-events", ""));

    // Reddit GQL mutations in POST body
    try std.testing.expect(isWriteRequest("POST", "https://gql.reddit.com/", "{\"query\":\"mutation Upvote($id: ID!){}\"}"));
    try std.testing.expect(isWriteRequest("POST", "https://gql-fed.reddit.com/", "{\"operationName\" : \"CreatePostComment\"}"));
    try std.testing.expect(!isWriteRequest("POST", "https://gql.reddit.com/", "{\"operationName\":\"GetSubredditFeed\"}"));

    // Unrelated hosts are never blocked
    try std.testing.expect(!isWriteRequest("POST", "https://example.com/api/comment", "mutation"));
}

test "isSafePathUnder enforces canonical containment and blocks escapes" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "allowed/sub");
    try tmp.dir.createDirPath(io, "outside");
    try tmp.dir.writeFile(io, .{ .sub_path = "allowed/sub/pic.png", .data = "png" });
    try tmp.dir.writeFile(io, .{ .sub_path = "outside/secret.png", .data = "secret" });
    try tmp.dir.symLink(io, "../outside/secret.png", "allowed/escape.png", .{});

    const base = try tmp.dir.realPathFileAlloc(io, ".", alloc);
    defer alloc.free(base);

    const allowed_root = try std.fs.path.join(alloc, &.{ base, "allowed" });
    defer alloc.free(allowed_root);
    const good_path = try std.fs.path.join(alloc, &.{ base, "allowed", "sub", "pic.png" });
    defer alloc.free(good_path);
    const bad_path = try std.fs.path.join(alloc, &.{ base, "outside", "secret.png" });
    defer alloc.free(bad_path);
    const symlink_escape = try std.fs.path.join(alloc, &.{ base, "allowed", "escape.png" });
    defer alloc.free(symlink_escape);

    const roots = [_][]const u8{allowed_root};

    const resolved = (try isSafePathUnder(alloc, io, good_path, &roots)) orelse return error.TestUnexpectedResult;
    defer alloc.free(resolved);
    try std.testing.expect(std.mem.endsWith(u8, resolved, "/allowed/sub/pic.png"));

    // Outside file rejected
    try std.testing.expect((try isSafePathUnder(alloc, io, bad_path, &roots)) == null);
    // Symlink escaping outside root rejected
    try std.testing.expect((try isSafePathUnder(alloc, io, symlink_escape, &roots)) == null);
    // Root directory itself is not strictly inside itself
    try std.testing.expect((try isSafePathUnder(alloc, io, allowed_root, &roots)) == null);
}

test "hasImageExtension matches supported image extensions case-insensitively" {
    try std.testing.expect(hasImageExtension("photo.png"));
    try std.testing.expect(hasImageExtension("PHOTO.JPG"));
    try std.testing.expect(hasImageExtension("/tmp/a.JPEG"));
    try std.testing.expect(hasImageExtension("anim.WeBp"));
    try std.testing.expect(hasImageExtension("cat.gif"));
    try std.testing.expect(!hasImageExtension("doc.pdf"));
    try std.testing.expect(!hasImageExtension("image.svg"));
    try std.testing.expect(!hasImageExtension("noext"));
}
