const std = @import("std");
const builtin = @import("builtin");
pub const types = @import("types.zig");
pub const security = @import("security.zig");
pub const ws = @import("ws.zig");

pub const max_cdp_message_bytes: usize = 32 * 1024 * 1024;
const max_chrome_log_bytes: u64 = 5_000_000;

pub const CdpError = error{
    BrowserLocked,
    BrowserNotConnected,
    ChromeStartFailed,
    CdpTimeout,
    CdpCommandFailed,
    InvalidCdpResponse,
    TabNotFound,
    OutOfMemory,
};

pub const Tab = struct {
    id: u64,
    target_id: []u8,
    session_id: []u8,
    last_used_ms: i64,
    closed: bool,
};

const PendingCall = struct {
    event: std.Io.Event = .unset,
    done: bool = false,
    result_json: ?[]u8 = null,
    error_msg: ?[]u8 = null,
};

pub const BrowserManager = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: types.BrokerConfig,
    guard: *security.DnsGuard,

    lifecycle_mutex: std.Io.Mutex = .init,
    connected: std.atomic.Value(bool) = .init(false),
    stopping: std.atomic.Value(bool) = .init(false),
    ws_client: ?*ws.WsClient = null,
    chrome_child: ?std.process.Child = null,
    reader_thread: ?std.Thread = null,

    next_cmd_id: std.atomic.Value(u64) = .init(1),
    next_tab_id: std.atomic.Value(u64) = .init(1),

    pending_mutex: std.Io.Mutex = .init,
    pending: std.AutoHashMapUnmanaged(u64, *PendingCall) = .{},

    tabs_mutex: std.Io.Mutex = .init,
    tabs: std.ArrayList(Tab) = .empty,
    anchor_target_id: ?[]u8 = null,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        cfg: types.BrokerConfig,
        guard: *security.DnsGuard,
    ) !BrowserManager {
        return .{
            .allocator = allocator,
            .io = io,
            .cfg = cfg,
            .guard = guard,
        };
    }

    pub fn deinit(self: *BrowserManager) void {
        self.stopBrowser();
        self.tabs_mutex.lockUncancelable(self.io);
        for (self.tabs.items) |t| {
            self.allocator.free(t.target_id);
            self.allocator.free(t.session_id);
        }
        self.tabs.deinit(self.allocator);
        if (self.anchor_target_id) |aid| {
            self.allocator.free(aid);
            self.anchor_target_id = null;
        }
        self.tabs_mutex.unlock(self.io);

        self.pending_mutex.lockUncancelable(self.io);
        self.pending.deinit(self.allocator);
        self.pending_mutex.unlock(self.io);
    }

    pub fn isConnected(self: *BrowserManager) bool {
        return self.connected.load(.acquire);
    }

    fn nowMs(self: *BrowserManager) i64 {
        return std.Io.Clock.real.now(self.io).toMilliseconds();
    }

    fn awakeMs(self: *BrowserManager) i64 {
        return std.Io.Clock.awake.now(self.io).toMilliseconds();
    }

    fn sleepMs(self: *BrowserManager, ms: i64) void {
        if (ms <= 0) return;
        std.Io.sleep(self.io, .fromMilliseconds(ms), .awake) catch {};
    }

    fn fileExists(self: *BrowserManager, path: []const u8) bool {
        if (path.len == 0) return false;
        _ = std.Io.Dir.cwd().statFile(self.io, path, .{}) catch return false;
        return true;
    }

    fn runCommandExitZero(self: *BrowserManager, argv: []const []const u8) bool {
        const res = std.process.run(self.allocator, self.io, .{
            .argv = argv,
            .stdout_limit = .limited(64 * 1024),
            .stderr_limit = .limited(64 * 1024),
        }) catch return false;
        defer self.allocator.free(res.stdout);
        defer self.allocator.free(res.stderr);
        return switch (res.term) {
            .exited => |code| code == 0,
            else => false,
        };
    }

    fn probeChromeMajorVersion(self: *BrowserManager) ![]u8 {
        const fallback = "155";
        const res = std.process.run(self.allocator, self.io, .{
            .argv = &.{ self.cfg.chrome_bin, "--version" },
            .stdout_limit = .limited(4096),
            .stderr_limit = .limited(4096),
        }) catch return try self.allocator.dupe(u8, fallback);
        defer self.allocator.free(res.stdout);
        defer self.allocator.free(res.stderr);

        const text = if (res.stdout.len > 0) res.stdout else res.stderr;
        var start: ?usize = null;
        var end: usize = 0;
        for (text, 0..) |c, idx| {
            if (std.ascii.isDigit(c)) {
                if (start == null) start = idx;
                end = idx + 1;
            } else if (start != null) {
                break;
            }
        }
        if (start) |s| {
            if (end > s) return try self.allocator.dupe(u8, text[s..end]);
        }
        return try self.allocator.dupe(u8, fallback);
    }

    fn openRotatedChromeLog(self: *BrowserManager) ?std.Io.File {
        if (self.cfg.chrome_log.len == 0) return null;

        if (std.fs.path.dirname(self.cfg.chrome_log)) |parent| {
            if (parent.len > 0) {
                std.Io.Dir.cwd().createDirPath(self.io, parent) catch {};
            }
        }

        if (std.Io.Dir.cwd().statFile(self.io, self.cfg.chrome_log, .{})) |st| {
            if (st.size > max_chrome_log_bytes) {
                if (std.fmt.allocPrint(self.allocator, "{s}.1", .{self.cfg.chrome_log})) |rotated| {
                    defer self.allocator.free(rotated);
                    std.Io.Dir.cwd().rename(self.cfg.chrome_log, std.Io.Dir.cwd(), rotated, self.io) catch {};
                } else |_| {}
            }
        } else |_| {}

        const file = std.Io.Dir.cwd().createFile(self.io, self.cfg.chrome_log, .{
            .truncate = false,
        }) catch return null;

        if (builtin.os.tag != .windows and builtin.os.tag != .wasi) {
            // Set O_APPEND so stdout and stderr writes never overwrite earlier log lines.
            const flags = std.posix.system.fcntl(file.handle, std.posix.F.GETFL, @as(usize, 0));
            if (flags >= 0) {
                var o_flags: std.posix.O = @bitCast(@as(u32, @intCast(flags)));
                o_flags.APPEND = true;
                _ = std.posix.system.fcntl(file.handle, std.posix.F.SETFL, @as(usize, @as(u32, @bitCast(o_flags))));
            }
        }

        return file;
    }

    /// Ensures Chrome is running and CDP WebSocket is connected.
    pub fn ensureBrowser(self: *BrowserManager) !void {
        if (self.isConnected()) return;

        self.lifecycle_mutex.lockUncancelable(self.io);
        defer self.lifecycle_mutex.unlock(self.io);

        if (self.isConnected()) return;

        // Clean up any dead prior reader thread / ws handle before restarting.
        self.cleanupDisconnectedHandles();

        const pattern = try std.fmt.allocPrint(self.allocator, "user-data-dir={s}", .{self.cfg.profile_dir});
        defer self.allocator.free(pattern);

        // 1. Check login lock file
        if (self.cfg.lock_file.len > 0 and self.fileExists(self.cfg.lock_file)) {
            const login_running = self.runCommandExitZero(&.{ "/usr/bin/pgrep", "-f", pattern });
            if (login_running) return error.BrowserLocked;
            std.Io.Dir.cwd().deleteFile(self.io, self.cfg.lock_file) catch {};
        }

        // 2. Kill any orphan Chrome holding this profile
        if (self.runCommandExitZero(&.{ "/usr/bin/pkill", "-KILL", "-f", pattern })) {
            self.sleepMs(500);
        }

        // 3. Prepare directories & clean profile caches (keep Cookies/Login)
        try std.Io.Dir.cwd().createDirPath(self.io, self.cfg.profile_dir);
        try std.Io.Dir.cwd().createDirPath(self.io, self.cfg.out_dir);
        const shots_dir = try std.fs.path.join(self.allocator, &.{ self.cfg.out_dir, "shots" });
        defer self.allocator.free(shots_dir);
        const dl_dir = try std.fs.path.join(self.allocator, &.{ self.cfg.out_dir, "downloads" });
        defer self.allocator.free(dl_dir);
        try std.Io.Dir.cwd().createDirPath(self.io, shots_dir);
        try std.Io.Dir.cwd().createDirPath(self.io, dl_dir);

        cleanProfile(self.io, self.allocator, self.cfg.profile_dir);

        // 4. Probe Chrome major version to build non-headless UA
        const major = try self.probeChromeMajorVersion();
        defer self.allocator.free(major);
        const ua_flag = try std.fmt.allocPrint(
            self.allocator,
            "--user-agent=Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{s}.0.0.0 Safari/537.36",
            .{major},
        );
        defer self.allocator.free(ua_flag);

        const user_data_flag = try std.fmt.allocPrint(self.allocator, "--user-data-dir={s}", .{self.cfg.profile_dir});
        defer self.allocator.free(user_data_flag);
        const port_flag = try std.fmt.allocPrint(self.allocator, "--remote-debugging-port={d}", .{self.cfg.cdp_port});
        defer self.allocator.free(port_flag);

        // 5. Build spawn argv (wrapper via sudo if configured, otherwise chrome_bin directly)
        var argv = try buildChromeLaunchArgv(self.allocator, self.cfg, user_data_flag, port_flag, ua_flag);
        defer argv.deinit(self.allocator);

        var child_env = try buildChromeEnv(self.allocator, self.cfg);
        defer child_env.deinit();

        const log_file = self.openRotatedChromeLog();
        defer if (log_file) |f| f.close(self.io);

        const stdio_out: std.process.SpawnOptions.StdIo = if (log_file) |f| .{ .file = f } else .ignore;

        const child = try std.process.spawn(self.io, .{
            .argv = argv.items,
            .environ_map = &child_env,
            .stdin = .ignore,
            .stdout = stdio_out,
            .stderr = stdio_out,
        });
        self.chrome_child = child;

        // 6. Poll http://127.0.0.1:<port>/json/version up to 30s
        const ws_url = self.pollDebuggerUrl(30_000) orelse {
            self.stopBrowserLocked();
            return error.ChromeStartFailed;
        };
        defer self.allocator.free(ws_url);

        const ws_uri = std.Uri.parse(ws_url) catch {
            self.stopBrowserLocked();
            return error.ChromeStartFailed;
        };
        const ws_path = switch (ws_uri.path) {
            .raw => |s| s,
            .percent_encoded => |s| s,
        };

        // 7. Connect WebSocket & start CDP reader thread
        self.attachWsAndStartReader("127.0.0.1", self.cfg.cdp_port, ws_path) catch |err| {
            self.stopBrowserLocked();
            return err;
        };

        // 8. Browser-level initialization
        self.initializeBrowserSession(dl_dir);
    }

    /// Connects a `WsClient` to `host:port/ws_path` and spawns the background CDP reader loop.
    /// Separated from `ensureBrowser` so unit tests can attach to a mock CDP WebSocket server.
    fn attachWsAndStartReader(self: *BrowserManager, host: []const u8, port: u16, ws_path: []const u8) !void {
        const client_ptr = try self.allocator.create(ws.WsClient);
        errdefer self.allocator.destroy(client_ptr);

        client_ptr.* = try ws.WsClient.connect(self.allocator, self.io, host, port, ws_path);
        errdefer client_ptr.close();

        self.stopping.store(false, .release);
        self.ws_client = client_ptr;
        self.connected.store(true, .release);

        self.reader_thread = std.Thread.spawn(.{}, readerLoop, .{self}) catch |err| {
            self.connected.store(false, .release);
            self.ws_client = null;
            return err;
        };
    }

    fn initializeBrowserSession(self: *BrowserManager, dl_dir: []const u8) void {
        // Browser.setDownloadBehavior
        if (buildDownloadBehaviorParams(self.allocator, dl_dir)) |params| {
            defer self.allocator.free(params);
            if (self.sendCommandAlloc(self.allocator, null, "Browser.setDownloadBehavior", params, 5_000)) |res| {
                self.allocator.free(res);
            } else |_| {}
        } else |_| {}

        // Target.setDiscoverTargets
        if (self.sendCommandAlloc(self.allocator, null, "Target.setDiscoverTargets", "{\"discover\":true}", 5_000)) |res| {
            self.allocator.free(res);
        } else |_| {}

        // Close initial about:blank page target(s)
        if (self.sendCommandAlloc(self.allocator, null, "Target.getTargets", "{}", 5_000)) |res| {
            defer self.allocator.free(res);
            self.closeInitialBlankTargets(res);
        } else |_| {}
    }

    fn needsAnchorTab(self: *const BrowserManager) bool {
        return self.cfg.keep_warm or !self.cfg.headless;
    }

    fn hasAnchorTab(self: *BrowserManager) bool {
        self.tabs_mutex.lockUncancelable(self.io);
        defer self.tabs_mutex.unlock(self.io);
        return self.anchor_target_id != null;
    }

    fn setAnchorTab(self: *BrowserManager, target_id: []const u8) void {
        const copy = self.allocator.dupe(u8, target_id) catch return;
        self.tabs_mutex.lockUncancelable(self.io);
        if (self.anchor_target_id) |old| {
            self.allocator.free(old);
        }
        self.anchor_target_id = copy;
        self.tabs_mutex.unlock(self.io);
    }

    fn clearAnchorTabIfMatches(self: *BrowserManager, target_id: []const u8) void {
        self.tabs_mutex.lockUncancelable(self.io);
        if (self.anchor_target_id) |aid| {
            if (std.mem.eql(u8, aid, target_id)) {
                self.allocator.free(aid);
                self.anchor_target_id = null;
            }
        }
        self.tabs_mutex.unlock(self.io);
    }

    /// Ensures Chrome has an anchor `about:blank` page target when running headed or
    /// `keep_warm`, so closing all bot-managed tabs never exits the Chrome process.
    fn ensureAnchorTab(self: *BrowserManager) void {
        if (!self.needsAnchorTab() or !self.isConnected()) return;
        if (self.hasAnchorTab()) return;

        const create_res = self.sendCommandAlloc(
            self.allocator,
            null,
            "Target.createTarget",
            "{\"url\":\"about:blank\"}",
            5_000,
        ) catch return;
        defer self.allocator.free(create_res);

        const tid = extractJsonStringFieldAlloc(self.allocator, create_res, "targetId") catch return;
        self.tabs_mutex.lockUncancelable(self.io);
        if (self.anchor_target_id) |old| {
            self.allocator.free(old);
        }
        self.anchor_target_id = tid;
        self.tabs_mutex.unlock(self.io);
    }

    fn closeInitialBlankTargets(self: *BrowserManager, targets_json: []const u8) void {
        var parsed = std.json.parseFromSlice(std.json.Value, self.allocator, targets_json, .{}) catch return;
        defer parsed.deinit();
        if (parsed.value != .object) return;
        const infos = parsed.value.object.get("targetInfos") orelse return;
        if (infos != .array) return;

        const keep_anchor = self.needsAnchorTab();
        var kept_anchor = false;

        for (infos.array.items) |item| {
            if (item != .object) continue;
            const kind = getJsonString(item.object, "type") orelse continue;
            const url = getJsonString(item.object, "url") orelse continue;
            const tid = getJsonString(item.object, "targetId") orelse continue;
            if (std.mem.eql(u8, kind, "page") and
                (std.mem.eql(u8, url, "about:blank") or url.len == 0))
            {
                if (keep_anchor and !kept_anchor) {
                    self.setAnchorTab(tid);
                    kept_anchor = true;
                    continue;
                }
                if (buildSingleStringParam(self.allocator, "targetId", tid)) |params| {
                    defer self.allocator.free(params);
                    if (self.sendCommandAlloc(self.allocator, null, "Target.closeTarget", params, 3_000)) |r| {
                        self.allocator.free(r);
                    } else |_| {}
                } else |_| {}
            }
        }

        if (keep_anchor and !kept_anchor) {
            self.ensureAnchorTab();
        }
    }

    fn pollDebuggerUrl(self: *BrowserManager, max_wait_ms: i64) ?[]u8 {
        const deadline = self.awakeMs() + max_wait_ms;
        while (self.awakeMs() < deadline) {
            if (self.fetchDebuggerUrlOnce()) |url| return url;
            self.sleepMs(500);
        }
        return null;
    }

    fn fetchDebuggerUrlOnce(self: *BrowserManager) ?[]u8 {
        const addr = std.Io.net.IpAddress.parseIp4("127.0.0.1", self.cfg.cdp_port) catch return null;
        var stream = addr.connect(self.io, .{ .mode = .stream }) catch return null;
        defer stream.close(self.io);

        var req_buf: [256]u8 = undefined;
        const req = std.fmt.bufPrint(
            &req_buf,
            "GET /json/version HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\nConnection: close\r\n\r\n",
            .{self.cfg.cdp_port},
        ) catch return null;

        var wbuf: [512]u8 = undefined;
        var writer = stream.writer(self.io, &wbuf);
        writer.interface.writeAll(req) catch return null;
        writer.interface.flush() catch return null;

        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(self.allocator);

        var tmp: [4096]u8 = undefined;
        var reader = stream.reader(self.io, &.{});
        var content_length: ?usize = null;
        var body_start: ?usize = null;
        while (resp.items.len < 65536) {
            var vec = [_][]u8{&tmp};
            const n = reader.interface.readVec(&vec) catch break;
            if (n == 0) break;
            resp.appendSlice(self.allocator, tmp[0..n]) catch return null;
            if (body_start == null) {
                if (std.mem.indexOf(u8, resp.items, "\r\n\r\n")) |sep| {
                    body_start = sep + 4;
                    var lines = std.mem.splitSequence(u8, resp.items[0..sep], "\r\n");
                    while (lines.next()) |line| {
                        if (std.mem.indexOfScalar(u8, line, ':')) |colon| {
                            const hname = std.mem.trim(u8, line[0..colon], " \t");
                            if (std.ascii.eqlIgnoreCase(hname, "Content-Length")) {
                                const hval = std.mem.trim(u8, line[colon + 1 ..], " \t");
                                content_length = std.fmt.parseInt(usize, hval, 10) catch null;
                            }
                        }
                    }
                }
            }
            if (body_start) |bs| {
                if (content_length) |cl| {
                    if (resp.items.len - bs >= cl) break;
                }
            }
        }

        const sep = std.mem.indexOf(u8, resp.items, "\r\n\r\n") orelse return null;
        const body = std.mem.trim(u8, resp.items[sep + 4 ..], " \t\r\n");
        if (body.len == 0) return null;

        var parsed = std.json.parseFromSlice(std.json.Value, self.allocator, body, .{}) catch return null;
        defer parsed.deinit();
        if (parsed.value != .object) return null;
        const ws_url = getJsonString(parsed.value.object, "webSocketDebuggerUrl") orelse return null;
        if (ws_url.len == 0) return null;
        return self.allocator.dupe(u8, ws_url) catch null;
    }

    fn cleanupDisconnectedHandles(self: *BrowserManager) void {
        if (self.ws_client) |c| {
            c.shutdown();
        }
        if (self.reader_thread) |t| {
            t.join();
            self.reader_thread = null;
        }
        if (self.ws_client) |c| {
            c.close();
            self.allocator.destroy(c);
            self.ws_client = null;
        }
    }

    pub fn stopBrowser(self: *BrowserManager) void {
        self.lifecycle_mutex.lockUncancelable(self.io);
        defer self.lifecycle_mutex.unlock(self.io);
        self.stopBrowserLocked();
    }

    fn stopBrowserLocked(self: *BrowserManager) void {
        self.stopping.store(true, .release);
        self.connected.store(false, .release);

        if (self.ws_client) |c| {
            c.shutdown();
        }
        if (self.reader_thread) |t| {
            t.join();
            self.reader_thread = null;
        }
        if (self.ws_client) |c| {
            c.close();
            self.allocator.destroy(c);
            self.ws_client = null;
        }

        self.failAllPending("browser stopped");

        // Clear tracked tabs and anchor target
        self.tabs_mutex.lockUncancelable(self.io);
        for (self.tabs.items) |t| {
            self.allocator.free(t.target_id);
            self.allocator.free(t.session_id);
        }
        self.tabs.clearRetainingCapacity();
        if (self.anchor_target_id) |aid| {
            self.allocator.free(aid);
            self.anchor_target_id = null;
        }
        self.tabs_mutex.unlock(self.io);

        // Terminate Chrome child gracefully (SIGTERM -> 1.5s -> SIGKILL)
        if (self.chrome_child) |*child| {
            if (builtin.os.tag != .windows and builtin.os.tag != .wasi) {
                if (child.id) |pid| {
                    _ = std.posix.system.kill(pid, .TERM);
                }
            }
            self.sleepMs(1500);
            child.kill(self.io);
            self.chrome_child = null;
        }

        // Kill any lingering orphan Chrome unless login lock is held
        if (self.cfg.profile_dir.len > 0 and
            (self.cfg.lock_file.len == 0 or !self.fileExists(self.cfg.lock_file)))
        {
            if (std.fmt.allocPrint(self.allocator, "user-data-dir={s}", .{self.cfg.profile_dir})) |pattern| {
                defer self.allocator.free(pattern);
                _ = self.runCommandExitZero(&.{ "/usr/bin/pkill", "-KILL", "-f", pattern });
            } else |_| {}
        }

        if (self.cfg.profile_dir.len > 0) {
            cleanProfile(self.io, self.allocator, self.cfg.profile_dir);
        }

        // Clean shots/ and downloads/ contents (keep directories)
        if (self.cfg.out_dir.len > 0) {
            for ([_][]const u8{ "shots", "downloads" }) |sub| {
                if (std.fs.path.join(self.allocator, &.{ self.cfg.out_dir, sub })) |dir_path| {
                    defer self.allocator.free(dir_path);
                    cleanDirectoryContents(self.io, self.allocator, dir_path);
                } else |_| {}
            }
        }

        self.stopping.store(false, .release);
    }

    fn readerLoop(self: *BrowserManager) void {
        const client = self.ws_client orelse return;
        while (self.connected.load(.acquire)) {
            const msg = client.readMessageAlloc(self.allocator, max_cdp_message_bytes) catch {
                break;
            };
            defer self.allocator.free(msg);
            self.handleIncomingMessage(msg);
        }

        const was_stopping = self.stopping.load(.acquire);
        self.connected.store(false, .release);
        self.failAllPending("cdp connection closed");

        // Mark all open tabs as closed and drop stale anchor target ID
        self.tabs_mutex.lockUncancelable(self.io);
        for (self.tabs.items) |*t| {
            t.closed = true;
        }
        if (self.anchor_target_id) |aid| {
            self.allocator.free(aid);
            self.anchor_target_id = null;
        }
        self.tabs_mutex.unlock(self.io);

        // If disconnected unexpectedly (not during stopBrowser) and no login lock, kill orphan Chrome.
        if (!was_stopping and self.cfg.profile_dir.len > 0 and
            (self.cfg.lock_file.len == 0 or !self.fileExists(self.cfg.lock_file)))
        {
            if (self.chrome_child) |*c| {
                if (builtin.os.tag != .windows and builtin.os.tag != .wasi) {
                    if (c.id) |pid| {
                        _ = std.posix.system.kill(pid, .KILL);
                    }
                }
            }
            if (std.fmt.allocPrint(self.allocator, "user-data-dir={s}", .{self.cfg.profile_dir})) |pattern| {
                defer self.allocator.free(pattern);
                _ = self.runCommandExitZero(&.{ "/usr/bin/pkill", "-KILL", "-f", pattern });
            } else |_| {}
        }
    }

    fn handleIncomingMessage(self: *BrowserManager, raw_json: []const u8) void {
        var parsed = std.json.parseFromSlice(std.json.Value, self.allocator, raw_json, .{}) catch return;
        defer parsed.deinit();
        if (parsed.value != .object) return;
        const obj = parsed.value.object;

        // 1. Response to a pending RPC command (has integer "id")
        if (obj.get("id")) |id_val| {
            if (id_val == .integer and id_val.integer >= 0) {
                const id: u64 = @intCast(id_val.integer);
                self.resolvePending(id, obj);
            }
            return;
        }

        // 2. Asynchronous CDP event (has string "method")
        const method = getJsonString(obj, "method") orelse return;
        const session_id = getJsonString(obj, "sessionId");
        const params_val = obj.get("params");

        if (std.mem.eql(u8, method, "Fetch.requestPaused")) {
            if (params_val) |pv| {
                if (pv == .object) self.onFetchRequestPaused(session_id, pv.object);
            }
        } else if (std.mem.eql(u8, method, "Page.javascriptDialogOpening")) {
            self.sendCommandNoWait(session_id, "Page.handleJavaScriptDialog", "{\"accept\":false}");
        } else if (std.mem.eql(u8, method, "Target.targetCreated")) {
            if (params_val) |pv| {
                if (pv == .object) self.onTargetCreated(pv.object);
            }
        } else if (std.mem.eql(u8, method, "Target.targetDestroyed")) {
            if (params_val) |pv| {
                if (pv == .object) {
                    if (getJsonString(pv.object, "targetId")) |tid| {
                        self.markTabClosedByTarget(tid);
                        self.clearAnchorTabIfMatches(tid);
                    }
                }
            }
        } else if (std.mem.eql(u8, method, "Target.detachedFromTarget")) {
            if (params_val) |pv| {
                if (pv == .object) {
                    if (getJsonString(pv.object, "sessionId")) |sid| {
                        self.markTabClosedBySession(sid);
                    }
                }
            }
        }
    }

    fn onFetchRequestPaused(self: *BrowserManager, session_id: ?[]const u8, params: std.json.ObjectMap) void {
        const req_id = getJsonString(params, "requestId") orelse return;
        const req_val = params.get("request") orelse {
            self.failFetchRequest(session_id, req_id, "AccessDenied");
            return;
        };
        if (req_val != .object) {
            self.failFetchRequest(session_id, req_id, "AccessDenied");
            return;
        }

        const url = getJsonString(req_val.object, "url") orelse "";
        const method = getJsonString(req_val.object, "method") orelse "GET";
        const post_data = getJsonString(req_val.object, "postData") orelse "";

        // Enforce read-only social media policy
        if (self.cfg.readonly_social and security.isWriteRequest(method, url, post_data)) {
            self.failFetchRequest(session_id, req_id, "BlockedByClient");
            return;
        }

        // Enforce scheme and private-network blocking policy
        const uri = std.Uri.parse(url) catch {
            self.failFetchRequest(session_id, req_id, "AccessDenied");
            return;
        };

        if (std.ascii.eqlIgnoreCase(uri.scheme, "data") or
            std.ascii.eqlIgnoreCase(uri.scheme, "blob"))
        {
            self.continueFetchRequest(session_id, req_id);
            return;
        }

        if (std.ascii.eqlIgnoreCase(uri.scheme, "http") or
            std.ascii.eqlIgnoreCase(uri.scheme, "https") or
            std.ascii.eqlIgnoreCase(uri.scheme, "ws") or
            std.ascii.eqlIgnoreCase(uri.scheme, "wss"))
        {
            const host_comp = uri.host orelse {
                self.failFetchRequest(session_id, req_id, "AccessDenied");
                return;
            };
            var host_buf: [512]u8 = undefined;
            const host = host_comp.toRaw(&host_buf) catch {
                self.failFetchRequest(session_id, req_id, "AccessDenied");
                return;
            };
            if (!self.cfg.block_private_net or !self.guard.hostBlocked(host)) {
                self.continueFetchRequest(session_id, req_id);
                return;
            }
        }

        self.failFetchRequest(session_id, req_id, "AccessDenied");
    }

    fn continueFetchRequest(self: *BrowserManager, session_id: ?[]const u8, req_id: []const u8) void {
        const params = buildSingleStringParam(self.allocator, "requestId", req_id) catch return;
        defer self.allocator.free(params);
        self.sendCommandNoWait(session_id, "Fetch.continueRequest", params);
    }

    fn failFetchRequest(self: *BrowserManager, session_id: ?[]const u8, req_id: []const u8, reason: []const u8) void {
        const params = buildFailRequestParams(self.allocator, req_id, reason) catch return;
        defer self.allocator.free(params);
        self.sendCommandNoWait(session_id, "Fetch.failRequest", params);
    }

    fn onTargetCreated(self: *BrowserManager, params: std.json.ObjectMap) void {
        const info_val = params.get("targetInfo") orelse return;
        if (info_val != .object) return;
        const kind = getJsonString(info_val.object, "type") orelse return;
        if (!std.mem.eql(u8, kind, "page")) return;

        // Only auto-close popups opened by another page (has openerId) that aren't tracked by us.
        const opener_id = getJsonString(info_val.object, "openerId") orelse return;
        if (opener_id.len == 0) return;

        const target_id = getJsonString(info_val.object, "targetId") orelse return;
        if (target_id.len == 0) return;

        self.tabs_mutex.lockUncancelable(self.io);
        var known = false;
        for (self.tabs.items) |t| {
            if (std.mem.eql(u8, t.target_id, target_id)) {
                known = true;
                break;
            }
        }
        self.tabs_mutex.unlock(self.io);

        if (!known) {
            const close_params = buildSingleStringParam(self.allocator, "targetId", target_id) catch return;
            defer self.allocator.free(close_params);
            self.sendCommandNoWait(null, "Target.closeTarget", close_params);
        }
    }

    fn markTabClosedByTarget(self: *BrowserManager, target_id: []const u8) void {
        self.tabs_mutex.lockUncancelable(self.io);
        defer self.tabs_mutex.unlock(self.io);
        for (self.tabs.items) |*t| {
            if (std.mem.eql(u8, t.target_id, target_id)) {
                t.closed = true;
            }
        }
    }

    fn markTabClosedBySession(self: *BrowserManager, session_id: []const u8) void {
        self.tabs_mutex.lockUncancelable(self.io);
        defer self.tabs_mutex.unlock(self.io);
        for (self.tabs.items) |*t| {
            if (std.mem.eql(u8, t.session_id, session_id)) {
                t.closed = true;
            }
        }
    }

    fn resolvePending(self: *BrowserManager, id: u64, obj: std.json.ObjectMap) void {
        self.pending_mutex.lockUncancelable(self.io);
        const removed = self.pending.fetchRemove(id);
        if (removed) |kv| {
            const slot = kv.value;
            if (obj.get("error")) |err_val| {
                slot.error_msg = std.json.Stringify.valueAlloc(self.allocator, err_val, .{}) catch
                    (self.allocator.dupe(u8, "cdp error") catch null);
            } else if (obj.get("result")) |res_val| {
                slot.result_json = std.json.Stringify.valueAlloc(self.allocator, res_val, .{}) catch null;
            } else {
                slot.result_json = self.allocator.dupe(u8, "{}") catch null;
            }
            slot.done = true;
            slot.event.set(self.io);
        }
        self.pending_mutex.unlock(self.io);
    }

    fn failAllPending(self: *BrowserManager, reason: []const u8) void {
        self.pending_mutex.lockUncancelable(self.io);
        var it = self.pending.iterator();
        while (it.next()) |entry| {
            const slot = entry.value_ptr.*;
            if (!slot.done) {
                slot.error_msg = self.allocator.dupe(u8, reason) catch null;
                slot.done = true;
                slot.event.set(self.io);
            }
        }
        self.pending.clearRetainingCapacity();
        self.pending_mutex.unlock(self.io);
    }

    fn sendCommandNoWait(self: *BrowserManager, session_id: ?[]const u8, method: []const u8, params_json: []const u8) void {
        const client = self.ws_client orelse return;
        if (!self.connected.load(.acquire)) return;
        const id = self.next_cmd_id.fetchAdd(1, .monotonic);
        const payload = buildCdpRequestJson(self.allocator, id, session_id, method, params_json) catch return;
        defer self.allocator.free(payload);
        client.sendText(payload) catch {};
    }

    /// Sends a CDP command and waits up to `timeout_ms` for its response.
    /// Returns the serialized `result` JSON string owned by `allocator`.
    pub fn sendCommandAlloc(
        self: *BrowserManager,
        allocator: std.mem.Allocator,
        session_id: ?[]const u8,
        method: []const u8,
        params_json: []const u8,
        timeout_ms: i64,
    ) ![]u8 {
        if (!self.isConnected()) return error.BrowserNotConnected;
        const client = self.ws_client orelse return error.BrowserNotConnected;

        const id = self.next_cmd_id.fetchAdd(1, .monotonic);
        const payload = try buildCdpRequestJson(self.allocator, id, session_id, method, params_json);
        defer self.allocator.free(payload);

        var slot = PendingCall{};

        self.pending_mutex.lockUncancelable(self.io);
        try self.pending.put(self.allocator, id, &slot);
        self.pending_mutex.unlock(self.io);

        client.sendText(payload) catch |err| {
            self.pending_mutex.lockUncancelable(self.io);
            _ = self.pending.remove(id);
            self.pending_mutex.unlock(self.io);
            return err;
        };

        const effective_timeout = if (timeout_ms > 0) timeout_ms else 30_000;
        const deadline_ms = self.awakeMs() + effective_timeout;

        while (true) {
            self.pending_mutex.lockUncancelable(self.io);
            const is_done = slot.done;
            self.pending_mutex.unlock(self.io);
            if (is_done) break;

            const remaining = deadline_ms - self.awakeMs();
            if (remaining <= 0) {
                // Atomically detach slot from pending map under mutex so readerLoop
                // cannot write to this stack frame after we return.
                self.pending_mutex.lockUncancelable(self.io);
                const still_pending = self.pending.remove(id);
                const finished_just_now = slot.done;
                self.pending_mutex.unlock(self.io);

                if (finished_just_now or !still_pending) break;
                return error.CdpTimeout;
            }

            slot.event.waitTimeout(self.io, .{
                .duration = .{
                    .raw = .fromMilliseconds(remaining),
                    .clock = .awake,
                },
            }) catch |err| switch (err) {
                error.Timeout => continue,
                error.Canceled => {
                    self.pending_mutex.lockUncancelable(self.io);
                    _ = self.pending.remove(id);
                    self.pending_mutex.unlock(self.io);
                    return error.CdpTimeout;
                },
            };
        }

        if (slot.error_msg) |emsg| {
            self.allocator.free(emsg);
            if (slot.result_json) |r| self.allocator.free(r);
            return error.CdpCommandFailed;
        }

        const raw_res = slot.result_json orelse return error.InvalidCdpResponse;
        defer self.allocator.free(raw_res);
        return try allocator.dupe(u8, raw_res);
    }

    /// Creates a new tab (evicting the least-recently-used tab if `>= cfg.max_tabs`),
    /// attaches a flattened CDP session, enables required domains including `Fetch.enable`,
    /// and returns the new monotonic tab ID.
    pub fn newTab(self: *BrowserManager) !u64 {
        try self.ensureBrowser();

        // Evict LRU open tab(s) while at capacity
        const max_tabs = if (self.cfg.max_tabs == 0) 1 else self.cfg.max_tabs;
        while (self.openTabCount() >= max_tabs) {
            const victim = self.findLruOpenTabId() orelse break;
            self.closeTab(victim);
        }

        // 1. Target.createTarget
        const create_res = try self.sendCommandAlloc(
            self.allocator,
            null,
            "Target.createTarget",
            "{\"url\":\"about:blank\"}",
            15_000,
        );
        defer self.allocator.free(create_res);

        const target_id = try extractJsonStringFieldAlloc(self.allocator, create_res, "targetId");
        errdefer self.allocator.free(target_id);

        // 2. Target.attachToTarget (flatten: true)
        const attach_params = try buildAttachTargetParams(self.allocator, target_id);
        defer self.allocator.free(attach_params);

        const attach_res = self.sendCommandAlloc(
            self.allocator,
            null,
            "Target.attachToTarget",
            attach_params,
            15_000,
        ) catch |err| {
            self.closeTargetBestEffort(target_id);
            return err;
        };
        defer self.allocator.free(attach_res);

        const session_id = extractJsonStringFieldAlloc(self.allocator, attach_res, "sessionId") catch |err| {
            self.closeTargetBestEffort(target_id);
            return err;
        };
        errdefer self.allocator.free(session_id);

        // 3. Enable Page, DOM, Runtime, Network, Fetch domains on this session
        const enable_cmds = [_]struct { method: []const u8, params: []const u8 }{
            .{ .method = "Page.enable", .params = "{}" },
            .{ .method = "DOM.enable", .params = "{}" },
            .{ .method = "Runtime.enable", .params = "{}" },
            .{ .method = "Network.enable", .params = "{}" },
            .{ .method = "Fetch.enable", .params = "{\"patterns\":[{\"urlPattern\":\"*\"}]}" },
        };
        for (enable_cmds) |cmd| {
            const r = self.sendCommandAlloc(self.allocator, session_id, cmd.method, cmd.params, 10_000) catch |err| {
                self.closeTargetBestEffort(target_id);
                return err;
            };
            self.allocator.free(r);
        }

        const id = self.next_tab_id.fetchAdd(1, .monotonic);
        const tab = Tab{
            .id = id,
            .target_id = target_id,
            .session_id = session_id,
            .last_used_ms = self.nowMs(),
            .closed = false,
        };

        self.tabs_mutex.lockUncancelable(self.io);
        self.tabs.append(self.allocator, tab) catch |err| {
            self.tabs_mutex.unlock(self.io);
            self.closeTargetBestEffort(target_id);
            return err;
        };
        self.tabs_mutex.unlock(self.io);

        return id;
    }

    fn findLruOpenTabId(self: *BrowserManager) ?u64 {
        self.tabs_mutex.lockUncancelable(self.io);
        defer self.tabs_mutex.unlock(self.io);

        var oldest_id: ?u64 = null;
        var oldest_ts: i64 = std.math.maxInt(i64);
        for (self.tabs.items) |t| {
            if (t.closed) continue;
            if (oldest_id == null or t.last_used_ms < oldest_ts) {
                oldest_id = t.id;
                oldest_ts = t.last_used_ms;
            }
        }
        return oldest_id;
    }

    fn closeTargetBestEffort(self: *BrowserManager, target_id: []const u8) void {
        if (!self.isConnected()) return;
        const params = buildSingleStringParam(self.allocator, "targetId", target_id) catch return;
        defer self.allocator.free(params);
        if (self.sendCommandAlloc(self.allocator, null, "Target.closeTarget", params, 3_000)) |res| {
            self.allocator.free(res);
        } else |_| {}
    }

    /// Updates `last_used_ms` for `tab_id` and returns a freshly duped `session_id`.
    /// Caller owns the returned slice.
    pub fn getTabSession(self: *BrowserManager, tab_id: u64, allocator: std.mem.Allocator) ![]u8 {
        self.tabs_mutex.lockUncancelable(self.io);
        defer self.tabs_mutex.unlock(self.io);

        for (self.tabs.items, 0..) |*t, idx| {
            if (t.id == tab_id) {
                if (t.closed) {
                    const removed = self.tabs.orderedRemove(idx);
                    self.allocator.free(removed.target_id);
                    self.allocator.free(removed.session_id);
                    return error.TabNotFound;
                }
                t.last_used_ms = self.nowMs();
                return try allocator.dupe(u8, t.session_id);
            }
        }
        return error.TabNotFound;
    }

    pub fn closeTab(self: *BrowserManager, tab_id: u64) void {
        var removed_tab: ?Tab = null;

        self.tabs_mutex.lockUncancelable(self.io);
        for (self.tabs.items, 0..) |t, idx| {
            if (t.id == tab_id) {
                removed_tab = self.tabs.orderedRemove(idx);
                break;
            }
        }
        self.tabs_mutex.unlock(self.io);

        if (removed_tab) |t| {
            if (!t.closed) {
                if (self.needsAnchorTab()) {
                    self.ensureAnchorTab();
                }
                self.closeTargetBestEffort(t.target_id);
            }
            self.allocator.free(t.target_id);
            self.allocator.free(t.session_id);
        }
    }

    pub fn closeAllTabs(self: *BrowserManager) void {
        var snapshot: std.ArrayList(Tab) = .empty;
        defer snapshot.deinit(self.allocator);

        self.tabs_mutex.lockUncancelable(self.io);
        snapshot.appendSlice(self.allocator, self.tabs.items) catch {
            // Fallback if OOM: close in-place
            for (self.tabs.items) |t| {
                self.allocator.free(t.target_id);
                self.allocator.free(t.session_id);
            }
            self.tabs.clearRetainingCapacity();
            self.tabs_mutex.unlock(self.io);
            return;
        };
        self.tabs.clearRetainingCapacity();
        self.tabs_mutex.unlock(self.io);

        var ensured_anchor = false;
        for (snapshot.items) |t| {
            if (!t.closed) {
                if (self.needsAnchorTab() and !ensured_anchor) {
                    self.ensureAnchorTab();
                    ensured_anchor = true;
                }
                self.closeTargetBestEffort(t.target_id);
            }
            self.allocator.free(t.target_id);
            self.allocator.free(t.session_id);
        }
    }

    pub fn listTabIds(self: *BrowserManager, allocator: std.mem.Allocator) ![]u64 {
        self.tabs_mutex.lockUncancelable(self.io);
        defer self.tabs_mutex.unlock(self.io);

        var ids: std.ArrayList(u64) = .empty;
        errdefer ids.deinit(allocator);

        for (self.tabs.items) |t| {
            if (!t.closed) {
                try ids.append(allocator, t.id);
            }
        }
        return ids.toOwnedSlice(allocator);
    }

    pub fn openTabCount(self: *BrowserManager) usize {
        self.tabs_mutex.lockUncancelable(self.io);
        defer self.tabs_mutex.unlock(self.io);

        var count: usize = 0;
        for (self.tabs.items) |t| {
            if (!t.closed) count += 1;
        }
        return count;
    }

    pub fn reapIdleTabs(self: *BrowserManager, now_ms: i64) void {
        var expired: std.ArrayList(u64) = .empty;
        defer expired.deinit(self.allocator);

        self.tabs_mutex.lockUncancelable(self.io);
        for (self.tabs.items) |t| {
            if (t.closed or (now_ms - t.last_used_ms >= self.cfg.tab_idle_ms)) {
                expired.append(self.allocator, t.id) catch continue;
            }
        }
        self.tabs_mutex.unlock(self.io);

        for (expired.items) |id| {
            self.closeTab(id);
        }
    }

    /// Removes Chrome cache, shader, crashpad, and session restore files/dirs
    /// while preserving persistent login state (Cookies, Login Data, etc.).
    pub fn cleanProfile(io: std.Io, allocator: std.mem.Allocator, profile_dir: []const u8) void {
        if (profile_dir.len == 0) return;

        const subpaths = [_][]const u8{
            "Default/Cache",
            "Default/Code Cache",
            "Default/GPUCache",
            "Default/Service Worker/CacheStorage",
            "Default/Service Worker/ScriptCache",
            "Default/Sessions",
            "Default/Current Session",
            "Default/Current Tabs",
            "Default/Last Session",
            "Default/Last Tabs",
            "GrShaderCache",
            "ShaderCache",
            "GraphiteDawnCache",
            "Crashpad",
        };

        for (subpaths) |sub| {
            const full = std.fs.path.join(allocator, &.{ profile_dir, sub }) catch continue;
            defer allocator.free(full);
            deletePathBestEffort(io, full);
        }
    }
};

/// Builds the Chrome launch argv list (including optional wrapper/sudo prefix).
/// Returned slices borrow from `cfg`, static literals, and the flag parameters.
pub fn buildChromeLaunchArgv(
    allocator: std.mem.Allocator,
    cfg: types.BrokerConfig,
    user_data_flag: []const u8,
    port_flag: []const u8,
    ua_flag: []const u8,
) !std.ArrayList([]const u8) {
    var argv: std.ArrayList([]const u8) = .empty;
    errdefer argv.deinit(allocator);

    if (cfg.chrome_wrapper.len > 0) {
        if (cfg.chrome_wrapper_user.len > 0) {
            try argv.appendSlice(allocator, &.{
                "/usr/bin/sudo",
                "-u",
                cfg.chrome_wrapper_user,
                cfg.chrome_wrapper,
                cfg.profile_dir,
                cfg.out_dir,
            });
        } else {
            try argv.appendSlice(allocator, &.{
                cfg.chrome_wrapper,
                cfg.profile_dir,
                cfg.out_dir,
            });
        }
    } else {
        try argv.append(allocator, cfg.chrome_bin);
    }

    if (cfg.headless) {
        try argv.append(allocator, "--headless=new");
    } else {
        try argv.append(allocator, "--ozone-platform=x11");
    }

    try argv.appendSlice(allocator, &.{
        "--no-sandbox",
        user_data_flag,
        port_flag,
        "--remote-debugging-address=127.0.0.1",
        "--password-store=basic",
        "--disable-dev-shm-usage",
        "--disable-gpu",
        "--renderer-process-limit=3",
        "--js-flags=--max-old-space-size=256",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-component-extensions-with-background-pages",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-features=Translate,MediaRouter,OptimizationHints,AutofillServerCommunication",
        if (cfg.headless) "--window-size=1280,900" else "--window-size=1280,800",
        "--lang=ru-RU",
        ua_flag,
        "--disable-blink-features=AutomationControlled",
        "about:blank",
    });

    return argv;
}

/// Builds the child environment map for launching Chrome.
pub fn buildChromeEnv(allocator: std.mem.Allocator, cfg: types.BrokerConfig) !std.process.Environ.Map {
    var child_env = std.process.Environ.Map.init(allocator);
    errdefer child_env.deinit();
    try child_env.put("PATH", "/usr/bin:/bin");
    try child_env.put("HOME", cfg.profile_dir);
    if (!cfg.headless and cfg.display.len > 0) {
        try child_env.put("DISPLAY", cfg.display);
    }
    return child_env;
}

fn deletePathBestEffort(io: std.Io, path: []const u8) void {
    std.Io.Dir.cwd().deleteTree(io, path) catch {
        std.Io.Dir.cwd().deleteFile(io, path) catch {};
    };
}

fn cleanDirectoryContents(io: std.Io, allocator: std.mem.Allocator, dir_path: []const u8) void {
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true }) catch return;
    defer dir.close(io);

    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| allocator.free(n);
        names.deinit(allocator);
    }

    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        const dup = allocator.dupe(u8, entry.name) catch continue;
        names.append(allocator, dup) catch allocator.free(dup);
    }

    for (names.items) |name| {
        dir.deleteTree(io, name) catch {
            dir.deleteFile(io, name) catch {};
        };
    }
}

fn getJsonString(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = obj.get(key) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn extractJsonStringFieldAlloc(allocator: std.mem.Allocator, json_text: []const u8, field: []const u8) ![]u8 {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, json_text, .{}) catch {
        return error.InvalidCdpResponse;
    };
    defer parsed.deinit();
    if (parsed.value != .object) return error.InvalidCdpResponse;
    const val = getJsonString(parsed.value.object, field) orelse return error.InvalidCdpResponse;
    return try allocator.dupe(u8, val);
}

fn writeJsonEscaped(w: *std.Io.Writer, s: []const u8) !void {
    try w.writeByte('"');
    for (s) |c| {
        switch (c) {
            '"' => try w.writeAll("\\\""),
            '\\' => try w.writeAll("\\\\"),
            '\n' => try w.writeAll("\\n"),
            '\r' => try w.writeAll("\\r"),
            '\t' => try w.writeAll("\\t"),
            0x08 => try w.writeAll("\\b"),
            0x0C => try w.writeAll("\\f"),
            else => {
                if (c < 0x20) {
                    try w.print("\\u{x:0>4}", .{c});
                } else {
                    try w.writeByte(c);
                }
            },
        }
    }
    try w.writeByte('"');
}

fn buildCdpRequestJson(
    allocator: std.mem.Allocator,
    id: u64,
    session_id: ?[]const u8,
    method: []const u8,
    params_json: []const u8,
) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;

    try w.print("{{\"id\":{d},\"method\":", .{id});
    try writeJsonEscaped(w, method);
    if (session_id) |sid| {
        try w.writeAll(",\"sessionId\":");
        try writeJsonEscaped(w, sid);
    }
    const effective_params = if (params_json.len > 0) params_json else "{}";
    try w.print(",\"params\":{s}}}", .{effective_params});
    return out.toOwnedSlice();
}

fn buildSingleStringParam(allocator: std.mem.Allocator, key: []const u8, val: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;
    try w.print("{{\"{s}\":", .{key});
    try writeJsonEscaped(w, val);
    try w.writeByte('}');
    return out.toOwnedSlice();
}

fn buildAttachTargetParams(allocator: std.mem.Allocator, target_id: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("{\"targetId\":");
    try writeJsonEscaped(w, target_id);
    try w.writeAll(",\"flatten\":true}");
    return out.toOwnedSlice();
}

fn buildFailRequestParams(allocator: std.mem.Allocator, req_id: []const u8, reason: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("{\"requestId\":");
    try writeJsonEscaped(w, req_id);
    try w.writeAll(",\"errorReason\":");
    try writeJsonEscaped(w, reason);
    try w.writeByte('}');
    return out.toOwnedSlice();
}

fn buildDownloadBehaviorParams(allocator: std.mem.Allocator, dl_dir: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    const w = &out.writer;
    try w.writeAll("{\"behavior\":\"allow\",\"downloadPath\":");
    try writeJsonEscaped(w, dl_dir);
    try w.writeAll(",\"eventsEnabled\":false}");
    return out.toOwnedSlice();
}

test "cleanProfile deletes cache/session paths and preserves Cookies" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    try tmp.dir.createDirPath(io, "Default/Cache");
    try tmp.dir.createDirPath(io, "Default/Service Worker/CacheStorage");
    try tmp.dir.createDirPath(io, "Crashpad");
    try tmp.dir.writeFile(io, .{ .sub_path = "Default/Cache/data_0", .data = "cached" });
    try tmp.dir.writeFile(io, .{ .sub_path = "Default/Current Session", .data = "sess" });
    try tmp.dir.writeFile(io, .{ .sub_path = "Default/Cookies", .data = "keep-me" });
    try tmp.dir.writeFile(io, .{ .sub_path = "Crashpad/dump.dmp", .data = "dump" });

    const profile_path = try tmp.dir.realPathFileAlloc(io, ".", alloc);
    defer alloc.free(profile_path);

    BrowserManager.cleanProfile(io, alloc, profile_path);

    // Cookies must remain intact
    const cookies = try tmp.dir.readFileAlloc(io, "Default/Cookies", alloc, .limited(1024));
    defer alloc.free(cookies);
    try std.testing.expectEqualStrings("keep-me", cookies);

    // Cache, Current Session, Crashpad must be gone
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "Default/Cache/data_0", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "Default/Current Session", .{}));
    try std.testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "Crashpad/dump.dmp", .{}));
}

test "BrowserManager mock CDP RPC, tab LRU/reap, Fetch interception, dialog dismiss, and popup close" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const bind_addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try bind_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = server.socket.address.getPort();

    const MockState = struct {
        srv: *std.Io.net.Server,
        io: std.Io,
        alloc: std.mem.Allocator,
        saw_fail_blocked_write: std.atomic.Value(bool) = .init(false),
        saw_fail_private_net: std.atomic.Value(bool) = .init(false),
        saw_continue_public: std.atomic.Value(bool) = .init(false),
        saw_dialog_dismiss: std.atomic.Value(bool) = .init(false),
        saw_popup_close: std.atomic.Value(bool) = .init(false),
        target_seq: u32 = 0,

        fn sendServerText(ctx: *@This(), w: *std.Io.Writer, text: []const u8) !void {
            const frame = try ws.encodeFrameAlloc(ctx.alloc, true, .text, text, null);
            defer ctx.alloc.free(frame);
            try w.writeAll(frame);
            try w.flush();
        }

        fn readClientText(ctx: *@This(), r: *std.Io.Reader) ![]u8 {
            var hdr2: [2]u8 = undefined;
            try r.readSliceAll(&hdr2);
            const masked = (hdr2[1] & 0x80) != 0;
            const len7 = hdr2[1] & 0x7F;
            var plen: usize = len7;
            if (len7 == 126) {
                var e2: [2]u8 = undefined;
                try r.readSliceAll(&e2);
                plen = std.mem.readInt(u16, &e2, .big);
            } else if (len7 == 127) {
                var e8: [8]u8 = undefined;
                try r.readSliceAll(&e8);
                plen = @intCast(std.mem.readInt(u64, &e8, .big));
            }
            var mask: [4]u8 = .{ 0, 0, 0, 0 };
            if (masked) try r.readSliceAll(&mask);
            const buf = try ctx.alloc.alloc(u8, plen);
            errdefer ctx.alloc.free(buf);
            try r.readSliceAll(buf);
            if (masked) ws.applyMask(buf, mask);
            return buf;
        }

        fn run(ctx: *@This()) void {
            var stream = ctx.srv.accept(ctx.io) catch return;
            defer stream.close(ctx.io);

            var rbuf: [8192]u8 = undefined;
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
            const accept = ws.computeAcceptKey(ws_key_buf[0..ws_key_len], &accept_buf);

            var wbuf: [8192]u8 = undefined;
            var s_writer = stream.writer(ctx.io, &wbuf);
            const w = &s_writer.interface;

            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept},
            ) catch return;
            w.flush() catch return;

            // Emit async CDP events immediately to verify interception!
            ctx.sendServerText(w,
                \\{"method":"Fetch.requestPaused","sessionId":"S1","params":{"requestId":"R_WRITE","request":{"url":"https://x.com/i/api/graphql/xyz/CreateTweet","method":"POST","postData":"{}"}}}
            ) catch return;
            ctx.sendServerText(w,
                \\{"method":"Fetch.requestPaused","sessionId":"S1","params":{"requestId":"R_PRIV","request":{"url":"http://127.0.0.1:8080/secret","method":"GET"}}}
            ) catch return;
            ctx.sendServerText(w,
                \\{"method":"Fetch.requestPaused","sessionId":"S1","params":{"requestId":"R_PUB","request":{"url":"https://1.1.1.1/index.html","method":"GET"}}}
            ) catch return;
            ctx.sendServerText(w,
                \\{"method":"Page.javascriptDialogOpening","sessionId":"S1","params":{"url":"https://1.1.1.1/","message":"hi","type":"alert"}}
            ) catch return;
            ctx.sendServerText(w,
                \\{"method":"Target.targetCreated","params":{"targetInfo":{"targetId":"POPUP_99","type":"page","openerId":"T1","url":"https://1.1.1.1/ad"}}}
            ) catch return;

            while (true) {
                const msg = ctx.readClientText(r) catch break;
                defer ctx.alloc.free(msg);

                var parsed = std.json.parseFromSlice(std.json.Value, ctx.alloc, msg, .{}) catch continue;
                defer parsed.deinit();
                if (parsed.value != .object) continue;
                const obj = parsed.value.object;
                const id_val = obj.get("id") orelse continue;
                if (id_val != .integer) continue;
                const id = id_val.integer;
                const method = getJsonString(obj, "method") orelse continue;

                if (std.mem.eql(u8, method, "Fetch.failRequest")) {
                    if (obj.get("params")) |pv| {
                        if (pv == .object) {
                            const rid = getJsonString(pv.object, "requestId") orelse "";
                            const reason = getJsonString(pv.object, "errorReason") orelse "";
                            if (std.mem.eql(u8, rid, "R_WRITE") and std.mem.eql(u8, reason, "BlockedByClient")) {
                                ctx.saw_fail_blocked_write.store(true, .release);
                            } else if (std.mem.eql(u8, rid, "R_PRIV") and std.mem.eql(u8, reason, "AccessDenied")) {
                                ctx.saw_fail_private_net.store(true, .release);
                            }
                        }
                    }
                    continue;
                } else if (std.mem.eql(u8, method, "Fetch.continueRequest")) {
                    if (obj.get("params")) |pv| {
                        if (pv == .object) {
                            const rid = getJsonString(pv.object, "requestId") orelse "";
                            if (std.mem.eql(u8, rid, "R_PUB")) {
                                ctx.saw_continue_public.store(true, .release);
                            }
                        }
                    }
                    continue;
                } else if (std.mem.eql(u8, method, "Page.handleJavaScriptDialog")) {
                    ctx.saw_dialog_dismiss.store(true, .release);
                    continue;
                } else if (std.mem.eql(u8, method, "Target.closeTarget")) {
                    if (obj.get("params")) |pv| {
                        if (pv == .object) {
                            const tid = getJsonString(pv.object, "targetId") orelse "";
                            if (std.mem.eql(u8, tid, "POPUP_99")) {
                                ctx.saw_popup_close.store(true, .release);
                                continue;
                            }
                        }
                    }
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{\"success\":true}}}}", .{id}) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else if (std.mem.eql(u8, method, "Target.createTarget")) {
                    ctx.target_seq += 1;
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{\"targetId\":\"T{d}\"}}}}", .{ id, ctx.target_seq }) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else if (std.mem.eql(u8, method, "Target.attachToTarget")) {
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{\"sessionId\":\"S{d}\"}}}}", .{ id, ctx.target_seq }) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else if (std.mem.eql(u8, method, "Test.fail")) {
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"error\":{{\"code\":-32000,\"message\":\"boom\"}}}}", .{id}) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else {
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{}}}}", .{id}) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                }
            }
        }
    };

    var mock = MockState{ .srv = &server, .io = io, .alloc = alloc };
    const th = try std.Thread.spawn(.{}, MockState.run, .{&mock});
    defer th.join();

    var guard = security.DnsGuard.init(alloc, io);
    defer guard.deinit();

    var cfg: types.BrokerConfig = .{
        .profile_dir = "",
        .out_dir = "",
        .max_tabs = 2,
        .tab_idle_ms = 1000,
        .readonly_social = true,
        .block_private_net = true,
    };

    var bm = try BrowserManager.init(alloc, io, cfg, &guard);
    defer bm.deinit();

    try bm.attachWsAndStartReader("127.0.0.1", port, "/devtools/browser/mock");
    try std.testing.expect(bm.isConnected());

    // Open 3 tabs with max_tabs=2 -> tab 1 must be LRU-evicted
    const t1 = try bm.newTab();
    const t2 = try bm.newTab();
    try std.testing.expectEqual(@as(usize, 2), bm.openTabCount());

    const s2 = try bm.getTabSession(t2, alloc);
    defer alloc.free(s2);
    try std.testing.expectEqualStrings("S2", s2);

    const t3 = try bm.newTab();
    try std.testing.expectEqual(@as(usize, 2), bm.openTabCount());
    try std.testing.expectError(error.TabNotFound, bm.getTabSession(t1, alloc));

    const ids = try bm.listTabIds(alloc);
    defer alloc.free(ids);
    try std.testing.expectEqual(@as(usize, 2), ids.len);
    try std.testing.expectEqual(t2, ids[0]);
    try std.testing.expectEqual(t3, ids[1]);

    // Verify CDP error propagation
    try std.testing.expectError(error.CdpCommandFailed, bm.sendCommandAlloc(alloc, null, "Test.fail", "{}", 5_000));

    // Verify async event handlers executed
    var wait_i: usize = 0;
    while (wait_i < 40 and !(mock.saw_fail_blocked_write.load(.acquire) and
        mock.saw_fail_private_net.load(.acquire) and
        mock.saw_continue_public.load(.acquire) and
        mock.saw_dialog_dismiss.load(.acquire) and
        mock.saw_popup_close.load(.acquire))) : (wait_i += 1)
    {
        bm.sleepMs(25);
    }
    try std.testing.expect(mock.saw_fail_blocked_write.load(.acquire));
    try std.testing.expect(mock.saw_fail_private_net.load(.acquire));
    try std.testing.expect(mock.saw_continue_public.load(.acquire));
    try std.testing.expect(mock.saw_dialog_dismiss.load(.acquire));
    try std.testing.expect(mock.saw_popup_close.load(.acquire));

    // Reap idle tabs by passing a future timestamp
    bm.reapIdleTabs(bm.nowMs() + 10_000);
    try std.testing.expectEqual(@as(usize, 0), bm.openTabCount());

    _ = &cfg;
}

fn argvContains(items: []const []const u8, needle: []const u8) bool {
    for (items) |arg| {
        if (std.mem.eql(u8, arg, needle)) return true;
    }
    return false;
}

test "buildChromeLaunchArgv and buildChromeEnv for headless and headed X11 modes" {
    const alloc = std.testing.allocator;

    // 1. Headless mode (default)
    {
        const cfg: types.BrokerConfig = .{
            .chrome_bin = "/usr/bin/chromium",
            .profile_dir = "/var/lib/zbrowser/profile",
            .headless = true,
            .display = ":13",
        };
        var argv = try buildChromeLaunchArgv(
            alloc,
            cfg,
            "--user-data-dir=/var/lib/zbrowser/profile",
            "--remote-debugging-port=9303",
            "--user-agent=TestUA",
        );
        defer argv.deinit(alloc);

        try std.testing.expect(argvContains(argv.items, "--headless=new"));
        try std.testing.expect(!argvContains(argv.items, "--ozone-platform=x11"));
        try std.testing.expect(argvContains(argv.items, "--disable-component-extensions-with-background-pages"));
        try std.testing.expect(argvContains(argv.items, "--window-size=1280,900"));

        var env = try buildChromeEnv(alloc, cfg);
        defer env.deinit();
        try std.testing.expect(env.get("DISPLAY") == null);
    }

    // 2. Headed X11 mode with display
    {
        const cfg: types.BrokerConfig = .{
            .chrome_bin = "/usr/bin/chromium",
            .profile_dir = "/var/lib/zbrowser/profile",
            .headless = false,
            .display = ":13",
            .keep_warm = true,
        };
        var argv = try buildChromeLaunchArgv(
            alloc,
            cfg,
            "--user-data-dir=/var/lib/zbrowser/profile",
            "--remote-debugging-port=9303",
            "--user-agent=TestUA",
        );
        defer argv.deinit(alloc);

        try std.testing.expect(!argvContains(argv.items, "--headless=new"));
        try std.testing.expect(argvContains(argv.items, "--ozone-platform=x11"));
        try std.testing.expect(argvContains(argv.items, "--disable-component-extensions-with-background-pages"));
        try std.testing.expect(argvContains(argv.items, "--window-size=1280,800"));

        var env = try buildChromeEnv(alloc, cfg);
        defer env.deinit();
        try std.testing.expectEqualStrings(":13", env.get("DISPLAY").?);
    }

    // 3. Headed X11 mode without display does not set DISPLAY
    {
        const cfg: types.BrokerConfig = .{
            .headless = false,
            .display = "",
        };
        var env = try buildChromeEnv(alloc, cfg);
        defer env.deinit();
        try std.testing.expect(env.get("DISPLAY") == null);
    }
}

test "headed/keep_warm preserves anchor about:blank tab across initial cleanup, idle reap, and anchor recovery" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const bind_addr = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try bind_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const port = server.socket.address.getPort();

    const MockAnchorServer = struct {
        srv: *std.Io.net.Server,
        io: std.Io,
        alloc: std.mem.Allocator,
        closed_b1: std.atomic.Value(bool) = .init(false),
        closed_b2: std.atomic.Value(bool) = .init(false),
        closed_t1: std.atomic.Value(bool) = .init(false),
        closed_t2: std.atomic.Value(bool) = .init(false),
        anchor_recreated_before_t2_close: std.atomic.Value(bool) = .init(false),
        target_seq: u32 = 0,
        created_count: std.atomic.Value(u32) = .init(0),

        fn sendServerText(ctx: *@This(), w: *std.Io.Writer, text: []const u8) !void {
            const frame = try ws.encodeFrameAlloc(ctx.alloc, true, .text, text, null);
            defer ctx.alloc.free(frame);
            try w.writeAll(frame);
            try w.flush();
        }

        fn readClientText(ctx: *@This(), r: *std.Io.Reader) ![]u8 {
            var hdr2: [2]u8 = undefined;
            try r.readSliceAll(&hdr2);
            const masked = (hdr2[1] & 0x80) != 0;
            const len7 = hdr2[1] & 0x7F;
            var plen: usize = len7;
            if (len7 == 126) {
                var e2: [2]u8 = undefined;
                try r.readSliceAll(&e2);
                plen = std.mem.readInt(u16, &e2, .big);
            } else if (len7 == 127) {
                var e8: [8]u8 = undefined;
                try r.readSliceAll(&e8);
                plen = @intCast(std.mem.readInt(u64, &e8, .big));
            }
            var mask: [4]u8 = .{ 0, 0, 0, 0 };
            if (masked) try r.readSliceAll(&mask);
            const buf = try ctx.alloc.alloc(u8, plen);
            errdefer ctx.alloc.free(buf);
            try r.readSliceAll(buf);
            if (masked) ws.applyMask(buf, mask);
            return buf;
        }

        fn run(ctx: *@This()) void {
            var stream = ctx.srv.accept(ctx.io) catch return;
            defer stream.close(ctx.io);

            var rbuf: [8192]u8 = undefined;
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
            const accept = ws.computeAcceptKey(ws_key_buf[0..ws_key_len], &accept_buf);

            var wbuf: [8192]u8 = undefined;
            var s_writer = stream.writer(ctx.io, &wbuf);
            const w = &s_writer.interface;

            w.print(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept},
            ) catch return;
            w.flush() catch return;

            while (true) {
                const msg = ctx.readClientText(r) catch break;
                defer ctx.alloc.free(msg);

                var parsed = std.json.parseFromSlice(std.json.Value, ctx.alloc, msg, .{}) catch continue;
                defer parsed.deinit();
                if (parsed.value != .object) continue;
                const obj = parsed.value.object;
                const id_val = obj.get("id") orelse continue;
                if (id_val != .integer) continue;
                const id = id_val.integer;
                const method = getJsonString(obj, "method") orelse continue;

                if (std.mem.eql(u8, method, "Target.closeTarget")) {
                    if (obj.get("params")) |pv| {
                        if (pv == .object) {
                            const tid = getJsonString(pv.object, "targetId") orelse "";
                            if (std.mem.eql(u8, tid, "B1")) ctx.closed_b1.store(true, .release);
                            if (std.mem.eql(u8, tid, "B2")) ctx.closed_b2.store(true, .release);
                            if (std.mem.eql(u8, tid, "T1")) ctx.closed_t1.store(true, .release);
                            if (std.mem.eql(u8, tid, "T2")) {
                                // By the time T2 closes (after B1 was destroyed), T3 anchor must have been created first.
                                if (ctx.created_count.load(.acquire) >= 3) {
                                    ctx.anchor_recreated_before_t2_close.store(true, .release);
                                }
                                ctx.closed_t2.store(true, .release);
                            }
                        }
                    }
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{\"success\":true}}}}", .{id}) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else if (std.mem.eql(u8, method, "Target.createTarget")) {
                    ctx.target_seq += 1;
                    _ = ctx.created_count.fetchAdd(1, .acq_rel);
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{\"targetId\":\"T{d}\"}}}}", .{ id, ctx.target_seq }) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else if (std.mem.eql(u8, method, "Target.attachToTarget")) {
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{\"sessionId\":\"S{d}\"}}}}", .{ id, ctx.target_seq }) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else if (std.mem.eql(u8, method, "Test.destroyAnchor")) {
                    ctx.sendServerText(w,
                        \\{"method":"Target.targetDestroyed","params":{"targetId":"B1"}}
                    ) catch break;
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{}}}}", .{id}) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                } else {
                    const resp = std.fmt.allocPrint(ctx.alloc, "{{\"id\":{d},\"result\":{{}}}}", .{id}) catch break;
                    defer ctx.alloc.free(resp);
                    ctx.sendServerText(w, resp) catch break;
                }
            }
        }
    };

    var mock = MockAnchorServer{ .srv = &server, .io = io, .alloc = alloc };
    const th = try std.Thread.spawn(.{}, MockAnchorServer.run, .{&mock});
    defer th.join();

    var guard = security.DnsGuard.init(alloc, io);
    defer guard.deinit();

    const cfg: types.BrokerConfig = .{
        .profile_dir = "",
        .out_dir = "",
        .headless = false,
        .display = ":13",
        .keep_warm = true,
        .max_tabs = 3,
        .tab_idle_ms = 1000,
    };

    var bm = try BrowserManager.init(alloc, io, cfg, &guard);
    defer bm.deinit();

    try bm.attachWsAndStartReader("127.0.0.1", port, "/devtools/browser/mock");

    // Initial blank targets: B1 should be kept as anchor, extra B2 should be closed
    bm.closeInitialBlankTargets(
        \\{"targetInfos":[{"targetId":"B1","type":"page","url":"about:blank"},{"targetId":"B2","type":"page","url":"about:blank"}]}
    );
    try std.testing.expect(!mock.closed_b1.load(.acquire));
    try std.testing.expect(mock.closed_b2.load(.acquire));
    try std.testing.expect(bm.hasAnchorTab());

    // Open work tab T1, then reap idle tabs -> T1 closes while anchor B1 stays alive
    _ = try bm.newTab();
    try std.testing.expectEqual(@as(usize, 1), bm.openTabCount());
    bm.reapIdleTabs(bm.nowMs() + 10_000);
    try std.testing.expectEqual(@as(usize, 0), bm.openTabCount());
    try std.testing.expect(mock.closed_t1.load(.acquire));
    try std.testing.expect(!mock.closed_b1.load(.acquire));
    try std.testing.expect(bm.hasAnchorTab());

    // Open work tab T2, simulate user closing anchor B1 via VNC, then reap T2 ->
    // BrowserManager must create a replacement anchor tab (T3) BEFORE closing T2.
    _ = try bm.newTab();
    const ack = try bm.sendCommandAlloc(alloc, null, "Test.destroyAnchor", "{}", 5_000);
    alloc.free(ack);
    var wait_i: usize = 0;
    while (wait_i < 40 and bm.hasAnchorTab()) : (wait_i += 1) {
        bm.sleepMs(10);
    }
    try std.testing.expect(!bm.hasAnchorTab());

    bm.reapIdleTabs(bm.nowMs() + 10_000);
    try std.testing.expectEqual(@as(usize, 0), bm.openTabCount());
    try std.testing.expect(mock.closed_t2.load(.acquire));
    try std.testing.expect(mock.anchor_recreated_before_t2_close.load(.acquire));
    try std.testing.expect(bm.hasAnchorTab());
}
