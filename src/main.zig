const std = @import("std");
const builtin = @import("builtin");
const zbrowser = @import("zbrowser");

const poll_interval_ms: i64 = 150;
const housekeeping_interval_ms: i64 = 20_000;
const res_ttl_ms: i64 = 5 * 60 * 1000;
const req_stale_ttl_ms: i64 = 5 * 60 * 1000;

var shutdown_requested = std.atomic.Value(bool).init(false);

fn handleTerminationSignal(sig: std.posix.SIG) callconv(.c) void {
    _ = sig;
    shutdown_requested.store(true, .release);
}

fn installSignalHandlers() void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;
    const sa: std.posix.Sigaction = .{
        .handler = .{ .handler = handleTerminationSignal },
        .mask = std.posix.sigemptyset(),
        .flags = 0,
    };
    std.posix.sigaction(.INT, &sa, null);
    std.posix.sigaction(.TERM, &sa, null);
}

pub fn main(init: std.process.Init) !void {
    const allocator = init.gpa;
    const io = init.io;

    var arg_list: std.ArrayList([]const u8) = .empty;
    defer arg_list.deinit(allocator);

    var it = try init.minimal.args.iterateAllocator(allocator);
    defer it.deinit();
    while (it.next()) |arg| {
        try arg_list.append(allocator, arg);
    }

    var loaded = zbrowser.config.load(allocator, io, arg_list.items, init.environ_map) catch |err| {
        switch (err) {
            error.HelpRequested => {
                writeStdout(io, zbrowser.config.usageText());
                return;
            },
            error.VersionRequested => {
                var vbuf: [64]u8 = undefined;
                const vline = std.fmt.bufPrint(&vbuf, "zbrowser {s}\n", .{zbrowser.config.version}) catch "zbrowser\n";
                writeStdout(io, vline);
                return;
            },
            else => {
                logStderr(io, "zbrowser: failed to load config: {s}\n", .{@errorName(err)});
                writeStderr(io, zbrowser.config.usageText());
                return err;
            },
        }
    };
    defer loaded.deinit();

    const cfg = loaded.config;
    try ensureDirectories(allocator, io, cfg);

    shutdown_requested.store(false, .release);
    installSignalHandlers();

    var guard = zbrowser.security.DnsGuard.init(allocator, io);
    defer guard.deinit();

    var browser = try zbrowser.cdp.BrowserManager.init(allocator, io, cfg, &guard);
    defer browser.deinit();

    var pool = zbrowser.workers.WorkerPool.init(allocator, io, cfg);
    defer pool.deinit();

    var action_ctx = zbrowser.actions.Context{
        .allocator = allocator,
        .io = io,
        .cfg = cfg,
        .browser = &browser,
        .guard = &guard,
    };

    var last_request_ms = nowMs(io);
    var last_housekeeping_ms = last_request_ms;

    logStderr(io, "zbrowser v{s} started (req_dir={s}, out_dir={s}, cdp_port={d}, persist={}, headless={}, keep_warm={})\n", .{
        zbrowser.config.version,
        cfg.req_dir,
        cfg.out_dir,
        cfg.cdp_port,
        cfg.persist,
        cfg.headless,
        cfg.keep_warm,
    });

    if (cfg.keep_warm) {
        ensureWarmBrowser(io, cfg, &browser);
    }

    while (!shutdown_requested.load(.acquire)) {
        processQueueTick(allocator, io, cfg, &action_ctx, &pool, &last_request_ms);

        const now = nowMs(io);
        if (now - last_housekeeping_ms >= housekeeping_interval_ms) {
            last_housekeeping_ms = now;
            const should_exit = runHousekeeping(allocator, io, cfg, &browser, &pool, last_request_ms);
            if (should_exit) {
                logStderr(io, "zbrowser: idle, exit\n", .{});
                break;
            }
        }

        if (!shutdown_requested.load(.acquire)) {
            io.sleep(std.Io.Duration.fromMilliseconds(poll_interval_ms), .awake) catch {};
        }
    }

    logStderr(io, "zbrowser: shutting down cleanly\n", .{});
    browser.stopBrowser();
}

fn ensureDirectories(allocator: std.mem.Allocator, io: std.Io, cfg: zbrowser.types.BrokerConfig) !void {
    try std.Io.Dir.cwd().createDirPath(io, cfg.req_dir);

    const subdirs = [_][]const u8{ "res", "shots", "downloads" };
    for (subdirs) |sub| {
        const p = try std.fs.path.join(allocator, &.{ cfg.out_dir, sub });
        defer allocator.free(p);
        try std.Io.Dir.cwd().createDirPath(io, p);
    }
}

/// Verifies `req_dir` (and optional `req_parent_dir`) are real directories (not symlinks)
/// and that `realpath(req_dir)` matches the configured `req_dir` path.
pub fn reqDirSafe(
    allocator: std.mem.Allocator,
    io: std.Io,
    req_dir: []const u8,
    req_parent_dir: []const u8,
) bool {
    if (req_dir.len == 0) return false;

    if (req_parent_dir.len > 0) {
        const pst = std.Io.Dir.cwd().statFile(io, req_parent_dir, .{ .follow_symlinks = false }) catch {
            std.Io.Dir.cwd().createDirPath(io, req_dir) catch {};
            return false;
        };
        if (pst.kind != .directory) return false;
    }

    const st = std.Io.Dir.cwd().statFile(io, req_dir, .{ .follow_symlinks = false }) catch {
        std.Io.Dir.cwd().createDirPath(io, req_dir) catch {};
        return false;
    };
    if (st.kind != .directory) return false;

    const real = std.Io.Dir.realPathFileAbsoluteAlloc(io, req_dir, allocator) catch return false;
    defer allocator.free(real);

    const expected = trimTrailingSlash(req_dir);
    const actual = trimTrailingSlash(real);
    return std.mem.eql(u8, actual, expected);
}

fn trimTrailingSlash(p: []const u8) []const u8 {
    if (p.len <= 1) return p;
    return std.mem.trimEnd(u8, p, "/");
}

const QueuedRequest = struct {
    name: []u8,
    full_path: []u8,
    mtime_ns: i96,

    fn lessThan(_: void, a: QueuedRequest, b: QueuedRequest) bool {
        return a.mtime_ns < b.mtime_ns;
    }
};

fn processQueueTick(
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: zbrowser.types.BrokerConfig,
    action_ctx: *zbrowser.actions.Context,
    pool: *zbrowser.workers.WorkerPool,
    last_request_ms: *i64,
) void {
    if (!reqDirSafe(allocator, io, cfg.req_dir, cfg.req_parent_dir)) return;

    var dir = std.Io.Dir.cwd().openDir(io, cfg.req_dir, .{ .iterate = true, .follow_symlinks = false }) catch return;
    defer dir.close(io);

    var queued: std.ArrayList(QueuedRequest) = .empty;
    defer {
        for (queued.items) |item| {
            allocator.free(item.name);
            allocator.free(item.full_path);
        }
        queued.deinit(allocator);
    }

    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (!isValidRequestFilename(entry.name)) continue;
        const full_path = std.fs.path.join(allocator, &.{ cfg.req_dir, entry.name }) catch continue;
        const st = std.Io.Dir.cwd().statFile(io, full_path, .{ .follow_symlinks = false }) catch {
            allocator.free(full_path);
            continue;
        };
        const name_copy = allocator.dupe(u8, entry.name) catch {
            allocator.free(full_path);
            continue;
        };
        queued.append(allocator, .{
            .name = name_copy,
            .full_path = full_path,
            .mtime_ns = st.mtime.nanoseconds,
        }) catch {
            allocator.free(name_copy);
            allocator.free(full_path);
            continue;
        };
    }

    if (queued.items.len > 1) {
        std.mem.sort(QueuedRequest, queued.items, {}, QueuedRequest.lessThan);
    }

    for (queued.items) |item| {
        if (shutdown_requested.load(.acquire)) break;
        handleRequestFile(allocator, io, cfg, action_ctx, pool, item.name, item.full_path, last_request_ms);
    }
}

fn handleRequestFile(
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: zbrowser.types.BrokerConfig,
    action_ctx: *zbrowser.actions.Context,
    pool: *zbrowser.workers.WorkerPool,
    filename: []const u8,
    full_path: []const u8,
    last_request_ms: *i64,
) void {
    const id = filename[0 .. filename.len - ".json".len];

    const st = std.Io.Dir.cwd().statFile(io, full_path, .{ .follow_symlinks = false }) catch return;
    if (st.kind != .file or st.size > cfg.req_max) {
        writeErrorResponse(allocator, io, cfg.out_dir, id, "запрос должен быть обычным файлом до 64 КБ");
        if (st.kind == .file or st.kind == .sym_link) {
            std.Io.Dir.cwd().deleteFile(io, full_path) catch {};
        }
        return;
    }

    const raw = std.Io.Dir.cwd().readFileAlloc(io, full_path, allocator, .limited(cfg.req_max)) catch {
        writeErrorResponse(allocator, io, cfg.out_dir, id, "не удалось прочитать файл запроса");
        std.Io.Dir.cwd().deleteFile(io, full_path) catch {};
        return;
    };
    defer allocator.free(raw);

    // Delete request file as soon as it is read.
    std.Io.Dir.cwd().deleteFile(io, full_path) catch {};

    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw, .{}) catch {
        writeErrorResponse(allocator, io, cfg.out_dir, id, "некорректный JSON в запросе");
        return;
    };
    defer parsed.deinit();

    if (parsed.value != .object) {
        writeErrorResponse(allocator, io, cfg.out_dir, id, "запрос должен быть JSON-объектом");
        return;
    }

    const req_obj = parsed.value.object;
    last_request_ms.* = nowMs(io);

    const action = zbrowser.actions.parseStringField(req_obj, "action") orelse "";
    if (std.mem.eql(u8, action, "imagegen")) {
        pool.submitImagegen(id, req_obj);
        return;
    }
    if (std.mem.eql(u8, action, "codex")) {
        pool.submitCodex(id, req_obj);
        return;
    }
    if (!zbrowser.actions.isBrowserAction(action)) {
        writeErrorResponse(
            allocator,
            io,
            cfg.out_dir,
            id,
            "неизвестное действие; есть: " ++ zbrowser.actions.action_names_list,
        );
        return;
    }

    const resp = zbrowser.actions.dispatch(action_ctx, action, req_obj) catch |err| {
        writeErrorResponse(allocator, io, cfg.out_dir, id, @errorName(err));
        return;
    };
    defer allocator.free(resp.json);

    zbrowser.workers.writeResponseAtomic(allocator, io, cfg.out_dir, id, resp.json) catch |err| {
        logStderr(io, "zbrowser: failed writing response {s}: {s}\n", .{ id, @errorName(err) });
    };

    logStderr(io, "done {s} tabs={d}\n", .{ action, action_ctx.browser.openTabCount() });
}

fn runHousekeeping(
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: zbrowser.types.BrokerConfig,
    browser: *zbrowser.cdp.BrowserManager,
    pool: *zbrowser.workers.WorkerPool,
    last_request_ms: i64,
) bool {
    const now = nowMs(io);

    browser.reapIdleTabs(now);

    // Clean res/ (5 min TTL) and shots/downloads/uploads (file_ttl_ms).
    const ttl_dirs = [_]struct { sub: []const u8, ttl: i64 }{
        .{ .sub = "res", .ttl = res_ttl_ms },
        .{ .sub = "shots", .ttl = cfg.file_ttl_ms },
        .{ .sub = "downloads", .ttl = cfg.file_ttl_ms },
        .{ .sub = "uploads", .ttl = cfg.file_ttl_ms },
    };
    for (ttl_dirs) |item| {
        const dir_path = std.fs.path.join(allocator, &.{ cfg.out_dir, item.sub }) catch continue;
        defer allocator.free(dir_path);
        cleanupDirByTtl(allocator, io, dir_path, now, item.ttl, false);
    }

    // Clean stale .json / .tmp regular files in req_dir (5 min TTL).
    if (reqDirSafe(allocator, io, cfg.req_dir, cfg.req_parent_dir)) {
        cleanupDirByTtl(allocator, io, cfg.req_dir, now, req_stale_ttl_ms, true);
    }

    const effective_last = @max(last_request_ms, pool.lastActivityMs());

    if (cfg.keep_warm) {
        if (!browser.isConnected() and !shutdown_requested.load(.acquire)) {
            ensureWarmBrowser(io, cfg, browser);
        }
    } else if (browser.isConnected() and now - last_request_ms > cfg.browser_idle_ms) {
        logStderr(io, "zbrowser: browser idle, stopping\n", .{});
        browser.stopBrowser();
    }

    if (!cfg.persist and
        !cfg.keep_warm and
        !browser.isConnected() and
        !pool.isBusy() and
        now - effective_last > cfg.broker_idle_ms and
        !botActive(io, cfg.bot_active_pattern))
    {
        return true;
    }

    return false;
}

fn fileExists(io: std.Io, path: []const u8) bool {
    if (path.len == 0) return false;
    _ = std.Io.Dir.cwd().statFile(io, path, .{}) catch return false;
    return true;
}

fn ensureWarmBrowser(
    io: std.Io,
    cfg: zbrowser.types.BrokerConfig,
    browser: *zbrowser.cdp.BrowserManager,
) void {
    if (!cfg.keep_warm) return;
    if (browser.isConnected()) return;
    if (cfg.lock_file.len > 0 and fileExists(io, cfg.lock_file)) return;

    logStderr(io, "zbrowser: keep_warm starting browser\n", .{});
    browser.ensureBrowser() catch |err| {
        logStderr(io, "zbrowser: keep_warm ensureBrowser failed: {s}\n", .{@errorName(err)});
    };
}

pub fn cleanupDirByTtl(
    allocator: std.mem.Allocator,
    io: std.Io,
    dir_path: []const u8,
    now_ms: i64,
    ttl_ms: i64,
    only_req_files: bool,
) void {
    var dir = std.Io.Dir.cwd().openDir(io, dir_path, .{ .iterate = true, .follow_symlinks = false }) catch return;
    defer dir.close(io);

    var to_delete: std.ArrayList(struct { path: []u8, is_dir: bool }) = .empty;
    defer {
        for (to_delete.items) |e| allocator.free(e.path);
        to_delete.deinit(allocator);
    }

    var it = dir.iterate();
    while (it.next(io) catch null) |entry| {
        if (only_req_files) {
            if (!std.mem.endsWith(u8, entry.name, ".json") and !std.mem.endsWith(u8, entry.name, ".tmp")) {
                continue;
            }
        }
        const fp = std.fs.path.join(allocator, &.{ dir_path, entry.name }) catch continue;
        const st = std.Io.Dir.cwd().statFile(io, fp, .{ .follow_symlinks = false }) catch {
            allocator.free(fp);
            continue;
        };
        if (only_req_files and st.kind != .file) {
            allocator.free(fp);
            continue;
        }
        const mtime_ms = st.mtime.toMilliseconds();
        if (now_ms - mtime_ms > ttl_ms) {
            to_delete.append(allocator, .{ .path = fp, .is_dir = (st.kind == .directory) }) catch {
                allocator.free(fp);
            };
        } else {
            allocator.free(fp);
        }
    }

    for (to_delete.items) |item| {
        if (item.is_dir) {
            std.Io.Dir.cwd().deleteTree(io, item.path) catch {};
        } else {
            std.Io.Dir.cwd().deleteFile(io, item.path) catch {};
        }
    }
}

fn botActive(io: std.Io, pattern: []const u8) bool {
    if (pattern.len == 0) return false;
    var child = std.process.spawn(io, .{
        .argv = &.{ "pgrep", "-f", pattern },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return false;
    const term = child.wait(io) catch return false;
    return switch (term) {
        .exited => |code| code == 0,
        else => false,
    };
}

/// Validates request filename against `^[A-Za-z0-9_-]{1,64}\.json$`.
pub fn isValidRequestFilename(name: []const u8) bool {
    if (!std.mem.endsWith(u8, name, ".json")) return false;
    const id = name[0 .. name.len - ".json".len];
    if (id.len == 0 or id.len > 64) return false;
    for (id) |c| {
        const ok = (c >= 'A' and c <= 'Z') or
            (c >= 'a' and c <= 'z') or
            (c >= '0' and c <= '9') or
            c == '_' or c == '-';
        if (!ok) return false;
    }
    return true;
}

fn writeErrorResponse(
    allocator: std.mem.Allocator,
    io: std.Io,
    out_dir: []const u8,
    id: []const u8,
    msg: []const u8,
) void {
    const json = zbrowser.actions.formatErrorJson(allocator, msg) catch return;
    defer allocator.free(json);
    zbrowser.workers.writeResponseAtomic(allocator, io, out_dir, id, json) catch {};
}

fn nowMs(io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

fn writeStdout(io: std.Io, data: []const u8) void {
    std.Io.File.stdout().writeStreamingAll(io, data) catch {};
}

fn writeStderr(io: std.Io, data: []const u8) void {
    std.Io.File.stderr().writeStreamingAll(io, data) catch {};
}

fn logStderr(io: std.Io, comptime fmt: []const u8, args: anytype) void {
    if (builtin.is_test) return;
    var buf: [512]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, fmt, args) catch return;
    writeStderr(io, msg);
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

test "isValidRequestFilename matches strict regex" {
    try std.testing.expect(isValidRequestFilename("r1700000_abc-1.json"));
    try std.testing.expect(isValidRequestFilename("a.json"));
    try std.testing.expect(!isValidRequestFilename(".json"));
    try std.testing.expect(!isValidRequestFilename(".hidden.json"));
    try std.testing.expect(!isValidRequestFilename("../escape.json"));
    try std.testing.expect(!isValidRequestFilename("req.tmp"));
    try std.testing.expect(!isValidRequestFilename("bad space.json"));

    // 65 chars + ".json" -> rejected
    const too_long = "a" ** 65 ++ ".json";
    try std.testing.expect(!isValidRequestFilename(too_long));
    // 64 chars + ".json" -> accepted
    const max_ok = "a" ** 64 ++ ".json";
    try std.testing.expect(isValidRequestFilename(max_ok));
}

test "reqDirSafe accepts real directory and rejects symlink" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const base = "/tmp/zbrowser-test-reqsafe";
    std.Io.Dir.cwd().deleteTree(io, base) catch {};
    defer std.Io.Dir.cwd().deleteTree(io, base) catch {};

    const real_dir = base ++ "/real/req";
    try std.Io.Dir.cwd().createDirPath(io, real_dir);

    // Resolve /tmp -> /private/tmp on macOS so expected matches realpath.
    const canonical_req = try std.Io.Dir.realPathFileAbsoluteAlloc(io, real_dir, alloc);
    defer alloc.free(canonical_req);
    const canonical_parent = std.fs.path.dirname(canonical_req).?;

    try std.testing.expect(reqDirSafe(alloc, io, canonical_req, canonical_parent));

    // Symlinked req_dir must be rejected.
    const link_path = base ++ "/link_req";
    try std.Io.Dir.cwd().symLink(io, canonical_req, link_path, .{ .is_directory = true });
    try std.testing.expect(!reqDirSafe(alloc, io, link_path, ""));
}

test "runHousekeeping skips browser idle stop when keep_warm is true and honors lock_file" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "login.lock", .data = "locked" });
    const abs_dir = try tmp.dir.realPathFileAlloc(io, ".", alloc);
    defer alloc.free(abs_dir);
    const lock_path = try std.fs.path.join(alloc, &.{ abs_dir, "login.lock" });
    defer alloc.free(lock_path);

    var guard = zbrowser.security.DnsGuard.init(alloc, io);
    defer guard.deinit();

    // 1. Connected + keep_warm=true past browser_idle_ms -> stays connected and does not exit
    {
        const cfg: zbrowser.types.BrokerConfig = .{
            .req_dir = "",
            .out_dir = "",
            .profile_dir = "",
            .headless = false,
            .keep_warm = true,
            .persist = false,
            .browser_idle_ms = 1,
            .broker_idle_ms = 1,
        };
        var browser = try zbrowser.cdp.BrowserManager.init(alloc, io, cfg, &guard);
        defer browser.deinit();
        var pool = zbrowser.workers.WorkerPool.init(alloc, io, cfg);
        defer pool.deinit();

        browser.connected.store(true, .release);
        const should_exit = runHousekeeping(alloc, io, cfg, &browser, &pool, 0);
        try std.testing.expect(!should_exit);
        try std.testing.expect(browser.isConnected());
    }

    // 2. Disconnected + keep_warm=true + lock_file present -> skips ensureBrowser and does not exit
    {
        const cfg: zbrowser.types.BrokerConfig = .{
            .req_dir = "",
            .out_dir = "",
            .profile_dir = "",
            .lock_file = lock_path,
            .headless = false,
            .keep_warm = true,
            .persist = false,
            .browser_idle_ms = 1,
            .broker_idle_ms = 1,
        };
        var browser = try zbrowser.cdp.BrowserManager.init(alloc, io, cfg, &guard);
        defer browser.deinit();
        var pool = zbrowser.workers.WorkerPool.init(alloc, io, cfg);
        defer pool.deinit();

        const should_exit = runHousekeeping(alloc, io, cfg, &browser, &pool, 0);
        try std.testing.expect(!should_exit);
        try std.testing.expect(!browser.isConnected());
    }

    // 3. Connected + keep_warm=false past browser_idle_ms -> stops browser (backward compatible)
    {
        const cfg: zbrowser.types.BrokerConfig = .{
            .req_dir = "",
            .out_dir = "",
            .profile_dir = "",
            .headless = true,
            .keep_warm = false,
            .persist = true,
            .browser_idle_ms = 1,
        };
        var browser = try zbrowser.cdp.BrowserManager.init(alloc, io, cfg, &guard);
        defer browser.deinit();
        var pool = zbrowser.workers.WorkerPool.init(alloc, io, cfg);
        defer pool.deinit();

        browser.connected.store(true, .release);
        const should_exit = runHousekeeping(alloc, io, cfg, &browser, &pool, 0);
        try std.testing.expect(!should_exit);
        try std.testing.expect(!browser.isConnected());
    }
}
