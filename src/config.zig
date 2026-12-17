const std = @import("std");
pub const types = @import("types.zig");

pub const version = "0.1.0";

pub const LoadError = error{
    HelpRequested,
    VersionRequested,
    MissingArgument,
    InvalidValue,
    UnknownFlag,
    InvalidToml,
    OutOfMemory,
};

pub const LoadedConfig = struct {
    arena: std.heap.ArenaAllocator,
    config: types.BrokerConfig,

    pub fn deinit(self: *LoadedConfig) void {
        self.arena.deinit();
    }
};

pub fn usageText() []const u8 {
    return
        \\zbrowser — headless Chrome CDP broker
        \\
        \\Usage: zbrowser [options]
        \\
        \\Options:
        \\  --config, -c <path>            Load TOML config file (env: ZBROWSER_CONFIG)
        \\  --req-dir <path>               Request queue directory (env: ZBROWSER_REQ_DIR)
        \\  --req-parent-dir <path>        Request parent directory (env: ZBROWSER_REQ_PARENT_DIR)
        \\  --out-dir <path>               Output directory (env: ZBROWSER_OUT_DIR)
        \\  --profile-dir <path>           Chrome user-data-dir (env: ZBROWSER_PROFILE_DIR)
        \\  --cdp-port <port>              Chrome remote debugging port (env: ZBROWSER_CDP_PORT)
        \\  --chrome-bin <path>            Chrome binary path (env: ZBROWSER_CHROME_BIN)
        \\  --chrome-wrapper <path>        Optional sandbox wrapper binary (env: ZBROWSER_CHROME_WRAPPER)
        \\  --chrome-wrapper-user <user>   Optional sudo user for wrapper (env: ZBROWSER_CHROME_WRAPPER_USER)
        \\  --chrome-log <path>            Chrome log file path (env: ZBROWSER_CHROME_LOG)
        \\  --lock-file <path>             Login lock file path (env: ZBROWSER_LOCK_FILE)
        \\  --headless                     Run Chrome in headless mode (default; env: ZBROWSER_HEADLESS)
        \\  --no-headless                  Run Chrome headed on X11
        \\  --display <display>            X11 DISPLAY for headed mode (e.g. :13; env: ZBROWSER_DISPLAY)
        \\  --keep-warm                    Keep Chrome warm across idle ticks (env: ZBROWSER_KEEP_WARM)
        \\  --no-keep-warm                 Allow Chrome to stop when idle (default)
        \\  --upload-dir <path>            Allowed upload directory (env: ZBROWSER_UPLOAD_DIR)
        \\  --gen-dir <path>               Generated images directory (env: ZBROWSER_GEN_DIR)
        \\  --persist                      Keep broker running when idle (env: BROKER_PERSIST)
        \\  --no-persist                   Exit broker when idle
        \\  --help, -h                     Show this help message
        \\  --version, -v                  Show version
        \\
    ;
}

/// Loads `types.BrokerConfig` with precedence:
/// defaults -> optional TOML config (`--config` / `ZBROWSER_CONFIG`) -> env overrides -> CLI overrides.
pub fn load(
    allocator: std.mem.Allocator,
    io: std.Io,
    args: []const []const u8,
    env: *const std.process.Environ.Map,
) !LoadedConfig {
    var arena = std.heap.ArenaAllocator.init(allocator);
    errdefer arena.deinit();
    const a = arena.allocator();

    // If caller passed full argv including argv[0] (non-flag binary name), skip it.
    const cli_args = if (args.len > 0 and !std.mem.startsWith(u8, args[0], "-"))
        args[1..]
    else
        args;

    // Pre-scan CLI args for --help, --version, and --config/-c.
    var cli_config_path: ?[]const u8 = null;
    {
        var i: usize = 0;
        while (i < cli_args.len) : (i += 1) {
            const arg = cli_args[i];
            if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
                return error.HelpRequested;
            }
            if (std.mem.eql(u8, arg, "--version") or std.mem.eql(u8, arg, "-v")) {
                return error.VersionRequested;
            }
            if (std.mem.eql(u8, arg, "--config") or std.mem.eql(u8, arg, "-c")) {
                if (i + 1 >= cli_args.len) return error.MissingArgument;
                i += 1;
                cli_config_path = cli_args[i];
            } else if (std.mem.startsWith(u8, arg, "--config=")) {
                cli_config_path = arg["--config=".len..];
            }
        }
    }

    var cfg: types.BrokerConfig = .{};

    // 1. Optional TOML config file
    const config_path: ?[]const u8 = cli_config_path orelse blk: {
        if (env.get("ZBROWSER_CONFIG")) |v| {
            const trimmed = std.mem.trim(u8, v, " \t\r\n");
            if (trimmed.len > 0) break :blk trimmed;
        }
        break :blk null;
    };

    if (config_path) |path| {
        const content = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(4 * 1024 * 1024));
        try parseTomlInto(a, content, &cfg);
    }

    // 2. Environment variable overrides
    try applyEnvOverrides(a, env, &cfg);

    // 3. CLI flag overrides
    try applyCliOverrides(a, cli_args, &cfg);

    return .{
        .arena = arena,
        .config = cfg,
    };
}

fn parseBoolStr(raw: []const u8) ?bool {
    const s = std.mem.trim(u8, raw, " \t\r\n");
    if (std.ascii.eqlIgnoreCase(s, "1") or std.ascii.eqlIgnoreCase(s, "true") or std.ascii.eqlIgnoreCase(s, "yes")) {
        return true;
    }
    if (std.ascii.eqlIgnoreCase(s, "0") or std.ascii.eqlIgnoreCase(s, "false") or std.ascii.eqlIgnoreCase(s, "no")) {
        return false;
    }
    return null;
}

fn applyEnvStr(arena: std.mem.Allocator, env: *const std.process.Environ.Map, key: []const u8, dst: *[]const u8) !void {
    if (env.get(key)) |v| {
        dst.* = try arena.dupe(u8, v);
    }
}

fn applyEnvOverrides(
    arena: std.mem.Allocator,
    env: *const std.process.Environ.Map,
    cfg: *types.BrokerConfig,
) !void {
    try applyEnvStr(arena, env, "ZBROWSER_REQ_DIR", &cfg.req_dir);
    try applyEnvStr(arena, env, "ZBROWSER_REQ_PARENT_DIR", &cfg.req_parent_dir);
    try applyEnvStr(arena, env, "ZBROWSER_OUT_DIR", &cfg.out_dir);
    try applyEnvStr(arena, env, "ZBROWSER_CHROME_BIN", &cfg.chrome_bin);
    try applyEnvStr(arena, env, "ZBROWSER_CHROME_WRAPPER", &cfg.chrome_wrapper);
    try applyEnvStr(arena, env, "ZBROWSER_CHROME_WRAPPER_USER", &cfg.chrome_wrapper_user);
    try applyEnvStr(arena, env, "ZBROWSER_CHROME_LOG", &cfg.chrome_log);
    try applyEnvStr(arena, env, "ZBROWSER_PROFILE_DIR", &cfg.profile_dir);
    try applyEnvStr(arena, env, "ZBROWSER_DISPLAY", &cfg.display);
    try applyEnvStr(arena, env, "ZBROWSER_LOCK_FILE", &cfg.lock_file);
    try applyEnvStr(arena, env, "ZBROWSER_UPLOAD_DIR", &cfg.upload_dir);
    try applyEnvStr(arena, env, "ZBROWSER_GEN_DIR", &cfg.gen_dir);
    try applyEnvStr(arena, env, "ZBROWSER_CODEX_BIN", &cfg.codex_bin);
    try applyEnvStr(arena, env, "ZBROWSER_CODEX_WORK_DIR", &cfg.codex_work_dir);
    try applyEnvStr(arena, env, "ZBROWSER_CODEX_HOME", &cfg.codex_home);
    try applyEnvStr(arena, env, "ZBROWSER_CODEX_MODEL", &cfg.codex_model);
    try applyEnvStr(arena, env, "ZBROWSER_CODEX_REASONING", &cfg.codex_reasoning);
    try applyEnvStr(arena, env, "ZBROWSER_IMAGEGEN_MODEL", &cfg.imagegen_model);
    try applyEnvStr(arena, env, "ZBROWSER_IMAGEGEN_REASONING", &cfg.imagegen_reasoning);
    try applyEnvStr(arena, env, "ZBROWSER_BOT_ACTIVE_PATTERN", &cfg.bot_active_pattern);

    if (env.get("ZBROWSER_CDP_PORT")) |v| {
        const trimmed = std.mem.trim(u8, v, " \t\r\n");
        if (trimmed.len > 0) {
            cfg.cdp_port = std.fmt.parseInt(u16, trimmed, 10) catch return error.InvalidValue;
        }
    }

    if (env.get("ZBROWSER_CODEX_ROOTS")) |v| {
        var list: std.ArrayList([]const u8) = .empty;
        var it = std.mem.splitScalar(u8, v, ':');
        while (it.next()) |part| {
            const trimmed = std.mem.trim(u8, part, " \t\r\n");
            if (trimmed.len > 0) {
                try list.append(arena, try arena.dupe(u8, trimmed));
            }
        }
        cfg.codex_roots = try list.toOwnedSlice(arena);
    }

    if (env.get("ZBROWSER_PERSIST")) |v| {
        if (parseBoolStr(v)) |b| cfg.persist = b;
    }
    if (env.get("BROKER_PERSIST")) |v| {
        if (parseBoolStr(v)) |b| cfg.persist = b;
    }
    if (env.get("ZBROWSER_READONLY_SOCIAL")) |v| {
        if (parseBoolStr(v)) |b| cfg.readonly_social = b;
    }
    if (env.get("ZBROWSER_BLOCK_PRIVATE_NET")) |v| {
        if (parseBoolStr(v)) |b| cfg.block_private_net = b;
    }
    if (env.get("ZBROWSER_HEADLESS")) |v| {
        if (parseBoolStr(v)) |b| cfg.headless = b;
    }
    if (env.get("ZBROWSER_KEEP_WARM")) |v| {
        if (parseBoolStr(v)) |b| cfg.keep_warm = b;
    }
    if (env.get("ZBROWSER_MAX_TABS")) |v| {
        const trimmed = std.mem.trim(u8, v, " \t\r\n");
        if (trimmed.len > 0) {
            cfg.max_tabs = std.fmt.parseInt(usize, trimmed, 10) catch return error.InvalidValue;
        }
    }
}

fn takeFlagVal(args: []const []const u8, i: *usize, inline_val: ?[]const u8) LoadError![]const u8 {
    if (inline_val) |v| return v;
    if (i.* + 1 >= args.len) return error.MissingArgument;
    i.* += 1;
    return args[i.*];
}

fn applyCliOverrides(
    arena: std.mem.Allocator,
    args: []const []const u8,
    cfg: *types.BrokerConfig,
) !void {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const raw = args[i];
        var flag = raw;
        var inline_val: ?[]const u8 = null;
        if (std.mem.startsWith(u8, raw, "--")) {
            if (std.mem.indexOfScalar(u8, raw, '=')) |eq| {
                flag = raw[0..eq];
                inline_val = raw[eq + 1 ..];
            }
        }

        if (std.mem.eql(u8, flag, "--help") or std.mem.eql(u8, flag, "-h")) {
            return error.HelpRequested;
        } else if (std.mem.eql(u8, flag, "--version") or std.mem.eql(u8, flag, "-v")) {
            return error.VersionRequested;
        } else if (std.mem.eql(u8, flag, "--config") or std.mem.eql(u8, flag, "-c")) {
            _ = try takeFlagVal(args, &i, inline_val);
        } else if (std.mem.eql(u8, flag, "--req-dir")) {
            cfg.req_dir = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--req-parent-dir")) {
            cfg.req_parent_dir = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--out-dir")) {
            cfg.out_dir = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--profile-dir")) {
            cfg.profile_dir = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--cdp-port")) {
            const v = try takeFlagVal(args, &i, inline_val);
            cfg.cdp_port = std.fmt.parseInt(u16, v, 10) catch return error.InvalidValue;
        } else if (std.mem.eql(u8, flag, "--chrome-bin")) {
            cfg.chrome_bin = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--chrome-wrapper")) {
            cfg.chrome_wrapper = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--chrome-wrapper-user")) {
            cfg.chrome_wrapper_user = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--chrome-log")) {
            cfg.chrome_log = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--lock-file")) {
            cfg.lock_file = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--display")) {
            cfg.display = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--headless")) {
            if (inline_val) |v| {
                cfg.headless = parseBoolStr(v) orelse return error.InvalidValue;
            } else {
                cfg.headless = true;
            }
        } else if (std.mem.eql(u8, flag, "--no-headless")) {
            cfg.headless = false;
        } else if (std.mem.eql(u8, flag, "--keep-warm")) {
            if (inline_val) |v| {
                cfg.keep_warm = parseBoolStr(v) orelse return error.InvalidValue;
            } else {
                cfg.keep_warm = true;
            }
        } else if (std.mem.eql(u8, flag, "--no-keep-warm")) {
            cfg.keep_warm = false;
        } else if (std.mem.eql(u8, flag, "--upload-dir")) {
            cfg.upload_dir = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--gen-dir")) {
            cfg.gen_dir = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--codex-bin")) {
            cfg.codex_bin = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--codex-work-dir")) {
            cfg.codex_work_dir = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--codex-home")) {
            cfg.codex_home = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--codex-model")) {
            cfg.codex_model = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--codex-reasoning")) {
            cfg.codex_reasoning = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--imagegen-model")) {
            cfg.imagegen_model = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--imagegen-reasoning")) {
            cfg.imagegen_reasoning = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--bot-active-pattern")) {
            cfg.bot_active_pattern = try arena.dupe(u8, try takeFlagVal(args, &i, inline_val));
        } else if (std.mem.eql(u8, flag, "--max-tabs")) {
            const v = try takeFlagVal(args, &i, inline_val);
            cfg.max_tabs = std.fmt.parseInt(usize, v, 10) catch return error.InvalidValue;
        } else if (std.mem.eql(u8, flag, "--persist")) {
            if (inline_val) |v| {
                cfg.persist = parseBoolStr(v) orelse return error.InvalidValue;
            } else {
                cfg.persist = true;
            }
        } else if (std.mem.eql(u8, flag, "--no-persist")) {
            cfg.persist = false;
        } else if (std.mem.eql(u8, flag, "--readonly-social")) {
            if (inline_val) |v| {
                cfg.readonly_social = parseBoolStr(v) orelse return error.InvalidValue;
            } else {
                cfg.readonly_social = true;
            }
        } else if (std.mem.eql(u8, flag, "--block-private-net")) {
            if (inline_val) |v| {
                cfg.block_private_net = parseBoolStr(v) orelse return error.InvalidValue;
            } else {
                cfg.block_private_net = true;
            }
        } else {
            return error.UnknownFlag;
        }
    }
}

/// Simple flat TOML parser supporting strings, integers, booleans, and string arrays
/// (including multiline arrays and `#` comments).
pub fn parseTomlInto(arena: std.mem.Allocator, source: []const u8, cfg: *types.BrokerConfig) !void {
    var p = TomlParser{ .src = source, .pos = 0 };
    while (true) {
        p.skipWsAndComments();
        if (p.eof()) break;

        // Ignore optional [section] headers
        if (p.peek() == '[') {
            p.skipLine();
            continue;
        }

        const key = try p.parseKey();
        p.skipHorizontalWs();
        if (p.eof() or p.peek() != '=') return error.InvalidToml;
        p.pos += 1;
        p.skipHorizontalWs();

        const val = try p.parseValue(arena);
        try applyTomlKey(arena, cfg, key, val);
    }
}

const TomlValue = union(enum) {
    string: []const u8,
    integer: i64,
    boolean: bool,
    string_array: []const []const u8,
};

const TomlParser = struct {
    src: []const u8,
    pos: usize,

    fn eof(self: *const TomlParser) bool {
        return self.pos >= self.src.len;
    }

    fn peek(self: *const TomlParser) u8 {
        return self.src[self.pos];
    }

    fn skipHorizontalWs(self: *TomlParser) void {
        while (!self.eof() and (self.peek() == ' ' or self.peek() == '\t')) {
            self.pos += 1;
        }
    }

    fn skipLine(self: *TomlParser) void {
        while (!self.eof() and self.peek() != '\n') {
            self.pos += 1;
        }
        if (!self.eof()) self.pos += 1;
    }

    fn skipWsAndComments(self: *TomlParser) void {
        while (!self.eof()) {
            const c = self.peek();
            if (c == ' ' or c == '\t' or c == '\r' or c == '\n') {
                self.pos += 1;
            } else if (c == '#') {
                self.skipLine();
            } else {
                break;
            }
        }
    }

    fn parseKey(self: *TomlParser) LoadError![]const u8 {
        const start = self.pos;
        while (!self.eof()) {
            const c = self.peek();
            if (std.ascii.isAlphanumeric(c) or c == '_' or c == '-') {
                self.pos += 1;
            } else {
                break;
            }
        }
        if (self.pos == start) return error.InvalidToml;
        return self.src[start..self.pos];
    }

    fn parseString(self: *TomlParser, arena: std.mem.Allocator) LoadError![]const u8 {
        const quote = self.peek();
        self.pos += 1;
        if (quote == '\'') {
            const start = self.pos;
            while (!self.eof() and self.peek() != '\'' and self.peek() != '\n') {
                self.pos += 1;
            }
            if (self.eof() or self.peek() != '\'') return error.InvalidToml;
            const out = try arena.dupe(u8, self.src[start..self.pos]);
            self.pos += 1;
            return out;
        }

        // Basic double-quoted string with escapes
        var out: std.ArrayList(u8) = .empty;
        while (!self.eof()) {
            const c = self.peek();
            self.pos += 1;
            if (c == '"') {
                return try out.toOwnedSlice(arena);
            }
            if (c == '\n') return error.InvalidToml;
            if (c == '\\') {
                if (self.eof()) return error.InvalidToml;
                const esc = self.peek();
                self.pos += 1;
                switch (esc) {
                    '"' => try out.append(arena, '"'),
                    '\\' => try out.append(arena, '\\'),
                    'n' => try out.append(arena, '\n'),
                    'r' => try out.append(arena, '\r'),
                    't' => try out.append(arena, '\t'),
                    else => return error.InvalidToml,
                }
            } else {
                try out.append(arena, c);
            }
        }
        return error.InvalidToml;
    }

    fn parseValue(self: *TomlParser, arena: std.mem.Allocator) LoadError!TomlValue {
        if (self.eof()) return error.InvalidToml;
        const c = self.peek();
        if (c == '"' or c == '\'') {
            return .{ .string = try self.parseString(arena) };
        }
        if (c == '[') {
            self.pos += 1;
            var items: std.ArrayList([]const u8) = .empty;
            while (true) {
                self.skipWsAndComments();
                if (self.eof()) return error.InvalidToml;
                if (self.peek() == ']') {
                    self.pos += 1;
                    break;
                }
                if (self.peek() != '"' and self.peek() != '\'') return error.InvalidToml;
                try items.append(arena, try self.parseString(arena));
                self.skipWsAndComments();
                if (self.eof()) return error.InvalidToml;
                if (self.peek() == ',') {
                    self.pos += 1;
                    continue;
                }
                if (self.peek() == ']') {
                    self.pos += 1;
                    break;
                }
                return error.InvalidToml;
            }
            return .{ .string_array = try items.toOwnedSlice(arena) };
        }

        // Bare token: boolean or integer
        const start = self.pos;
        while (!self.eof()) {
            const ch = self.peek();
            if (ch == ' ' or ch == '\t' or ch == '\r' or ch == '\n' or ch == '#') break;
            self.pos += 1;
        }
        const tok = self.src[start..self.pos];
        if (tok.len == 0) return error.InvalidToml;
        if (std.mem.eql(u8, tok, "true")) return .{ .boolean = true };
        if (std.mem.eql(u8, tok, "false")) return .{ .boolean = false };

        // Strip underscores allowed in TOML integers
        var clean_buf: [64]u8 = undefined;
        var clean_len: usize = 0;
        for (tok) |ch| {
            if (ch == '_') continue;
            if (clean_len >= clean_buf.len) return error.InvalidToml;
            clean_buf[clean_len] = ch;
            clean_len += 1;
        }
        const int_val = std.fmt.parseInt(i64, clean_buf[0..clean_len], 10) catch return error.InvalidToml;
        return .{ .integer = int_val };
    }
};

fn applyTomlKey(
    arena: std.mem.Allocator,
    cfg: *types.BrokerConfig,
    key: []const u8,
    val: TomlValue,
) LoadError!void {
    _ = arena;
    if (std.mem.eql(u8, key, "req_dir")) {
        if (val == .string) cfg.req_dir = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "req_parent_dir")) {
        if (val == .string) cfg.req_parent_dir = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "out_dir")) {
        if (val == .string) cfg.out_dir = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "chrome_bin")) {
        if (val == .string) cfg.chrome_bin = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "chrome_wrapper")) {
        if (val == .string) cfg.chrome_wrapper = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "chrome_wrapper_user")) {
        if (val == .string) cfg.chrome_wrapper_user = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "chrome_log")) {
        if (val == .string) cfg.chrome_log = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "cdp_port")) {
        if (val == .integer) {
            cfg.cdp_port = std.math.cast(u16, val.integer) orelse return error.InvalidValue;
        } else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "profile_dir")) {
        if (val == .string) cfg.profile_dir = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "headless")) {
        if (val == .boolean) cfg.headless = val.boolean else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "display")) {
        if (val == .string) cfg.display = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "keep_warm")) {
        if (val == .boolean) cfg.keep_warm = val.boolean else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "lock_file")) {
        if (val == .string) cfg.lock_file = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "upload_dir")) {
        if (val == .string) cfg.upload_dir = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "gen_dir")) {
        if (val == .string) cfg.gen_dir = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_bin")) {
        if (val == .string) cfg.codex_bin = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_work_dir")) {
        if (val == .string) cfg.codex_work_dir = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_home")) {
        if (val == .string) cfg.codex_home = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_roots")) {
        if (val == .string_array) cfg.codex_roots = val.string_array else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_model")) {
        if (val == .string) cfg.codex_model = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_reasoning")) {
        if (val == .string) cfg.codex_reasoning = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "imagegen_model")) {
        if (val == .string) cfg.imagegen_model = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "imagegen_reasoning")) {
        if (val == .string) cfg.imagegen_reasoning = val.string else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "persist")) {
        if (val == .boolean) cfg.persist = val.boolean else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "max_tabs")) {
        if (val == .integer) {
            cfg.max_tabs = std.math.cast(usize, val.integer) orelse return error.InvalidValue;
        } else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "tab_idle_ms")) {
        if (val == .integer) cfg.tab_idle_ms = val.integer else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "browser_idle_ms")) {
        if (val == .integer) cfg.browser_idle_ms = val.integer else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "broker_idle_ms")) {
        if (val == .integer) cfg.broker_idle_ms = val.integer else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "action_timeout_ms")) {
        if (val == .integer) cfg.action_timeout_ms = val.integer else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_max")) {
        if (val == .integer) {
            cfg.codex_max = std.math.cast(usize, val.integer) orelse return error.InvalidValue;
        } else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_queue_max")) {
        if (val == .integer) {
            cfg.codex_queue_max = std.math.cast(usize, val.integer) orelse return error.InvalidValue;
        } else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "codex_timeout_ms")) {
        if (val == .integer) cfg.codex_timeout_ms = val.integer else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "imagegen_timeout_ms")) {
        if (val == .integer) cfg.imagegen_timeout_ms = val.integer else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "text_max")) {
        if (val == .integer) {
            cfg.text_max = std.math.cast(usize, val.integer) orelse return error.InvalidValue;
        } else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "snap_max")) {
        if (val == .integer) {
            cfg.snap_max = std.math.cast(usize, val.integer) orelse return error.InvalidValue;
        } else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "req_max")) {
        if (val == .integer) {
            cfg.req_max = std.math.cast(usize, val.integer) orelse return error.InvalidValue;
        } else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "file_ttl_ms")) {
        if (val == .integer) cfg.file_ttl_ms = val.integer else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "readonly_social")) {
        if (val == .boolean) cfg.readonly_social = val.boolean else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "block_private_net")) {
        if (val == .boolean) cfg.block_private_net = val.boolean else return error.InvalidToml;
    } else if (std.mem.eql(u8, key, "bot_active_pattern")) {
        if (val == .string) cfg.bot_active_pattern = val.string else return error.InvalidToml;
    }
    // Unknown keys are ignored for forward compatibility.
}

test "config loads defaults, TOML, env, and CLI overrides in order" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const toml_src =
        \\# zbrowser sample config
        \\req_dir = "/var/tmp/toml-req"
        \\out_dir = "/var/tmp/toml-out"
        \\cdp_port = 9400
        \\persist = false
        \\max_tabs = 5
        \\codex_roots = ["/opt/root-a", "/opt/root-b"]
        \\
    ;
    try tmp.dir.writeFile(io, .{ .sub_path = "zbrowser.toml", .data = toml_src });
    const abs_dir = try tmp.dir.realPathFileAlloc(io, ".", alloc);
    defer alloc.free(abs_dir);
    const cfg_path = try std.fs.path.join(alloc, &.{ abs_dir, "zbrowser.toml" });
    defer alloc.free(cfg_path);

    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    try env.put("ZBROWSER_OUT_DIR", "/var/tmp/env-out");
    try env.put("ZBROWSER_CDP_PORT", "9401");
    try env.put("ZBROWSER_CODEX_ROOTS", "/srv/one:/srv/two");
    try env.put("BROKER_PERSIST", "true");

    const args = [_][]const u8{
        "--config",
        cfg_path,
        "--cdp-port",
        "9402",
        "--chrome-wrapper",
        "/usr/local/libexec/wrap",
        "--chrome-wrapper-user",
        "sandbox-user",
    };

    var loaded = try load(alloc, io, &args, &env);
    defer loaded.deinit();

    // From TOML (not overridden by env or CLI)
    try std.testing.expectEqualStrings("/var/tmp/toml-req", loaded.config.req_dir);
    try std.testing.expectEqual(@as(usize, 5), loaded.config.max_tabs);
    // From env (overrides TOML)
    try std.testing.expectEqualStrings("/var/tmp/env-out", loaded.config.out_dir);
    try std.testing.expect(loaded.config.persist);
    try std.testing.expectEqual(@as(usize, 2), loaded.config.codex_roots.len);
    try std.testing.expectEqualStrings("/srv/one", loaded.config.codex_roots[0]);
    try std.testing.expectEqualStrings("/srv/two", loaded.config.codex_roots[1]);
    // From CLI (overrides env & TOML)
    try std.testing.expectEqual(@as(u16, 9402), loaded.config.cdp_port);
    try std.testing.expectEqualStrings("/usr/local/libexec/wrap", loaded.config.chrome_wrapper);
    try std.testing.expectEqualStrings("sandbox-user", loaded.config.chrome_wrapper_user);
}

test "config handles --help and --version" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();

    try std.testing.expectError(error.HelpRequested, load(alloc, io, &.{"--help"}, &env));
    try std.testing.expectError(error.VersionRequested, load(alloc, io, &.{"--version"}, &env));
}

test "config parses multiline TOML arrays and escapes" {
    const alloc = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();

    var cfg: types.BrokerConfig = .{};
    try parseTomlInto(arena.allocator(),
        \\chrome_bin = "/usr/bin/chrome \"custom\""
        \\codex_roots = [
        \\  "/data/a",
        \\  '/data/b',
        \\]
        \\readonly_social = false
        \\text_max = 25_000
    , &cfg);

    try std.testing.expectEqualStrings("/usr/bin/chrome \"custom\"", cfg.chrome_bin);
    try std.testing.expectEqual(@as(usize, 2), cfg.codex_roots.len);
    try std.testing.expectEqualStrings("/data/a", cfg.codex_roots[0]);
    try std.testing.expectEqualStrings("/data/b", cfg.codex_roots[1]);
    try std.testing.expect(!cfg.readonly_social);
    try std.testing.expectEqual(@as(usize, 25_000), cfg.text_max);
}

test "config parses headed X11 and keep_warm TOML options with backward-compatible defaults" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    // Defaults remain headless=true, display="", keep_warm=false
    var default_env = std.process.Environ.Map.init(alloc);
    defer default_env.deinit();
    var defaults = try load(alloc, io, &.{}, &default_env);
    defer defaults.deinit();
    try std.testing.expect(defaults.config.headless);
    try std.testing.expectEqualStrings("", defaults.config.display);
    try std.testing.expect(!defaults.config.keep_warm);

    // TOML parsing of headless = false, display = ":13", keep_warm = true
    var arena = std.heap.ArenaAllocator.init(alloc);
    defer arena.deinit();
    var cfg: types.BrokerConfig = .{};
    try parseTomlInto(arena.allocator(),
        \\headless = false
        \\display = ":13"
        \\keep_warm = true
    , &cfg);

    try std.testing.expect(!cfg.headless);
    try std.testing.expectEqualStrings(":13", cfg.display);
    try std.testing.expect(cfg.keep_warm);

    // Env and CLI override precedence
    var env = std.process.Environ.Map.init(alloc);
    defer env.deinit();
    try env.put("ZBROWSER_HEADLESS", "false");
    try env.put("ZBROWSER_DISPLAY", ":14");
    try env.put("ZBROWSER_KEEP_WARM", "true");

    var env_loaded = try load(alloc, io, &.{}, &env);
    defer env_loaded.deinit();
    try std.testing.expect(!env_loaded.config.headless);
    try std.testing.expectEqualStrings(":14", env_loaded.config.display);
    try std.testing.expect(env_loaded.config.keep_warm);

    const cli_args = [_][]const u8{
        "--headless",
        "--display",
        ":15",
        "--no-keep-warm",
    };
    var cli_loaded = try load(alloc, io, &cli_args, &env);
    defer cli_loaded.deinit();
    try std.testing.expect(cli_loaded.config.headless);
    try std.testing.expectEqualStrings(":15", cli_loaded.config.display);
    try std.testing.expect(!cli_loaded.config.keep_warm);
}
