const std = @import("std");

pub const BrokerConfig = struct {
    req_dir: []const u8 = "/tmp/zbrowser/req",
    req_parent_dir: []const u8 = "",
    out_dir: []const u8 = "/tmp/zbrowser/out",
    chrome_bin: []const u8 = "/usr/bin/google-chrome-stable",
    chrome_wrapper: []const u8 = "",
    chrome_wrapper_user: []const u8 = "",
    chrome_log: []const u8 = "/tmp/zbrowser/chrome.log",
    cdp_port: u16 = 9303,
    profile_dir: []const u8 = "/tmp/zbrowser/profile",
    headless: bool = true,
    display: []const u8 = "",
    keep_warm: bool = false,
    lock_file: []const u8 = "",
    upload_dir: []const u8 = "",
    gen_dir: []const u8 = "",
    codex_bin: []const u8 = "/usr/local/bin/codex",
    codex_work_dir: []const u8 = "",
    codex_home: []const u8 = "",
    codex_roots: []const []const u8 = &.{},
    codex_model: []const u8 = "gpt-6.1-terra",
    codex_reasoning: []const u8 = "max",
    imagegen_model: []const u8 = "gpt-6.1-sol",
    imagegen_reasoning: []const u8 = "low",
    persist: bool = true,
    max_tabs: usize = 3,
    tab_idle_ms: i64 = 5 * 60 * 1000,
    browser_idle_ms: i64 = 5 * 60 * 1000,
    broker_idle_ms: i64 = 15 * 60 * 1000,
    action_timeout_ms: i64 = 45 * 1000,
    codex_max: usize = 14,
    codex_queue_max: usize = 60,
    codex_timeout_ms: i64 = 30 * 60 * 1000,
    imagegen_timeout_ms: i64 = 5 * 60 * 1000,
    text_max: usize = 15_000,
    snap_max: usize = 20_000,
    req_max: usize = 64 * 1024,
    file_ttl_ms: i64 = 60 * 60 * 1000,
    readonly_social: bool = true,
    block_private_net: bool = true,
    bot_active_pattern: []const u8 = "",
};

pub const TabInfo = struct {
    id: u64,
    target_id: []const u8,
    session_id: []const u8,
    url: []const u8,
    title: []const u8,
    last_used_ms: i64,
};

pub const ActionResponse = struct {
    /// Pre-formatted JSON object string (e.g. `{"ok":true,"tab":1,...}`).
    /// Caller frees with allocator.
    json: []u8,
};
