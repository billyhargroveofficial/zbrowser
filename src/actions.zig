const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const security = @import("security.zig");
const cdp = @import("cdp.zig");

pub const action_names_list =
    "open, goto, text, snapshot, click, fill, press, scroll, wait, screenshot, eval, tabs, close, closeall, downloads, upload, saveimg";

pub const max_image_bytes: usize = 20 * 1024 * 1024;
pub const jpeg_compress_threshold: usize = 1_500_000;

pub const Context = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    cfg: types.BrokerConfig,
    browser: *cdp.BrowserManager,
    guard: *security.DnsGuard,
};

pub fn isBrowserAction(action: []const u8) bool {
    const names = [_][]const u8{
        "open",       "goto",   "text",    "snapshot", "click",
        "fill",       "press",  "scroll",  "wait",     "screenshot",
        "eval",       "tabs",   "close",   "closeall", "downloads",
        "upload",     "saveimg",
    };
    for (names) |name| {
        if (std.mem.eql(u8, action, name)) return true;
    }
    return false;
}

/// Dispatches one browser action and returns an owned JSON response string
/// (`{"ok":true,...}` or `{"ok":false,"error":"..."}`).
pub fn dispatch(
    ctx: *Context,
    action: []const u8,
    req_obj: std.json.ObjectMap,
) !types.ActionResponse {
    const deadline_ms = nowMs(ctx.io) + ctx.cfg.action_timeout_ms;

    const result_or_err = dispatchInner(ctx, action, req_obj, deadline_ms);
    if (result_or_err) |json| {
        return .{ .json = json };
    } else |err| {
        if (err == error.OutOfMemory) return error.OutOfMemory;
        if (err == error.ActionTimeout) {
            if (parseTabId(req_obj)) |tid| {
                ctx.browser.closeTab(tid);
            }
            return .{ .json = try formatErrorJson(
                ctx.allocator,
                "действие не уложилось в 45 с, вкладка закрыта",
            ) };
        }
        return .{ .json = try formatErrorJson(ctx.allocator, mapErrorMessage(err)) };
    }
}

fn dispatchInner(
    ctx: *Context,
    action: []const u8,
    req_obj: std.json.ObjectMap,
    deadline_ms: i64,
) ![]u8 {
    if (std.mem.eql(u8, action, "open")) return actionOpen(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "goto")) return actionGoto(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "text")) return actionText(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "snapshot")) return actionSnapshot(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "click")) return actionClick(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "fill")) return actionFill(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "press")) return actionPress(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "scroll")) return actionScroll(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "wait")) return actionWait(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "screenshot")) return actionScreenshot(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "eval")) return actionEval(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "tabs")) return actionTabs(ctx, deadline_ms);
    if (std.mem.eql(u8, action, "close")) return actionClose(ctx, req_obj);
    if (std.mem.eql(u8, action, "closeall")) return actionCloseAll(ctx);
    if (std.mem.eql(u8, action, "downloads")) return actionDownloads(ctx);
    if (std.mem.eql(u8, action, "upload")) return actionUpload(ctx, req_obj, deadline_ms);
    if (std.mem.eql(u8, action, "saveimg")) return actionSaveImg(ctx, req_obj, deadline_ms);

    return formatErrorJson(ctx.allocator, "неизвестное действие; есть: " ++ action_names_list);
}

// ── Individual Actions ───────────────────────────────────────────────────────

fn actionOpen(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const raw_url = parseStringField(req_obj, "url") orelse
        return formatErrorJson(ctx.allocator, "некорректный URL");
    const clean_url = try checkUrlOrMessage(ctx, raw_url);
    switch (clean_url) {
        .err_json => |j| return j,
        .ok => |u| {
            defer ctx.allocator.free(u);
            const tab_id = try ctx.browser.newTab();
            const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
                return formatMissingTabError(ctx.allocator, tab_id);
            };
            defer ctx.allocator.free(session_id);

            if (try navigateAndWait(ctx, session_id, u, deadline_ms)) |err_json| {
                return err_json;
            }
            return buildSummaryJson(ctx, tab_id, session_id, true, deadline_ms);
        },
    }
}

fn actionGoto(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const raw_url = parseStringField(req_obj, "url") orelse
        return formatErrorJson(ctx.allocator, "некорректный URL");
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");

    const checked = try checkUrlOrMessage(ctx, raw_url);
    switch (checked) {
        .err_json => |j| return j,
        .ok => |u| {
            defer ctx.allocator.free(u);
            const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
                return formatMissingTabError(ctx.allocator, tab_id);
            };
            defer ctx.allocator.free(session_id);

            if (try navigateAndWait(ctx, session_id, u, deadline_ms)) |err_json| {
                return err_json;
            }
            return buildSummaryJson(ctx, tab_id, session_id, true, deadline_ms);
        },
    }
}

fn actionText(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);
    return buildSummaryJson(ctx, tab_id, session_id, true, deadline_ms);
}

fn actionSnapshot(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const url = evalString(ctx, session_id, "location.href || ''", capTimeout(ctx.io, deadline_ms, 5_000)) catch
        try ctx.allocator.dupe(u8, "");
    defer ctx.allocator.free(url);

    const raw_tree = try sendCdp(
        ctx,
        session_id,
        "Accessibility.getFullAXTree",
        "{}",
        capTimeout(ctx.io, deadline_ms, 10_000),
    );
    defer ctx.allocator.free(raw_tree);

    const formatted = try formatAxTreeJson(ctx.allocator, raw_tree);
    defer ctx.allocator.free(formatted);

    const clipped = try clipText(ctx.allocator, formatted, ctx.cfg.snap_max);
    defer ctx.allocator.free(clipped);

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tab");
    try jw.write(tab_id);
    try jw.objectField("url");
    try jw.write(url);
    try jw.objectField("snapshot");
    try jw.write(clipped);
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionClick(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const selector = parseStringField(req_obj, "selector") orelse "";
    const text = parseStringField(req_obj, "text") orelse "";
    if (selector.len == 0 and text.len == 0) {
        return formatErrorJson(ctx.allocator, "укажи selector или text для клика");
    }

    // Locate element, scroll into view, and compute viewport click center.
    var expr_buf: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer expr_buf.deinit();
    const sel_json = try std.json.Stringify.valueAlloc(ctx.allocator, selector, .{});
    defer ctx.allocator.free(sel_json);
    const text_json = try std.json.Stringify.valueAlloc(ctx.allocator, text, .{});
    defer ctx.allocator.free(text_json);

    try expr_buf.writer.print(
        \\((sel, txt) => {{
        \\  const visible = (el) => {{
        \\    if (!el || el.nodeType !== 1) return false;
        \\    const st = getComputedStyle(el);
        \\    if (st.display === "none" || st.visibility === "hidden" || parseFloat(st.opacity) === 0) return false;
        \\    const r = el.getBoundingClientRect();
        \\    return r.width > 0 && r.height > 0;
        \\  }};
        \\  let target = null;
        \\  if (sel) {{
        \\    target = document.querySelector(sel);
        \\  }} else {{
        \\    const needle = txt.toLowerCase();
        \\    const clickableSel = 'a,button,[role="button"],[role="link"],input,summary,label,[onclick],[tabindex]';
        \\    let bestClick = null, bestClickArea = Infinity;
        \\    let bestAny = null, bestAnyArea = Infinity;
        \\    const all = document.querySelectorAll("*");
        \\    for (let i = 0; i < all.length; i++) {{
        \\      const el = all[i];
        \\      if (!visible(el)) continue;
        \\      const hay = ((el.innerText || el.textContent || "") + " " + (el.getAttribute("aria-label") || "") + " " + (el.getAttribute("title") || "") + " " + (el.value || "")).toLowerCase();
        \\      if (!hay.includes(needle)) continue;
        \\      const r = el.getBoundingClientRect();
        \\      const area = r.width * r.height;
        \\      const isClickable = el.matches(clickableSel);
        \\      if (isClickable && area < bestClickArea) {{ bestClick = el; bestClickArea = area; }}
        \\      if (area < bestAnyArea) {{ bestAny = el; bestAnyArea = area; }}
        \\    }}
        \\    target = bestClick || bestAny;
        \\  }}
        \\  if (!target) return {{ found: false }};
        \\  target.scrollIntoView({{ block: "center", inline: "center", behavior: "instant" }});
        \\  const r = target.getBoundingClientRect();
        \\  if (r.width <= 0 || r.height <= 0) {{
        \\    if (typeof target.click === "function") {{ target.click(); return {{ found: true, fallbackClicked: true }}; }}
        \\    return {{ found: false }};
        \\  }}
        \\  return {{ found: true, x: Math.round(r.left + r.width / 2), y: Math.round(r.top + r.height / 2) }};
        \\}})({s}, {s})
    , .{ sel_json, text_json });

    var eval_res = try cdpEvalParsed(ctx, session_id, expr_buf.written(), false, capTimeout(ctx.io, deadline_ms, 10_000));
    defer eval_res.deinit();

    const val = extractRemoteValue(eval_res.value) orelse
        return formatErrorJson(ctx.allocator, "элемент не найден");
    if (val != .object) return formatErrorJson(ctx.allocator, "элемент не найден");

    const found = parseBoolField(val.object, "found");
    if (!found) {
        return formatErrorJson(ctx.allocator, "элемент не найден");
    }

    if (!parseBoolField(val.object, "fallbackClicked")) {
        const x = parseIntField(val.object, "x") orelse 0;
        const y = parseIntField(val.object, "y") orelse 0;

        var p_buf: [256]u8 = undefined;
        const move_p = try std.fmt.bufPrint(&p_buf, "{{\"type\":\"mouseMoved\",\"x\":{d},\"y\":{d},\"button\":\"none\"}}", .{ x, y });
        const r1 = try sendCdp(ctx, session_id, "Input.dispatchMouseEvent", move_p, capTimeout(ctx.io, deadline_ms, 5_000));
        ctx.allocator.free(r1);

        const down_p = try std.fmt.bufPrint(&p_buf, "{{\"type\":\"mousePressed\",\"x\":{d},\"y\":{d},\"button\":\"left\",\"buttons\":1,\"clickCount\":1}}", .{ x, y });
        const r2 = try sendCdp(ctx, session_id, "Input.dispatchMouseEvent", down_p, capTimeout(ctx.io, deadline_ms, 5_000));
        ctx.allocator.free(r2);

        const up_p = try std.fmt.bufPrint(&p_buf, "{{\"type\":\"mouseReleased\",\"x\":{d},\"y\":{d},\"button\":\"left\",\"buttons\":0,\"clickCount\":1}}", .{ x, y });
        const r3 = try sendCdp(ctx, session_id, "Input.dispatchMouseEvent", up_p, capTimeout(ctx.io, deadline_ms, 5_000));
        ctx.allocator.free(r3);
    }

    // Brief wait for navigation/DOM update, then wait for readyState.
    sleepMs(ctx.io, 200);
    waitReady(ctx, session_id, capTimeout(ctx.io, deadline_ms, 15_000), false);

    // Verify resulting URL against SSRF / private network guard.
    const cur_url = evalString(ctx, session_id, "location.href || ''", capTimeout(ctx.io, deadline_ms, 5_000)) catch
        try ctx.allocator.dupe(u8, "");
    defer ctx.allocator.free(cur_url);

    if (ctx.guard.checkUrl(ctx.allocator, cur_url, ctx.cfg.block_private_net)) |checked_u| {
        ctx.allocator.free(checked_u);
    } else |_| {
        const blank = sendCdp(ctx, session_id, "Page.navigate", "{\"url\":\"about:blank\"}", 5_000) catch null;
        if (blank) |b| ctx.allocator.free(b);
        return formatErrorJson(ctx.allocator, "переход на запрещённый адрес отменён");
    }

    return buildSummaryJson(ctx, tab_id, session_id, true, deadline_ms);
}

fn actionFill(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const selector = parseStringField(req_obj, "selector") orelse
        return formatErrorJson(ctx.allocator, "не указан selector");
    const value = parseStringField(req_obj, "value") orelse "";

    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const sel_json = try std.json.Stringify.valueAlloc(ctx.allocator, selector, .{});
    defer ctx.allocator.free(sel_json);
    const val_json = try std.json.Stringify.valueAlloc(ctx.allocator, value, .{});
    defer ctx.allocator.free(val_json);

    var expr_buf: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer expr_buf.deinit();
    try expr_buf.writer.print(
        \\((sel, val) => {{
        \\  const el = document.querySelector(sel);
        \\  if (!el) return {{ ok: false, error: "элемент не найден: " + sel }};
        \\  el.scrollIntoView({{ block: "center", inline: "center", behavior: "instant" }});
        \\  el.focus();
        \\  if (el.isContentEditable) {{
        \\    el.textContent = val;
        \\  }} else {{
        \\    const proto = el.tagName === "TEXTAREA"
        \\      ? HTMLTextAreaElement.prototype
        \\      : (el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype);
        \\    const desc = Object.getOwnPropertyDescriptor(proto, "value");
        \\    if (desc && desc.set) desc.set.call(el, val);
        \\    else el.value = val;
        \\  }}
        \\  el.dispatchEvent(new Event("input", {{ bubbles: true }}));
        \\  el.dispatchEvent(new Event("change", {{ bubbles: true }}));
        \\  return {{ ok: true }};
        \\}})({s}, {s})
    , .{ sel_json, val_json });

    var eval_res = try cdpEvalParsed(ctx, session_id, expr_buf.written(), false, capTimeout(ctx.io, deadline_ms, 10_000));
    defer eval_res.deinit();

    if (extractRemoteValue(eval_res.value)) |v| {
        if (v == .object and !parseBoolField(v.object, "ok")) {
            const msg = parseStringField(v.object, "error") orelse "не удалось заполнить поле";
            return formatErrorJson(ctx.allocator, msg);
        }
    }

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tab");
    try jw.write(tab_id);
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionPress(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const key_spec = parseStringField(req_obj, "key") orelse
        return formatErrorJson(ctx.allocator, "не указана клавиша");

    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const kd = resolveKeySpec(key_spec);

    // keyDown
    {
        var p: std.Io.Writer.Allocating = .init(ctx.allocator);
        defer p.deinit();
        var jw: std.json.Stringify = .{ .writer = &p.writer };
        try jw.beginObject();
        try jw.objectField("type");
        try jw.write(if (kd.text.len > 0) "keyDown" else "rawKeyDown");
        try jw.objectField("key");
        try jw.write(kd.key);
        if (kd.code.len > 0) {
            try jw.objectField("code");
            try jw.write(kd.code);
        }
        if (kd.vk != 0) {
            try jw.objectField("windowsVirtualKeyCode");
            try jw.write(kd.vk);
            try jw.objectField("nativeVirtualKeyCode");
            try jw.write(kd.vk);
        }
        if (kd.modifiers != 0) {
            try jw.objectField("modifiers");
            try jw.write(kd.modifiers);
        }
        if (kd.text.len > 0) {
            try jw.objectField("text");
            try jw.write(kd.text);
            try jw.objectField("unmodifiedText");
            try jw.write(kd.text);
        }
        try jw.endObject();

        const r = try sendCdp(ctx, session_id, "Input.dispatchKeyEvent", p.written(), capTimeout(ctx.io, deadline_ms, 5_000));
        ctx.allocator.free(r);
    }

    // keyUp
    {
        var p: std.Io.Writer.Allocating = .init(ctx.allocator);
        defer p.deinit();
        var jw: std.json.Stringify = .{ .writer = &p.writer };
        try jw.beginObject();
        try jw.objectField("type");
        try jw.write("keyUp");
        try jw.objectField("key");
        try jw.write(kd.key);
        if (kd.code.len > 0) {
            try jw.objectField("code");
            try jw.write(kd.code);
        }
        if (kd.vk != 0) {
            try jw.objectField("windowsVirtualKeyCode");
            try jw.write(kd.vk);
            try jw.objectField("nativeVirtualKeyCode");
            try jw.write(kd.vk);
        }
        if (kd.modifiers != 0) {
            try jw.objectField("modifiers");
            try jw.write(kd.modifiers);
        }
        try jw.endObject();

        const r = try sendCdp(ctx, session_id, "Input.dispatchKeyEvent", p.written(), capTimeout(ctx.io, deadline_ms, 5_000));
        ctx.allocator.free(r);
    }

    sleepMs(ctx.io, 150);
    waitReady(ctx, session_id, capTimeout(ctx.io, deadline_ms, 15_000), false);
    return buildSummaryJson(ctx, tab_id, session_id, true, deadline_ms);
}

fn actionScroll(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const raw_dy = parseIntField(req_obj, "dy") orelse 800;
    const dy: i64 = if (raw_dy == 0) 800 else raw_dy;

    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    var p_buf: [160]u8 = undefined;
    const params = try std.fmt.bufPrint(
        &p_buf,
        "{{\"type\":\"mouseWheel\",\"x\":640,\"y\":450,\"deltaX\":0,\"deltaY\":{d}}}",
        .{dy},
    );
    const r = try sendCdp(ctx, session_id, "Input.dispatchMouseEvent", params, capTimeout(ctx.io, deadline_ms, 5_000));
    ctx.allocator.free(r);

    sleepMs(ctx.io, 500);
    return buildSummaryJson(ctx, tab_id, session_id, true, deadline_ms);
}

fn actionWait(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const raw_ms = parseIntField(req_obj, "ms") orelse 1000;
    const ms: i64 = if (raw_ms <= 0) 1000 else @min(raw_ms, 15_000);

    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    sleepMs(ctx.io, @intCast(ms));
    return buildSummaryJson(ctx, tab_id, session_id, true, deadline_ms);
}

fn actionScreenshot(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const full = parseBoolField(req_obj, "full");

    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const url = evalString(ctx, session_id, "location.href || ''", capTimeout(ctx.io, deadline_ms, 5_000)) catch
        try ctx.allocator.dupe(u8, "");
    defer ctx.allocator.free(url);

    const params = if (full)
        "{\"format\":\"png\",\"captureBeyondViewport\":true}"
    else
        "{\"format\":\"png\",\"captureBeyondViewport\":false}";

    const raw = try sendCdp(ctx, session_id, "Page.captureScreenshot", params, capTimeout(ctx.io, deadline_ms, 20_000));
    defer ctx.allocator.free(raw);

    var parsed = std.json.parseFromSlice(std.json.Value, ctx.allocator, raw, .{}) catch
        return formatErrorJson(ctx.allocator, "не удалось разобрать ответ скриншота");
    defer parsed.deinit();

    const unwrapped = unwrapCdpResult(parsed.value);
    const b64_data = if (unwrapped == .object) parseStringField(unwrapped.object, "data") else null;
    if (b64_data == null or b64_data.?.len == 0) {
        return formatErrorJson(ctx.allocator, "пустой скриншот от Chrome");
    }

    const decoded = decodeBase64Clean(ctx.allocator, b64_data.?) catch
        return formatErrorJson(ctx.allocator, "не удалось декодировать PNG");
    defer ctx.allocator.free(decoded);

    const shots_dir = try std.fs.path.join(ctx.allocator, &.{ ctx.cfg.out_dir, "shots" });
    defer ctx.allocator.free(shots_dir);
    try std.Io.Dir.cwd().createDirPath(ctx.io, shots_dir);

    const filename = try std.fmt.allocPrint(ctx.allocator, "tab{d}-{d}.png", .{ tab_id, nowMs(ctx.io) });
    defer ctx.allocator.free(filename);
    const file_path = try std.fs.path.join(ctx.allocator, &.{ shots_dir, filename });
    defer ctx.allocator.free(file_path);

    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = file_path, .data = decoded });

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tab");
    try jw.write(tab_id);
    try jw.objectField("url");
    try jw.write(url);
    try jw.objectField("file");
    try jw.write(file_path);
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionEval(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const js_src = parseStringField(req_obj, "js") orelse
        return formatErrorJson(ctx.allocator, "не указан js");

    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const js_json = try std.json.Stringify.valueAlloc(ctx.allocator, js_src, .{});
    defer ctx.allocator.free(js_json);

    var wrapped: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer wrapped.deinit();
    try wrapped.writer.print(
        \\(async () => {{
        \\  const __src = {s};
        \\  let __r;
        \\  try {{
        \\    __r = (0, eval)("(" + __src + ")");
        \\  }} catch (e) {{
        \\    if (e instanceof SyntaxError) __r = (0, eval)(__src);
        \\    else throw e;
        \\  }}
        \\  return typeof __r === "function" ? await __r() : await __r;
        \\}})()
    , .{js_json});

    var eval_res = cdpEvalParsed(ctx, session_id, wrapped.written(), true, capTimeout(ctx.io, deadline_ms, 30_000)) catch |err| {
        if (err == error.ActionTimeout) return error.ActionTimeout;
        return formatErrorJson(ctx.allocator, mapErrorMessage(err));
    };
    defer eval_res.deinit();

    if (extractExceptionMessage(eval_res.value)) |ex_msg| {
        return formatErrorJson(ctx.allocator, ex_msg);
    }

    const result_str: []u8 = blk: {
        const val = extractRemoteValue(eval_res.value) orelse break :blk try ctx.allocator.dupe(u8, "");
        switch (val) {
            .string => |s| break :blk try ctx.allocator.dupe(u8, s),
            else => break :blk try std.json.Stringify.valueAlloc(ctx.allocator, val, .{}),
        }
    };
    defer ctx.allocator.free(result_str);

    const clipped = try clipText(ctx.allocator, result_str, ctx.cfg.text_max);
    defer ctx.allocator.free(clipped);

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tab");
    try jw.write(tab_id);
    try jw.objectField("result");
    try jw.write(clipped);
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionTabs(ctx: *Context, deadline_ms: i64) ![]u8 {
    const ids = try ctx.browser.listTabIds(ctx.allocator);
    defer ctx.allocator.free(ids);

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tabs");
    try jw.beginArray();

    for (ids) |tid| {
        const session_id = ctx.browser.getTabSession(tid, ctx.allocator) catch continue;
        defer ctx.allocator.free(session_id);

        const info = fetchPageMeta(ctx, session_id, false, capTimeout(ctx.io, deadline_ms, 3_000)) catch continue;
        defer info.deinit(ctx.allocator);

        try jw.beginObject();
        try jw.objectField("tab");
        try jw.write(tid);
        try jw.objectField("url");
        try jw.write(info.url);
        try jw.objectField("title");
        try jw.write(info.title);
        try jw.endObject();
    }

    try jw.endArray();
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionClose(ctx: *Context, req_obj: std.json.ObjectMap) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    ctx.browser.closeTab(tab_id);
    const open_count = ctx.browser.openTabCount();

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("closed");
    try jw.write(tab_id);
    try jw.objectField("open");
    try jw.write(open_count);
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionCloseAll(ctx: *Context) ![]u8 {
    ctx.browser.closeAllTabs();
    return ctx.allocator.dupe(u8, "{\"ok\":true,\"open\":0}");
}

fn actionDownloads(ctx: *Context) ![]u8 {
    const dl_dir = try std.fs.path.join(ctx.allocator, &.{ ctx.cfg.out_dir, "downloads" });
    defer ctx.allocator.free(dl_dir);

    var names: std.ArrayList([]u8) = .empty;
    defer {
        for (names.items) |n| ctx.allocator.free(n);
        names.deinit(ctx.allocator);
    }

    if (std.Io.Dir.cwd().openDir(ctx.io, dl_dir, .{ .iterate = true })) |d_val| {
        var dir = d_val;
        defer dir.close(ctx.io);
        var it = dir.iterate();
        while (it.next(ctx.io) catch null) |entry| {
            try names.append(ctx.allocator, try ctx.allocator.dupe(u8, entry.name));
        }
    } else |_| {}

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("dir");
    try jw.write(dl_dir);
    try jw.objectField("files");
    try jw.beginArray();
    for (names.items) |n| try jw.write(n);
    try jw.endArray();
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionUpload(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const raw_sel = parseStringField(req_obj, "selector") orelse "";
    const selector = if (raw_sel.len > 0) raw_sel else "input[type=\"file\"]";

    var input_files: std.ArrayList([]const u8) = .empty;
    defer input_files.deinit(ctx.allocator);

    if (req_obj.get("files")) |fv| {
        switch (fv) {
            .string => |s| try input_files.append(ctx.allocator, s),
            .array => |arr| {
                const limit = @min(arr.items.len, 10);
                for (arr.items[0..limit]) |item| {
                    if (item == .string) {
                        try input_files.append(ctx.allocator, item.string);
                    }
                }
            },
            else => {},
        }
    }
    if (input_files.items.len == 0) {
        return formatErrorJson(ctx.allocator, "не указаны файлы");
    }

    const shots_dir = try std.fs.path.join(ctx.allocator, &.{ ctx.cfg.out_dir, "shots" });
    defer ctx.allocator.free(shots_dir);

    var roots_buf: [2][]const u8 = undefined;
    var roots_len: usize = 0;
    if (ctx.cfg.upload_dir.len > 0) {
        roots_buf[roots_len] = ctx.cfg.upload_dir;
        roots_len += 1;
    }
    roots_buf[roots_len] = shots_dir;
    roots_len += 1;
    const allowed_roots = roots_buf[0..roots_len];

    var verified_paths: std.ArrayList([]u8) = .empty;
    defer {
        for (verified_paths.items) |p| ctx.allocator.free(p);
        verified_paths.deinit(ctx.allocator);
    }

    for (input_files.items) |f| {
        const safe_opt = security.isSafePathUnder(ctx.allocator, ctx.io, f, allowed_roots) catch null;
        const real = safe_opt orelse {
            return formatErrorJson(ctx.allocator, "загружать можно только картинки из разрешённых каталогов");
        };
        errdefer ctx.allocator.free(real);

        const st = std.Io.Dir.cwd().statFile(ctx.io, real, .{}) catch {
            ctx.allocator.free(real);
            return formatErrorJson(ctx.allocator, "файл не найден");
        };
        if (st.kind != .file or st.size > max_image_bytes or !security.hasImageExtension(real)) {
            ctx.allocator.free(real);
            return formatErrorJson(ctx.allocator, "нужна картинка png/jpg/webp/gif до 20 МБ");
        }
        try verified_paths.append(ctx.allocator, real);
    }

    const uploads_dir = try std.fs.path.join(ctx.allocator, &.{ ctx.cfg.out_dir, "uploads" });
    defer ctx.allocator.free(uploads_dir);
    try std.Io.Dir.cwd().createDirPath(ctx.io, uploads_dir);

    var copies: std.ArrayList([]u8) = .empty;
    defer {
        for (copies.items) |c| ctx.allocator.free(c);
        copies.deinit(ctx.allocator);
    }

    const ts = nowMs(ctx.io);
    for (verified_paths.items, 0..) |real, k| {
        const base = std.fs.path.basename(real);
        const copy_name = try std.fmt.allocPrint(ctx.allocator, "{d}-{d}-{s}", .{ ts, k, base });
        defer ctx.allocator.free(copy_name);
        const copy_path = try std.fs.path.join(ctx.allocator, &.{ uploads_dir, copy_name });
        errdefer ctx.allocator.free(copy_path);

        try std.Io.Dir.copyFileAbsolute(real, copy_path, ctx.io, .{ .replace = true });
        try copies.append(ctx.allocator, copy_path);
    }

    // DOM.getDocument -> DOM.querySelector -> DOM.setFileInputFiles
    const doc_raw = try sendCdp(ctx, session_id, "DOM.getDocument", "{\"depth\":0,\"pierce\":true}", capTimeout(ctx.io, deadline_ms, 10_000));
    defer ctx.allocator.free(doc_raw);

    var doc_parsed = std.json.parseFromSlice(std.json.Value, ctx.allocator, doc_raw, .{}) catch
        return formatErrorJson(ctx.allocator, "не удалось получить DOM документа");
    defer doc_parsed.deinit();

    const doc_obj = unwrapCdpResult(doc_parsed.value);
    const root_node_id: i64 = blk: {
        if (doc_obj == .object) {
            if (doc_obj.object.get("root")) |r| {
                if (r == .object) {
                    if (parseIntField(r.object, "nodeId")) |nid| break :blk nid;
                }
            }
        }
        return formatErrorJson(ctx.allocator, "не найден корневой узел DOM");
    };

    var qs_params: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer qs_params.deinit();
    {
        var jw: std.json.Stringify = .{ .writer = &qs_params.writer };
        try jw.beginObject();
        try jw.objectField("nodeId");
        try jw.write(root_node_id);
        try jw.objectField("selector");
        try jw.write(selector);
        try jw.endObject();
    }

    const qs_raw = try sendCdp(ctx, session_id, "DOM.querySelector", qs_params.written(), capTimeout(ctx.io, deadline_ms, 10_000));
    defer ctx.allocator.free(qs_raw);

    var qs_parsed = std.json.parseFromSlice(std.json.Value, ctx.allocator, qs_raw, .{}) catch
        return formatErrorJson(ctx.allocator, "поле загрузки не найдено");
    defer qs_parsed.deinit();

    const qs_obj = unwrapCdpResult(qs_parsed.value);
    const input_node_id: i64 = if (qs_obj == .object) (parseIntField(qs_obj.object, "nodeId") orelse 0) else 0;
    if (input_node_id <= 0) {
        return formatErrorJson(ctx.allocator, "поле загрузки не найдено");
    }

    var set_params: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer set_params.deinit();
    {
        var jw: std.json.Stringify = .{ .writer = &set_params.writer };
        try jw.beginObject();
        try jw.objectField("nodeId");
        try jw.write(input_node_id);
        try jw.objectField("files");
        try jw.beginArray();
        for (copies.items) |cp| try jw.write(cp);
        try jw.endArray();
        try jw.endObject();
    }

    const set_raw = try sendCdp(ctx, session_id, "DOM.setFileInputFiles", set_params.written(), capTimeout(ctx.io, deadline_ms, 15_000));
    ctx.allocator.free(set_raw);

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tab");
    try jw.write(tab_id);
    try jw.objectField("uploaded");
    try jw.beginArray();
    for (verified_paths.items) |real| try jw.write(std.fs.path.basename(real));
    try jw.endArray();
    try jw.endObject();
    return out.toOwnedSlice();
}

fn actionSaveImg(ctx: *Context, req_obj: std.json.ObjectMap, deadline_ms: i64) ![]u8 {
    const tab_id = parseTabId(req_obj) orelse
        return formatErrorJson(ctx.allocator, "не указан номер вкладки");
    const session_id = ctx.browser.getTabSession(tab_id, ctx.allocator) catch {
        return formatMissingTabError(ctx.allocator, tab_id);
    };
    defer ctx.allocator.free(session_id);

    const raw_sel = parseStringField(req_obj, "selector") orelse "";
    const selector = if (raw_sel.len > 0) raw_sel else "img";
    const req_index = parseIntField(req_obj, "index") orelse -1;

    const sel_json = try std.json.Stringify.valueAlloc(ctx.allocator, selector, .{});
    defer ctx.allocator.free(sel_json);

    var locate_expr: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer locate_expr.deinit();
    try locate_expr.writer.print(
        \\((sel, idx) => {{
        \\  const list = document.querySelectorAll(sel);
        \\  const n = list.length;
        \\  if (!n) return {{ error: "картинка по селектору не найдена" }};
        \\  const i = idx < 0 ? n + idx : idx;
        \\  if (i < 0 || i >= n) return {{ error: "index вне диапазона, найдено " + n }};
        \\  const el = list[i];
        \\  return {{ found: n, index: i, src: el.currentSrc || el.src || "" }};
        \\}})({s}, {d})
    , .{ sel_json, req_index });

    var loc_res = try cdpEvalParsed(ctx, session_id, locate_expr.written(), false, capTimeout(ctx.io, deadline_ms, 10_000));
    defer loc_res.deinit();

    const loc_val = extractRemoteValue(loc_res.value) orelse
        return formatErrorJson(ctx.allocator, "картинка по селектору не найдена");
    if (loc_val != .object) return formatErrorJson(ctx.allocator, "картинка по селектору не найдена");

    if (parseStringField(loc_val.object, "error")) |err_msg| {
        return formatErrorJson(ctx.allocator, err_msg);
    }

    const found_count = parseIntField(loc_val.object, "found") orelse 0;
    const resolved_index = parseIntField(loc_val.object, "index") orelse 0;
    const src = parseStringField(loc_val.object, "src") orelse "";
    if (src.len == 0) {
        return formatErrorJson(ctx.allocator, "пустой src у картинки");
    }

    var img_bytes: []u8 = undefined;
    var mime_owned: []u8 = undefined;

    if (std.mem.startsWith(u8, src, "data:image/")) {
        const data_img = parseDataImageUrl(ctx.allocator, src) catch
            return formatErrorJson(ctx.allocator, "непонятный data: URL");
        img_bytes = data_img.bytes;
        mime_owned = data_img.mime;
    } else if (std.mem.startsWith(u8, src, "blob:")) {
        const fetched = fetchImageInPage(ctx, session_id, src, capTimeout(ctx.io, deadline_ms, 20_000)) catch
            return formatErrorJson(ctx.allocator, "не удалось прочитать blob: картинку");
        img_bytes = fetched.bytes;
        mime_owned = fetched.mime;
    } else {
        const checked = try checkUrlOrMessage(ctx, src);
        const clean_url = switch (checked) {
            .err_json => |j| return j,
            .ok => |u| u,
        };
        defer ctx.allocator.free(clean_url);

        // Try in-page fetch first (inherits browser cookies); fallback to std.http.Client on CORS failure.
        if (fetchImageInPage(ctx, session_id, clean_url, capTimeout(ctx.io, deadline_ms, 20_000))) |fetched| {
            img_bytes = fetched.bytes;
            mime_owned = fetched.mime;
        } else |_| {
            const http_fetched = fetchImageViaHttp(ctx, clean_url) catch
                return formatErrorJson(ctx.allocator, "картинка не скачалась");
            img_bytes = http_fetched.bytes;
            mime_owned = http_fetched.mime;
        }
    }
    defer ctx.allocator.free(img_bytes);
    defer ctx.allocator.free(mime_owned);

    if (img_bytes.len > max_image_bytes) {
        return formatErrorJson(ctx.allocator, "картинка больше 20 МБ");
    }

    const mime_clean = normalizeMime(mime_owned);
    const resolved_fmt = resolveImageFormat(mime_clean, img_bytes) orelse {
        var msg_buf: [192]u8 = undefined;
        const msg = std.fmt.bufPrint(
            &msg_buf,
            "не картинка или неподдерживаемый формат: {s}",
            .{if (mime_clean.len > 0) mime_clean else "?"},
        ) catch "не картинка или неподдерживаемый формат";
        return formatErrorJson(ctx.allocator, msg);
    };

    const shots_dir = try std.fs.path.join(ctx.allocator, &.{ ctx.cfg.out_dir, "shots" });
    defer ctx.allocator.free(shots_dir);
    try std.Io.Dir.cwd().createDirPath(ctx.io, shots_dir);

    const fname = try std.fmt.allocPrint(ctx.allocator, "img-tab{d}-{d}.{s}", .{ tab_id, nowMs(ctx.io), resolved_fmt.ext });
    defer ctx.allocator.free(fname);
    const file_path = try std.fs.path.join(ctx.allocator, &.{ shots_dir, fname });
    defer ctx.allocator.free(file_path);

    try std.Io.Dir.cwd().writeFile(ctx.io, .{ .sub_path = file_path, .data = img_bytes });

    var final_path = try ctx.allocator.dupe(u8, file_path);
    defer ctx.allocator.free(final_path);
    var final_bytes: usize = img_bytes.len;
    var final_mime: []const u8 = resolved_fmt.mime;

    if (img_bytes.len > jpeg_compress_threshold and !std.mem.eql(u8, resolved_fmt.ext, "gif")) {
        if (tryConvertToJpeg(ctx.allocator, ctx.io, file_path, true)) |jpg_info| {
            ctx.allocator.free(final_path);
            final_path = jpg_info.path;
            final_bytes = jpg_info.bytes;
            final_mime = "image/jpeg";
        }
    }

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tab");
    try jw.write(tab_id);
    try jw.objectField("file");
    try jw.write(final_path);
    try jw.objectField("bytes");
    try jw.write(final_bytes);
    try jw.objectField("type");
    try jw.write(final_mime);
    try jw.objectField("found");
    try jw.write(found_count);
    try jw.objectField("index");
    try jw.write(resolved_index);
    try jw.endObject();
    return out.toOwnedSlice();
}

// ── CDP & Page Helpers ───────────────────────────────────────────────────────

const CheckedUrl = union(enum) {
    ok: []u8,
    err_json: []u8,
};

fn checkUrlOrMessage(ctx: *Context, raw_url: []const u8) !CheckedUrl {
    if (ctx.guard.checkUrl(ctx.allocator, raw_url, ctx.cfg.block_private_net)) |u| {
        return .{ .ok = u };
    } else |err| {
        const msg = switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => mapUrlError(err),
        };
        return .{ .err_json = try formatErrorJson(ctx.allocator, msg) };
    }
}

fn mapUrlError(err: anyerror) []const u8 {
    const name = @errorName(err);
    if (std.mem.indexOf(u8, name, "Scheme") != null or std.mem.indexOf(u8, name, "Protocol") != null) {
        return "разрешены только http(s) URL";
    }
    if (std.mem.indexOf(u8, name, "Private") != null or std.mem.indexOf(u8, name, "Blocked") != null or std.mem.indexOf(u8, name, "Forbidden") != null) {
        return "адрес в локальной/приватной сети запрещён";
    }
    return "некорректный URL";
}

fn mapErrorMessage(err: anyerror) []const u8 {
    return switch (err) {
        error.ActionTimeout => "действие не уложилось в 45 с, вкладка закрыта",
        else => @errorName(err),
    };
}

fn formatMissingTabError(allocator: std.mem.Allocator, tab_id: u64) ![]u8 {
    var buf: [160]u8 = undefined;
    const msg = std.fmt.bufPrint(&buf, "нет вкладки {d}; открой новую: pbrowser open <url>", .{tab_id}) catch
        "нет вкладки; открой новую: pbrowser open <url>";
    return formatErrorJson(allocator, msg);
}

fn sendCdp(
    ctx: *Context,
    session_id: ?[]const u8,
    method: []const u8,
    params_json: []const u8,
    timeout_ms: i64,
) ![]u8 {
    if (timeout_ms <= 0) return error.ActionTimeout;
    return ctx.browser.sendCommandAlloc(ctx.allocator, session_id, method, params_json, timeout_ms) catch |err| {
        const name = @errorName(err);
        if (std.mem.indexOf(u8, name, "Timeout") != null or std.mem.indexOf(u8, name, "TimedOut") != null) {
            return error.ActionTimeout;
        }
        return err;
    };
}

fn navigateAndWait(
    ctx: *Context,
    session_id: []const u8,
    url: []const u8,
    deadline_ms: i64,
) !?[]u8 {
    var params: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer params.deinit();
    {
        var jw: std.json.Stringify = .{ .writer = &params.writer };
        try jw.beginObject();
        try jw.objectField("url");
        try jw.write(url);
        try jw.endObject();
    }

    const raw = try sendCdp(ctx, session_id, "Page.navigate", params.written(), capTimeout(ctx.io, deadline_ms, 30_000));
    defer ctx.allocator.free(raw);

    if (std.json.parseFromSlice(std.json.Value, ctx.allocator, raw, .{})) |parsed_val| {
        var parsed = parsed_val;
        defer parsed.deinit();
        const res = unwrapCdpResult(parsed.value);
        if (res == .object) {
            if (parseStringField(res.object, "errorText")) |err_txt| {
                if (err_txt.len > 0) {
                    return try formatErrorJson(ctx.allocator, err_txt);
                }
            }
        }
    } else |_| {}

    sleepMs(ctx.io, 120);
    const expect_non_blank = !std.mem.eql(u8, url, "about:blank");
    waitReady(ctx, session_id, capTimeout(ctx.io, deadline_ms, 30_000), expect_non_blank);
    return null;
}

fn waitReady(ctx: *Context, session_id: []const u8, max_wait_ms: i64, expect_non_blank: bool) void {
    if (max_wait_ms <= 0) return;
    const end_ms = nowMs(ctx.io) + max_wait_ms;
    var blank_grace_polls: usize = 0;
    while (nowMs(ctx.io) < end_ms) {
        const rem = end_ms - nowMs(ctx.io);
        if (rem <= 0) break;
        const state = evalString(
            ctx,
            session_id,
            "(document.readyState || '') + '|' + (location.href || '')",
            @min(rem, 3_000),
        ) catch {
            sleepMs(ctx.io, 100);
            continue;
        };
        defer ctx.allocator.free(state);

        const sep = std.mem.indexOfScalar(u8, state, '|') orelse state.len;
        const ready = state[0..sep];
        const href = if (sep < state.len) state[sep + 1 ..] else "";

        if (expect_non_blank and std.mem.eql(u8, href, "about:blank") and blank_grace_polls < 20) {
            blank_grace_polls += 1;
            sleepMs(ctx.io, 100);
            continue;
        }
        if (std.mem.eql(u8, ready, "interactive") or std.mem.eql(u8, ready, "complete")) {
            return;
        }
        sleepMs(ctx.io, 100);
    }
}

const PageMeta = struct {
    url: []u8,
    title: []u8,
    text: ?[]u8,

    fn deinit(self: PageMeta, allocator: std.mem.Allocator) void {
        allocator.free(self.url);
        allocator.free(self.title);
        if (self.text) |t| allocator.free(t);
    }
};

fn fetchPageMeta(ctx: *Context, session_id: []const u8, with_text: bool, timeout_ms: i64) !PageMeta {
    const expr = if (with_text)
        "(() => ({ url: location.href || '', title: document.title || '', text: document.body ? (document.body.innerText || '') : '' }))()"
    else
        "(() => ({ url: location.href || '', title: document.title || '' }))()";

    var parsed = try cdpEvalParsed(ctx, session_id, expr, false, timeout_ms);
    defer parsed.deinit();

    const val = extractRemoteValue(parsed.value);
    if (val != null and val.? == .object) {
        const obj = val.?.object;
        const u = try ctx.allocator.dupe(u8, parseStringField(obj, "url") orelse "");
        errdefer ctx.allocator.free(u);
        const t = try ctx.allocator.dupe(u8, parseStringField(obj, "title") orelse "");
        errdefer ctx.allocator.free(t);
        const txt: ?[]u8 = if (with_text)
            try ctx.allocator.dupe(u8, parseStringField(obj, "text") orelse "")
        else
            null;
        return .{ .url = u, .title = t, .text = txt };
    }

    return .{
        .url = try ctx.allocator.dupe(u8, ""),
        .title = try ctx.allocator.dupe(u8, ""),
        .text = if (with_text) try ctx.allocator.dupe(u8, "") else null,
    };
}

fn buildSummaryJson(
    ctx: *Context,
    tab_id: u64,
    session_id: []const u8,
    with_text: bool,
    deadline_ms: i64,
) ![]u8 {
    const meta = try fetchPageMeta(ctx, session_id, with_text, capTimeout(ctx.io, deadline_ms, 10_000));
    defer meta.deinit(ctx.allocator);

    var out: std.Io.Writer.Allocating = .init(ctx.allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(true);
    try jw.objectField("tab");
    try jw.write(tab_id);
    try jw.objectField("url");
    try jw.write(meta.url);
    try jw.objectField("title");
    try jw.write(meta.title);
    if (meta.text) |raw_text| {
        const clipped = try clipText(ctx.allocator, raw_text, ctx.cfg.text_max);
        defer ctx.allocator.free(clipped);
        try jw.objectField("text");
        try jw.write(clipped);
    }
    try jw.endObject();
    return out.toOwnedSlice();
}

fn cdpEvalParsed(
    ctx: *Context,
    session_id: []const u8,
    expression: []const u8,
    await_promise: bool,
    timeout_ms: i64,
) !std.json.Parsed(std.json.Value) {
    var params: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer params.deinit();
    {
        var jw: std.json.Stringify = .{ .writer = &params.writer };
        try jw.beginObject();
        try jw.objectField("expression");
        try jw.write(expression);
        try jw.objectField("returnByValue");
        try jw.write(true);
        try jw.objectField("awaitPromise");
        try jw.write(await_promise);
        try jw.endObject();
    }

    const raw = try sendCdp(ctx, session_id, "Runtime.evaluate", params.written(), timeout_ms);
    defer ctx.allocator.free(raw);

    return std.json.parseFromSlice(std.json.Value, ctx.allocator, raw, .{});
}

fn evalString(ctx: *Context, session_id: []const u8, expr: []const u8, timeout_ms: i64) ![]u8 {
    var parsed = try cdpEvalParsed(ctx, session_id, expr, false, timeout_ms);
    defer parsed.deinit();
    if (extractRemoteValue(parsed.value)) |v| {
        if (v == .string) return ctx.allocator.dupe(u8, v.string);
    }
    return ctx.allocator.dupe(u8, "");
}

fn unwrapCdpResult(root: std.json.Value) std.json.Value {
    if (root == .object) {
        if (root.object.get("id") != null) {
            if (root.object.get("result")) |res| return res;
        }
    }
    return root;
}

fn extractRemoteValue(root: std.json.Value) ?std.json.Value {
    const res = unwrapCdpResult(root);
    if (res != .object) return null;
    const remote = res.object.get("result") orelse return null;
    if (remote != .object) return null;
    return remote.object.get("value");
}

fn extractExceptionMessage(root: std.json.Value) ?[]const u8 {
    const res = unwrapCdpResult(root);
    if (res != .object) return null;
    const ex = res.object.get("exceptionDetails") orelse return null;
    if (ex != .object) return null;
    if (ex.object.get("exception")) |exc_obj| {
        if (exc_obj == .object) {
            if (parseStringField(exc_obj.object, "description")) |d| {
                if (d.len > 0) return d;
            }
        }
    }
    if (parseStringField(ex.object, "text")) |t| {
        if (t.len > 0) return t;
    }
    return "JavaScript exception";
}

// ── Image Fetching & Conversion Helpers ──────────────────────────────────────

const FetchedImage = struct {
    bytes: []u8,
    mime: []u8,
};

fn fetchImageInPage(ctx: *Context, session_id: []const u8, url: []const u8, timeout_ms: i64) !FetchedImage {
    const url_json = try std.json.Stringify.valueAlloc(ctx.allocator, url, .{});
    defer ctx.allocator.free(url_json);

    var expr: std.Io.Writer.Allocating = .init(ctx.allocator);
    defer expr.deinit();
    try expr.writer.print(
        \\(async (u) => {{
        \\  const r = await fetch(u, {{ credentials: "include" }});
        \\  if (!r.ok) return {{ ok: false, status: r.status }};
        \\  const b = await r.blob();
        \\  const a = new Uint8Array(await b.arrayBuffer());
        \\  if (a.length > 20 * 1024 * 1024) return {{ ok: false, tooBig: true }};
        \\  let s = "";
        \\  for (let k = 0; k < a.length; k += 0x8000) {{
        \\    s += String.fromCharCode(...a.subarray(k, k + 0x8000));
        \\  }}
        \\  return {{ ok: true, type: b.type || r.headers.get("content-type") || "", b64: btoa(s) }};
        \\}})({s})
    , .{url_json});

    var parsed = try cdpEvalParsed(ctx, session_id, expr.written(), true, timeout_ms);
    defer parsed.deinit();

    if (extractExceptionMessage(parsed.value) != null) return error.InPageFetchFailed;
    const val = extractRemoteValue(parsed.value) orelse return error.InPageFetchFailed;
    if (val != .object or !parseBoolField(val.object, "ok")) return error.InPageFetchFailed;

    const b64 = parseStringField(val.object, "b64") orelse return error.InPageFetchFailed;
    const mime_raw = parseStringField(val.object, "type") orelse "";

    const bytes = try decodeBase64Clean(ctx.allocator, b64);
    errdefer ctx.allocator.free(bytes);
    const mime = try ctx.allocator.dupe(u8, mime_raw);
    return .{ .bytes = bytes, .mime = mime };
}

fn fetchImageViaHttp(ctx: *Context, url: []const u8) !FetchedImage {
    var client: std.http.Client = .{ .allocator = ctx.allocator, .io = ctx.io };
    defer client.deinit();

    var current_url = try ctx.allocator.dupe(u8, url);
    defer ctx.allocator.free(current_url);

    var redirects: usize = 0;
    while (redirects <= 3) : (redirects += 1) {
        const uri = try std.Uri.parse(current_url);
        var req = try client.request(.GET, uri, .{
            .redirect_behavior = .not_allowed,
            .keep_alive = false,
        });
        defer req.deinit();

        try req.sendBodiless();

        var redirect_buf: [8192]u8 = undefined;
        var resp = try req.receiveHead(&redirect_buf);

        const status_code = @intFromEnum(resp.head.status);
        if (status_code == 301 or status_code == 302 or status_code == 303 or status_code == 307 or status_code == 308) {
            const loc = resp.head.location orelse return error.HttpError;
            // Re-validate redirect target against SSRF guard.
            const next_checked = try ctx.guard.checkUrl(ctx.allocator, loc, ctx.cfg.block_private_net);
            ctx.allocator.free(current_url);
            current_url = next_checked;
            continue;
        }

        if (resp.head.status.class() != .success) {
            return error.HttpError;
        }

        // Copy content-type BEFORE calling readerDecompressing (which invalidates head strings).
        const mime = try ctx.allocator.dupe(u8, resp.head.content_type orelse "");
        errdefer ctx.allocator.free(mime);

        var transfer_buf: [8192]u8 = undefined;
        var decompress: std.http.Decompress = undefined;
        var decompress_buf: [std.compress.flate.max_window_len]u8 = undefined;
        const body_reader = resp.readerDecompressing(&transfer_buf, &decompress, &decompress_buf);

        const bytes = try body_reader.allocRemaining(ctx.allocator, .limited(max_image_bytes + 1));
        return .{ .bytes = bytes, .mime = mime };
    }

    return error.TooManyRedirects;
}

pub fn parseDataImageUrl(allocator: std.mem.Allocator, src: []const u8) !FetchedImage {
    if (!std.mem.startsWith(u8, src, "data:")) return error.InvalidDataUrl;
    const rest = src["data:".len..];
    const comma = std.mem.indexOfScalar(u8, rest, ',') orelse return error.InvalidDataUrl;
    const meta = rest[0..comma];
    const payload = rest[comma + 1 ..];

    const is_base64 = std.mem.endsWith(u8, meta, ";base64");
    const mime_slice = if (is_base64) meta[0 .. meta.len - ";base64".len] else meta;
    if (!std.mem.startsWith(u8, mime_slice, "image/")) return error.InvalidDataUrl;

    const bytes = if (is_base64)
        try decodeBase64Clean(allocator, payload)
    else
        try percentDecodeAlloc(allocator, payload);
    errdefer allocator.free(bytes);

    return .{
        .bytes = bytes,
        .mime = try allocator.dupe(u8, mime_slice),
    };
}

fn percentDecodeAlloc(allocator: std.mem.Allocator, input: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < input.len) {
        if (input[i] == '%' and i + 2 < input.len) {
            if (std.fmt.parseInt(u8, input[i + 1 .. i + 3], 16)) |b| {
                try out.append(allocator, b);
                i += 3;
                continue;
            } else |_| {}
        }
        try out.append(allocator, input[i]);
        i += 1;
    }
    return out.toOwnedSlice(allocator);
}

pub fn decodeBase64Clean(allocator: std.mem.Allocator, b64: []const u8) ![]u8 {
    var cleaned: std.ArrayList(u8) = .empty;
    defer cleaned.deinit(allocator);
    try cleaned.ensureTotalCapacity(allocator, b64.len);
    for (b64) |c| {
        if (c == ' ' or c == '\r' or c == '\n' or c == '\t') continue;
        cleaned.appendAssumeCapacity(c);
    }
    const dec_len = try std.base64.standard.Decoder.calcSizeForSlice(cleaned.items);
    const out = try allocator.alloc(u8, dec_len);
    errdefer allocator.free(out);
    try std.base64.standard.Decoder.decode(out, cleaned.items);
    return out;
}

const ImageFormat = struct {
    ext: []const u8,
    mime: []const u8,
};

fn normalizeMime(raw: []const u8) []const u8 {
    const semi = std.mem.indexOfScalar(u8, raw, ';') orelse raw.len;
    return std.mem.trim(u8, raw[0..semi], " \t\r\n");
}

pub fn resolveImageFormat(mime: []const u8, bytes: []const u8) ?ImageFormat {
    if (std.ascii.eqlIgnoreCase(mime, "image/png")) return .{ .ext = "png", .mime = "image/png" };
    if (std.ascii.eqlIgnoreCase(mime, "image/jpeg") or std.ascii.eqlIgnoreCase(mime, "image/jpg")) {
        return .{ .ext = "jpg", .mime = "image/jpeg" };
    }
    if (std.ascii.eqlIgnoreCase(mime, "image/webp")) return .{ .ext = "webp", .mime = "image/webp" };
    if (std.ascii.eqlIgnoreCase(mime, "image/gif")) return .{ .ext = "gif", .mime = "image/gif" };

    // Magic-byte fallback when server omits or sends generic content-type.
    if (bytes.len >= 8 and std.mem.eql(u8, bytes[0..8], "\x89PNG\r\n\x1a\n")) {
        return .{ .ext = "png", .mime = "image/png" };
    }
    if (bytes.len >= 3 and bytes[0] == 0xFF and bytes[1] == 0xD8 and bytes[2] == 0xFF) {
        return .{ .ext = "jpg", .mime = "image/jpeg" };
    }
    if (bytes.len >= 6 and (std.mem.startsWith(u8, bytes, "GIF87a") or std.mem.startsWith(u8, bytes, "GIF89a"))) {
        return .{ .ext = "gif", .mime = "image/gif" };
    }
    if (bytes.len >= 12 and std.mem.eql(u8, bytes[0..4], "RIFF") and std.mem.eql(u8, bytes[8..12], "WEBP")) {
        return .{ .ext = "webp", .mime = "image/webp" };
    }
    return null;
}

pub const JpegConvertResult = struct {
    path: []u8,
    bytes: usize,
};

/// Best-effort conversion of a large non-GIF image to JPEG quality 90 via python3 + PIL.
/// Returns `null` if python3 or Pillow is unavailable or conversion fails.
pub fn tryConvertToJpeg(
    allocator: std.mem.Allocator,
    io: std.Io,
    src_path: []const u8,
    delete_original: bool,
) ?JpegConvertResult {
    const ext = std.fs.path.extension(src_path);
    const stem = src_path[0 .. src_path.len - ext.len];
    const jpg_path = std.fmt.allocPrint(allocator, "{s}.jpg", .{stem}) catch return null;
    errdefer allocator.free(jpg_path);

    const py_script =
        "import sys; from PIL import Image; Image.open(sys.argv[1]).convert('RGB').save(sys.argv[2], 'JPEG', quality=90)";

    var child = std.process.spawn(io, .{
        .argv = &.{ "python3", "-c", py_script, src_path, jpg_path },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch {
        allocator.free(jpg_path);
        return null;
    };

    const term = child.wait(io) catch {
        allocator.free(jpg_path);
        return null;
    };

    switch (term) {
        .exited => |code| if (code != 0) {
            allocator.free(jpg_path);
            return null;
        },
        else => {
            allocator.free(jpg_path);
            return null;
        },
    }

    const st = std.Io.Dir.cwd().statFile(io, jpg_path, .{}) catch {
        allocator.free(jpg_path);
        return null;
    };
    if (st.size == 0) {
        allocator.free(jpg_path);
        return null;
    }

    if (delete_original and !std.mem.eql(u8, jpg_path, src_path)) {
        std.Io.Dir.cwd().deleteFile(io, src_path) catch {};
    }

    return .{
        .path = jpg_path,
        .bytes = @intCast(st.size),
    };
}

// ── Accessibility Tree Formatter ─────────────────────────────────────────────

pub fn formatAxTreeJson(allocator: std.mem.Allocator, raw_json: []const u8) ![]u8 {
    var parsed = std.json.parseFromSlice(std.json.Value, allocator, raw_json, .{}) catch
        return allocator.dupe(u8, "");
    defer parsed.deinit();

    const unwrapped = unwrapCdpResult(parsed.value);
    if (unwrapped != .object) return allocator.dupe(u8, "");
    const nodes_val = unwrapped.object.get("nodes") orelse return allocator.dupe(u8, "");
    if (nodes_val != .array or nodes_val.array.items.len == 0) return allocator.dupe(u8, "");

    const nodes = nodes_val.array.items;

    var id_to_idx = std.StringHashMap(usize).init(allocator);
    defer id_to_idx.deinit();
    for (nodes, 0..) |n, idx| {
        if (n == .object) {
            if (parseStringField(n.object, "nodeId")) |nid| {
                try id_to_idx.put(nid, idx);
            }
        }
    }

    const visited = try allocator.alloc(bool, nodes.len);
    defer allocator.free(visited);
    @memset(visited, false);

    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();

    try formatAxNode(allocator, &out.writer, nodes, &id_to_idx, visited, 0, 0, "");
    return out.toOwnedSlice();
}

fn axStringProp(obj: std.json.ObjectMap, field: []const u8) []const u8 {
    const v = obj.get(field) orelse return "";
    if (v == .object) {
        if (v.object.get("value")) |inner| {
            if (inner == .string) return inner.string;
        }
    } else if (v == .string) {
        return v.string;
    }
    return "";
}

fn formatAxNode(
    allocator: std.mem.Allocator,
    w: *std.Io.Writer,
    nodes: []const std.json.Value,
    id_to_idx: *const std.StringHashMap(usize),
    visited: []bool,
    idx: usize,
    depth: usize,
    parent_name: []const u8,
) !void {
    if (idx >= nodes.len or visited[idx] or depth > 64) return;
    visited[idx] = true;

    const node_val = nodes[idx];
    if (node_val != .object) return;
    const obj = node_val.object;

    const ignored = parseBoolField(obj, "ignored");
    const role = axStringProp(obj, "role");
    const name_raw = axStringProp(obj, "name");
    const value_raw = axStringProp(obj, "value");

    const name = std.mem.trim(u8, name_raw, " \t\r\n");
    const value = std.mem.trim(u8, value_raw, " \t\r\n");

    const is_wrapper = ignored or
        role.len == 0 or
        std.mem.eql(u8, role, "none") or
        std.mem.eql(u8, role, "generic") or
        std.mem.eql(u8, role, "InlineTextBox") or
        std.mem.eql(u8, role, "LineBreak") or
        std.mem.eql(u8, role, "RootWebArea");

    var next_depth = depth;
    var next_parent_name = parent_name;

    if (!is_wrapper) {
        const is_static_text = std.mem.eql(u8, role, "StaticText");
        if (is_static_text) {
            // Skip duplicate text already present as parent's accessible name.
            if (name.len > 0 and !std.mem.eql(u8, name, parent_name)) {
                try writeIndent(w, depth);
                try w.writeAll("- text \"");
                try writeSingleLineEscaped(w, name);
                try w.writeAll("\"\n");
            }
        } else {
            try writeIndent(w, depth);
            try w.writeAll("- ");
            try w.writeAll(role);
            if (name.len > 0) {
                try w.writeAll(" \"");
                try writeSingleLineEscaped(w, name);
                try w.writeByte('"');
                next_parent_name = name;
            }
            if (value.len > 0 and !std.mem.eql(u8, value, name)) {
                try w.writeAll(" [value=\"");
                try writeSingleLineEscaped(w, value);
                try w.writeAll("\"]");
            }
            // Extract useful properties (url/href, level, checked, expanded, disabled).
            if (obj.get("properties")) |props_val| {
                if (props_val == .array) {
                    for (props_val.array.items) |p| {
                        if (p != .object) continue;
                        const pname = parseStringField(p.object, "name") orelse continue;
                        const pval_wrap = p.object.get("value") orelse continue;
                        if (pval_wrap != .object) continue;
                        const pval = pval_wrap.object.get("value") orelse continue;
                        if (std.mem.eql(u8, pname, "url") and pval == .string and pval.string.len > 0) {
                            try w.writeAll(" [href=");
                            try writeSingleLineEscaped(w, pval.string);
                            try w.writeByte(']');
                        } else if (std.mem.eql(u8, pname, "level") and pval == .integer) {
                            try w.print(" [level={d}]", .{pval.integer});
                        } else if ((std.mem.eql(u8, pname, "checked") or
                            std.mem.eql(u8, pname, "expanded") or
                            std.mem.eql(u8, pname, "disabled") or
                            std.mem.eql(u8, pname, "selected")) and
                            ((pval == .bool and pval.bool) or (pval == .string and std.mem.eql(u8, pval.string, "true"))))
                        {
                            try w.print(" [{s}]", .{pname});
                        }
                    }
                }
            }
            try w.writeByte('\n');
            next_depth = depth + 1;
        }
    }

    if (obj.get("childIds")) |cids| {
        if (cids == .array) {
            for (cids.array.items) |cid_val| {
                if (cid_val != .string) continue;
                if (id_to_idx.get(cid_val.string)) |child_idx| {
                    try formatAxNode(allocator, w, nodes, id_to_idx, visited, child_idx, next_depth, next_parent_name);
                }
            }
        }
    }
}

fn writeIndent(w: *std.Io.Writer, depth: usize) !void {
    var i: usize = 0;
    while (i < depth) : (i += 1) {
        try w.writeAll("  ");
    }
}

fn writeSingleLineEscaped(w: *std.Io.Writer, s: []const u8) !void {
    var prev_space = false;
    for (s) |c| {
        if (c == '\r' or c == '\n' or c == '\t' or c == ' ') {
            if (!prev_space) {
                try w.writeByte(' ');
                prev_space = true;
            }
        } else if (c == '"') {
            try w.writeAll("\\\"");
            prev_space = false;
        } else {
            try w.writeByte(c);
            prev_space = false;
        }
    }
}

// ── Key Mapping for `press` ──────────────────────────────────────────────────

pub const KeyDesc = struct {
    key: []const u8,
    code: []const u8,
    vk: i32,
    text: []const u8,
    modifiers: i32,
};

pub fn resolveKeySpec(spec: []const u8) KeyDesc {
    var modifiers: i32 = 0;
    var base = spec;

    // Parse optional modifier prefixes like "Control+a", "Shift+Tab", "Meta+Enter".
    while (std.mem.indexOfScalar(u8, base, '+')) |plus_idx| {
        if (plus_idx == 0 or plus_idx + 1 >= base.len) break;
        const mod_tok = base[0..plus_idx];
        if (std.ascii.eqlIgnoreCase(mod_tok, "Alt")) {
            modifiers |= 1;
        } else if (std.ascii.eqlIgnoreCase(mod_tok, "Control") or std.ascii.eqlIgnoreCase(mod_tok, "Ctrl")) {
            modifiers |= 2;
        } else if (std.ascii.eqlIgnoreCase(mod_tok, "Meta") or std.ascii.eqlIgnoreCase(mod_tok, "Cmd") or std.ascii.eqlIgnoreCase(mod_tok, "Command")) {
            modifiers |= 4;
        } else if (std.ascii.eqlIgnoreCase(mod_tok, "Shift")) {
            modifiers |= 8;
        } else {
            break;
        }
        base = base[plus_idx + 1 ..];
    }

    if (std.mem.eql(u8, base, "Enter") or std.mem.eql(u8, base, "Return")) {
        return .{ .key = "Enter", .code = "Enter", .vk = 13, .text = "\r", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "Escape") or std.mem.eql(u8, base, "Esc")) {
        return .{ .key = "Escape", .code = "Escape", .vk = 27, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "Tab")) {
        return .{ .key = "Tab", .code = "Tab", .vk = 9, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "Backspace")) {
        return .{ .key = "Backspace", .code = "Backspace", .vk = 8, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "Delete")) {
        return .{ .key = "Delete", .code = "Delete", .vk = 46, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "ArrowDown")) {
        return .{ .key = "ArrowDown", .code = "ArrowDown", .vk = 40, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "ArrowUp")) {
        return .{ .key = "ArrowUp", .code = "ArrowUp", .vk = 38, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "ArrowLeft")) {
        return .{ .key = "ArrowLeft", .code = "ArrowLeft", .vk = 37, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "ArrowRight")) {
        return .{ .key = "ArrowRight", .code = "ArrowRight", .vk = 39, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "Home")) {
        return .{ .key = "Home", .code = "Home", .vk = 36, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "End")) {
        return .{ .key = "End", .code = "End", .vk = 35, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "PageUp")) {
        return .{ .key = "PageUp", .code = "PageUp", .vk = 33, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "PageDown")) {
        return .{ .key = "PageDown", .code = "PageDown", .vk = 34, .text = "", .modifiers = modifiers };
    }
    if (std.mem.eql(u8, base, "Space") or std.mem.eql(u8, base, " ")) {
        return .{ .key = " ", .code = "Space", .vk = 32, .text = " ", .modifiers = modifiers };
    }

    // Single ASCII character
    if (base.len == 1) {
        const ch = base[0];
        const vk: i32 = if (ch >= 'a' and ch <= 'z')
            @as(i32, ch - 'a' + 'A')
        else if ((ch >= 'A' and ch <= 'Z') or (ch >= '0' and ch <= '9'))
            @as(i32, ch)
        else
            0;
        const send_text = if ((modifiers & (1 | 2 | 4)) == 0) base else "";
        return .{ .key = base, .code = "", .vk = vk, .text = send_text, .modifiers = modifiers };
    }

    // Single multi-byte UTF-8 character
    if (base.len > 1) {
        if (std.unicode.utf8ByteSequenceLength(base[0])) |seq_len| {
            if (seq_len == base.len) {
                const send_text = if ((modifiers & (1 | 2 | 4)) == 0) base else "";
                return .{ .key = base, .code = "", .vk = 0, .text = send_text, .modifiers = modifiers };
            }
        } else |_| {}
    }

    return .{ .key = base, .code = base, .vk = 0, .text = "", .modifiers = modifiers };
}

// ── JSON, Clipping, and Time Utilities ───────────────────────────────────────

pub fn parseTabId(obj: std.json.ObjectMap) ?u64 {
    const val = obj.get("tab") orelse return null;
    return switch (val) {
        .integer => |n| if (n >= 0) @intCast(n) else null,
        .float => |f| if (std.math.isFinite(f) and f >= 0 and @floor(f) == f) @intFromFloat(f) else null,
        .string, .number_string => |s| blk: {
            const trimmed = std.mem.trim(u8, s, " \t\r\n");
            break :blk std.fmt.parseInt(u64, trimmed, 10) catch null;
        },
        else => null,
    };
}

pub fn parseIntField(obj: std.json.ObjectMap, key: []const u8) ?i64 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .integer => |n| n,
        .float => |f| if (std.math.isFinite(f)) @intFromFloat(f) else null,
        .string, .number_string => |s| blk: {
            const trimmed = std.mem.trim(u8, s, " \t\r\n");
            break :blk std.fmt.parseInt(i64, trimmed, 10) catch null;
        },
        else => null,
    };
}

pub fn parseStringField(obj: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const val = obj.get(key) orelse return null;
    return switch (val) {
        .string => |s| s,
        else => null,
    };
}

pub fn parseBoolField(obj: std.json.ObjectMap, key: []const u8) bool {
    const val = obj.get(key) orelse return false;
    return switch (val) {
        .bool => |b| b,
        else => false,
    };
}

/// Clips `text` to `max_chars` Unicode codepoints (UTF-8 boundary safe),
/// appending `\n…[обрезано, всего N символов]` when truncated.
pub fn clipText(allocator: std.mem.Allocator, text: []const u8, max_chars: usize) ![]u8 {
    var total_chars: usize = 0;
    var cut_byte: ?usize = null;
    var i: usize = 0;

    while (i < text.len) {
        if (total_chars == max_chars and cut_byte == null) {
            cut_byte = i;
        }
        const seq_len = std.unicode.utf8ByteSequenceLength(text[i]) catch 1;
        const step = if (i + seq_len <= text.len) seq_len else 1;
        i += step;
        total_chars += 1;
    }

    if (cut_byte) |cut| {
        return std.fmt.allocPrint(
            allocator,
            "{s}\n…[обрезано, всего {d} символов]",
            .{ text[0..cut], total_chars },
        );
    }
    return allocator.dupe(u8, text);
}

pub fn formatErrorJson(allocator: std.mem.Allocator, raw_msg: []const u8) ![]u8 {
    const nl = std.mem.indexOfScalar(u8, raw_msg, '\n') orelse raw_msg.len;
    const first_line = raw_msg[0..nl];
    const safe_slice = truncateUtf8Bytes(first_line, 500);

    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    var jw: std.json.Stringify = .{ .writer = &out.writer };
    try jw.beginObject();
    try jw.objectField("ok");
    try jw.write(false);
    try jw.objectField("error");
    try jw.write(safe_slice);
    try jw.endObject();
    return out.toOwnedSlice();
}

pub fn truncateUtf8Bytes(s: []const u8, max_bytes: usize) []const u8 {
    if (s.len <= max_bytes) return s;
    var i: usize = 0;
    while (i < s.len) {
        const seq_len = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        const step = if (i + seq_len <= s.len) seq_len else 1;
        if (i + step > max_bytes) break;
        i += step;
    }
    return s[0..i];
}

fn nowMs(io: std.Io) i64 {
    return std.Io.Clock.real.now(io).toMilliseconds();
}

fn capTimeout(io: std.Io, deadline_ms: i64, max_ms: i64) i64 {
    const rem = deadline_ms - nowMs(io);
    if (rem <= 0) return 0;
    return @min(rem, max_ms);
}

fn sleepMs(io: std.Io, ms: u64) void {
    io.sleep(std.Io.Duration.fromMilliseconds(@intCast(ms)), .awake) catch {};
}

// ── Unit Tests ───────────────────────────────────────────────────────────────

test "parseTabId accepts integer and numeric string" {
    const alloc = std.testing.allocator;

    var p1 = try std.json.parseFromSlice(std.json.Value, alloc, "{\"tab\": 3}", .{});
    defer p1.deinit();
    try std.testing.expectEqual(@as(?u64, 3), parseTabId(p1.value.object));

    var p2 = try std.json.parseFromSlice(std.json.Value, alloc, "{\"tab\": \"42\"}", .{});
    defer p2.deinit();
    try std.testing.expectEqual(@as(?u64, 42), parseTabId(p2.value.object));

    var p3 = try std.json.parseFromSlice(std.json.Value, alloc, "{\"tab\": \"bad\"}", .{});
    defer p3.deinit();
    try std.testing.expectEqual(@as(?u64, null), parseTabId(p3.value.object));
}

test "clipText preserves UTF-8 boundaries and appends notice" {
    const alloc = std.testing.allocator;

    const short = try clipText(alloc, "привет", 10);
    defer alloc.free(short);
    try std.testing.expectEqualStrings("привет", short);

    const clipped = try clipText(alloc, "привет мир", 6);
    defer alloc.free(clipped);
    try std.testing.expectEqualStrings("привет\n…[обрезано, всего 10 символов]", clipped);
}

test "formatAxTreeJson renders roles, names, and links cleanly" {
    const alloc = std.testing.allocator;
    const sample =
        \\{"nodes":[
        \\  {"nodeId":"1","ignored":false,"role":{"value":"RootWebArea"},"childIds":["2","3"]},
        \\  {"nodeId":"2","ignored":true,"role":{"value":"generic"},"childIds":["4"]},
        \\  {"nodeId":"3","ignored":false,"role":{"value":"button"},"name":{"value":"Sign in"},"childIds":[]},
        \\  {"nodeId":"4","ignored":false,"role":{"value":"link"},"name":{"value":"Home"},"properties":[{"name":"url","value":{"value":"https://example.com"}}],"childIds":["5"]},
        \\  {"nodeId":"5","ignored":false,"role":{"value":"StaticText"},"name":{"value":"Home"},"childIds":[]}
        \\]}
    ;
    const formatted = try formatAxTreeJson(alloc, sample);
    defer alloc.free(formatted);
    try std.testing.expectEqualStrings(
        "- link \"Home\" [href=https://example.com]\n- button \"Sign in\"\n",
        formatted,
    );
}

test "resolveKeySpec maps common keys and modifiers" {
    const enter = resolveKeySpec("Enter");
    try std.testing.expectEqualStrings("Enter", enter.key);
    try std.testing.expectEqual(@as(i32, 13), enter.vk);
    try std.testing.expectEqualStrings("\r", enter.text);

    const ctrl_a = resolveKeySpec("Control+a");
    try std.testing.expectEqualStrings("a", ctrl_a.key);
    try std.testing.expectEqual(@as(i32, 2), ctrl_a.modifiers);
    try std.testing.expectEqual(@as(i32, 'A'), ctrl_a.vk);
    try std.testing.expectEqualStrings("", ctrl_a.text);

    const space = resolveKeySpec("Space");
    try std.testing.expectEqualStrings(" ", space.key);
    try std.testing.expectEqualStrings("Space", space.code);
    try std.testing.expectEqual(@as(i32, 32), space.vk);
}

test "parseDataImageUrl decodes base64 PNG" {
    const alloc = std.testing.allocator;
    const data_url = "data:image/png;base64,iVBORw0KGgo=";
    const img = try parseDataImageUrl(alloc, data_url);
    defer alloc.free(img.bytes);
    defer alloc.free(img.mime);

    try std.testing.expectEqualStrings("image/png", img.mime);
    try std.testing.expectEqualSlices(u8, "\x89PNG\r\n\x1a\n", img.bytes);
}

test "resolveImageFormat detects MIME and magic bytes" {
    const png_magic = "\x89PNG\r\n\x1a\n1234";
    const fmt = resolveImageFormat("application/octet-stream", png_magic).?;
    try std.testing.expectEqualStrings("png", fmt.ext);
    try std.testing.expectEqualStrings("image/png", fmt.mime);

    const jpg_fmt = resolveImageFormat("image/jpeg", "").?;
    try std.testing.expectEqualStrings("jpg", jpg_fmt.ext);
}
