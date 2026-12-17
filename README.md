# zbrowser

A lean, zero-dependency headless Chrome CDP broker written in pure Zig (`0.16.0`).

`zbrowser` replaces heavy Node.js + Playwright broker daemons (~132 MB idle RSS) with a single static native binary (~4 MB idle RSS) that speaks Chrome DevTools Protocol directly over WebSockets, enforces an SSRF / private-network + read-only social firewall at the network layer, and exposes a simple JSON file-queue IPC protocol for sandboxed agents and bots.

## Why zbrowser?

- **Minimal footprint:** ~4 MB idle memory with no Node.js or Playwright runtime overhead; Chrome is launched on demand and stopped automatically after an idle timeout.
- **Direct CDP over WebSockets:** Native RFC 6455 WebSocket client and CDP multiplexer supporting 17 browser actions (`open`, `goto`, `text`, `snapshot`, `click`, `fill`, `press`, `scroll`, `wait`, `screenshot`, `eval`, `tabs`, `close`, `closeall`, `downloads`, `upload`, `saveimg`).
- **Defense-in-depth security model:**
  - **SSRF & private-network guard:** Blocks `localhost`, `.local`, `.internal`, `.lan`, IPv4/IPv6 loopback, RFC 1918 private ranges, CGNAT, link-local, multicast, and DNS rebinding both on action inputs and on every browser request via CDP Fetch interception.
  - **Read-only social firewall:** Optionally aborts mutating write/POST/GraphQL requests on X/Twitter and Reddit while preserving read-only browsing with authenticated cookies.
  - **Symlink-safe file queue & uploads:** Validates request directories with `lstat` + `realpath` and restricts file uploads/references strictly to configured root directories.
- **Async worker pool:** Built-in thread pool for out-of-sandbox analysis (`codex`) and image generation (`imagegen`) jobs with bounded queues, concurrency caps, and hard timeouts.
- **Cross-compiles cleanly:** Single static binary for Linux (`x86_64`/`aarch64` musl) and macOS.

## Building

Requires **Zig 0.16.0**.

```bash
# Native debug build
zig build

# Native release build
zig build -Doptimize=ReleaseSafe

# Cross-compile static Linux aarch64 binary
zig build -Dtarget=aarch64-linux-musl -Doptimize=ReleaseSafe

# Cross-compile static Linux x86_64 binary
zig build -Dtarget=x86_64-linux-musl -Doptimize=ReleaseSafe

# Run unit tests
zig build test
```

The compiled binary is installed to `zig-out/bin/zbrowser`.

## Configuration

Configuration is loaded with the following precedence:

1. Built-in defaults (`src/types.zig`)
2. Optional TOML config file (`--config /path/to/config.toml` or `ZBROWSER_CONFIG`)
3. Environment variables (`ZBROWSER_*`, `BROKER_PERSIST`)
4. CLI flags (`--req-dir`, `--out-dir`, `--profile-dir`, `--cdp-port`, `--chrome-bin`, `--persist` / `--no-persist`, etc.)

See [`config.example.toml`](./config.example.toml) for all available options.

```bash
./zig-out/bin/zbrowser --config /etc/zbrowser/config.toml
```

## File-Queue Protocol

Sandboxed callers without network access communicate with `zbrowser` through two directories:

- **Requests:** Write a JSON file atomically (`<req_dir>/.<id>.tmp` -> `<req_dir>/<id>.json`), where `<id>` matches `^[A-Za-z0-9_-]{1,64}$` and size is `<= req_max` (default 64 KiB).
- **Responses:** `zbrowser` deletes the request file, executes the action, and writes `<out_dir>/res/<id>.json` atomically via `.tmp` + rename.

### Request / Response Examples

Open a URL in a new tab:

```json
{"action": "open", "url": "https://example.com"}
```

Response:

```json
{"ok": true, "tab": 1, "url": "https://example.com/", "title": "Example Domain", "text": "Example Domain..."}
```

Accessibility snapshot for clicking/filling:

```json
{"action": "snapshot", "tab": "1"}
```

```json
{"ok": true, "tab": 1, "url": "https://example.com/", "snapshot": "- heading \"Example Domain\" [level=1]\n- link \"More information...\" [href=https://www.iana.org/domains/example]\n"}
```

### Supported Actions

| Action | Parameters | Description |
| --- | --- | --- |
| `open` | `url` | Open URL in a new tab (evicts oldest tab if `max_tabs` reached) |
| `goto` | `tab`, `url` | Navigate existing tab to URL |
| `text` | `tab` | Extract visible page text (`document.body.innerText`, clipped to `text_max`) |
| `snapshot` | `tab` | Accessibility tree snapshot via `Accessibility.getFullAXTree` |
| `click` | `tab`, `selector` or `text` | Scroll element into view and click via CDP mouse events; re-checks destination URL |
| `fill` | `tab`, `selector`, `value` | Focus input/textarea/contenteditable and dispatch `input` + `change` events |
| `press` | `tab`, `key` | Dispatch key press (`Enter`, `Escape`, `Tab`, `Control+a`, single chars, etc.) |
| `scroll` | `tab`, `dy?` | Mouse wheel scroll (default `dy = 800`) |
| `wait` | `tab`, `ms?` | Wait up to 15,000 ms and return updated page summary |
| `screenshot` | `tab`, `full?` | Capture viewport or full-page PNG into `<out_dir>/shots/` |
| `eval` | `tab`, `js` | Evaluate JS expression or function in the page context (`awaitPromise: true`) |
| `tabs` | — | List open tabs (`tab`, `url`, `title`) |
| `close` | `tab` | Close one tab |
| `closeall` | — | Close all open tabs |
| `downloads` | — | List files in `<out_dir>/downloads/` |
| `upload` | `tab`, `selector?`, `files` | Attach up to 10 verified image files (`<= 20 MiB`) to `<input type="file">` |
| `saveimg` | `tab`, `selector?`, `index?` | Download image (`data:`, `blob:`, or `http(s):`) into `<out_dir>/shots/` |
| `codex` | `prompt`, `files?` | Queue an asynchronous worker job (up to `codex_max` concurrent) |
| `imagegen` | `prompt`, `refs?` | Run a single-slot asynchronous image generation/edit job |

On errors, all actions return:

```json
{"ok": false, "error": "..."}
```

## Security Model

1. **No arbitrary host code execution:** `eval` runs strictly inside the Chrome renderer process via CDP `Runtime.evaluate`.
2. **Request directory integrity:** Every poll tick verifies via `lstat` + `realpath` that `req_dir` (and optional `req_parent_dir`) are real directories and have not been replaced with symlinks.
3. **SSRF protection:** Both explicit URLs (`open`, `goto`, `saveimg`, post-`click` URL) and in-page subresources/redirects are checked against private IP ranges and blocked hostnames.
4. **Optional OS sandboxing:** Configure `chrome_wrapper` (and optionally `chrome_wrapper_user`) to launch Chrome inside a dedicated sandbox profile or unprivileged service account.
5. **Automatic hygiene:** Idle tabs, browser processes, cached profile artifacts, and expired response/screenshot/download files are reaped automatically on a 20-second housekeeping cycle.

## License

MIT — see [`LICENSE`](./LICENSE).
