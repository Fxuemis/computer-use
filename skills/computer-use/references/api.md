# Computer Use MCP Tool Reference (v4.1.0)

All tools live on the `computer-use` MCP server (`python -u <plugin_dir>/server/computer_use_mcp.py`). The server, `bin/uia_helper.exe`, and `bin/capture_helper.exe` run in `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2`. JSON-RPC responses are compact (`separators=(",",":")`), carry MCP `annotations` (`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`), dispatch `tools/call` asynchronously, and honor `notifications/cancelled`.

## Common v4.1.0 Parameters & Contracts

- **`delivery_mode?: "background" | "auto" | "foreground"` (default `"background"`):**
  - `"background"`: Strict No-Foreground Contract. Never steals focus or moves the physical cursor. Uses UIA smart patterns (`smart_click`/`smart_type`/`smart_scroll`) and Win32 child `PostMessageW`/`EM_REPLACESEL`. Returns `code: "background_unavailable"` (`can_retry_foreground: true`) when unsupported, or `code: "target_elevated"` (`can_retry_foreground: false`) when UIPI blocks an elevated target.
  - `"auto"`: Tries background rungs first, then automatically escalates to foreground `SendInput` (recording `fallback_reason`).
  - `"foreground"`: Activates window and dispatches hardware `SendInput` (with `WindowFromPoint` occlusion verification).
- **`capture_backend?: "auto" | "print_window" | "wgc"` (default `"auto"`):**
  - `"auto"`: Tries `PrintWindow(PW_RENDERFULLCONTENT)` with full-image contrast filtering (`_is_valid_capture`), then pooled `Windows.Graphics.Capture` (`capture_helper.exe`, 5s `AwaitOp` timeout, up to 4 cached sessions / 15s TTL — cached frames set `screenshot.stale: true` and `screenshot.frame_cached: true`), falling back to foreground `ImageGrab` only if `delivery_mode != "background"`.
- **`element_token?: string`:** Stable hash token (`"e_xxxxxxxx"`) returned alongside `element_index` in `get_window_state(include_text=true)` and remembered across observation invalidations.
- **Hardened Execution & Safety Errors:**
  - `confirmation_required`: High-risk targets/actions (normalized with Unicode NFKC + zero-width stripping across English, Simplified/Traditional Chinese, Japanese, `AutomationId`, generic confirm buttons like `OK`/`确定`/`確定`/`続行` in high-risk windows/dialogs, unnamed icon buttons in high-risk contexts, `press_key` `Return`/`Space`/`Ctrl+Return`, `type_text(press_enter=true)`, and `drag`) require `confirmed: true` **and** the single-use `confirmation_token` (60s TTL, bound to window + action + target + label).
  - `password_field_blocked` / `blocked_by_policy` / `blocked_key` / `policy_error`: Password checks fail closed across UIA, Win32, `type_text`, and non-navigation `press_key` (only `Tab`/`Shift+Tab`/`Escape` escape navigation is allowed). `policy.json` is strictly additive-only (`override_defaults` / `require_confirmation_for_high_risk: false` ignored with warning) and fails closed with `code: "policy_error"` if malformed. `Win`/`Meta`/`Super`, `Ctrl+Alt+Delete`, `Ctrl+Esc`, and `Ctrl+Shift+Esc` are blocked.
  - `action_may_have_executed` / `uia_action_exception`: Mutating helper ops serialize under a cancellable global `_MUTATION_LOCK` (`RLock`), never auto-retry on timeout, and never fall back from UIA Rung 1 to Win32/foreground unless UIA returned an explicit unexecuted code (`no_uia_element`, `element_disabled`, `no_uia_click_pattern`, `no_uia_value_pattern`, `value_read_only`, `value_too_long`, `no_uia_scroll_pattern`, `unsupported_action`, `uia_circuit_open`). UIA pattern timeouts return `{ ok: true, async: true, outcome: "uncertain_async", requires_reobserve: true }`.
  - `target_elevated`: Enforced on both background Win32 `PostMessageW`/`SendMessageW` AND foreground `SendInput`.
  - **Untrusted content tags:** Screen-derived UIA (`tree`, `focused_element`, `document_text`, `selected_text`), OCR (`text_map`, `match.matched_text`), `window.title`, `title`/`previous_title`, and `confirmation_required.target_label` are wrapped at tool boundaries with random per-call nonce tags `<untrusted_ui_text_<hex8>>...</untrusted_ui_text_<hex8>>` (escaping closing tags case-insensitively).
- **Action telemetry:** Action results include `delivery_used` (`"background"` | `"foreground"`), `channel`, optional `resolved` (`{ name, control_type, rect, ancestor_depth, token }`), and optional `fallback_reason`.

## Discovery & Window Lifecycle

### `list_apps`
- **Arguments:** `{ include_installed?: boolean (default true) }`
- **Returns:** Open GUI apps grouped with their `windows` (including `framework`) plus pre-warmed Windows Start Menu apps (`Get-StartApps` `AppID`s).

### `list_windows`
- **Arguments:** `{}`
- **Returns:** Uncloaked visible windows (`id`, `app`, `process_name`, `pid`, `title`, `window_class`, `framework`, `bounds`, `dpi`, `scale_factor`, `is_minimized`, `is_foreground`, `blocked_for_input`).

### `get_window`
- **Arguments:** `{ window_id: integer }`
- **Returns:** Refreshed window metadata for `window_id`.

### `launch_app`
- **Arguments:** `{ app: string, args?: string[], background?: boolean (default false), wait_seconds?: number (default 2.5, max 8) }`
- **Notes:** Strictly allows verified Start Menu `AppUserModelID`s (without `args`) or executables allowlisted via `policy.json` (`allowed_launch_apps`, and `allowed_launch_arg_apps` when `args` are supplied), resolved via `os.path.realpath`. Blocks script extensions and interpreters (`python`, `node`, `powershell`, `cmd`, `wscript`, etc.).

### `activate_window`
- **Arguments:** `{ window_id: integer }`
- **Notes:** Restores if minimized (`SW_RESTORE`) and brings `window_id` to the foreground.

## Observation

### `get_window_state`
- **Arguments:** `{ window_id: integer, include_screenshot?: boolean (true), include_text?: boolean (false), include_ocr?: boolean (false), ocr_lang?: string, image_format?: "jpeg"|"png" ("jpeg"), annotate?: boolean (false), delivery_mode?: "background"|"auto"|"foreground" ("background"), capture_backend?: "auto"|"print_window"|"wgc" ("auto"), max_nodes?: integer (250), max_depth?: integer (14) }`
- **Returns:**
  - JSON text block with `{ window, screenshot, accessibility, ocr, capture_backend, perf_ms }`:
    - `screenshot`: `{ id, path, image_width, image_height, pixel_width, pixel_height, origin_x, origin_y, coordinate_space: "image_pixels", mime_type, annotated, fingerprint, capture_backend }`.
    - `accessibility`: `{ tree, focused_element, selected_elements, selected_text, document_text, truncated, element_count, mode }` (`tree`/`selected_text`/`document_text` wrapped in `<untrusted_ui_text>`, password values redacted, per-process circuit breaker degrades to OCR after 2 consecutive UIA failures).
    - `ocr`: `{ language, requested_language?, requested_lang_fallback?, elapsed_ms, line_count, truncated, text_map }` (inline `<untrusted_ui_text>` map via zero-disk multi-language WinRT OCR).
    - `perf_ms`: `{ capture, encode, ocr, uia, total }`.
  - If the window is minimized in `"background"`, keeps it minimized (`screenshot: null`, `ocr: null`, `capture_backend: "none_minimized"`) and returns the UIA tree + `minimized_background_notice`; in `"auto"`/`"foreground"` restores and captures normally.

## Input Actions (Invalidate Active Element Cache While Preserving Known `element_token`s)

All pointer/keyboard actions (`click`, `click_text`, `wait_for`, `press_key`, `type_text`, `scroll`, `drag`, `batch_actions`) accept `delivery_mode`, `capture_backend`, and optional post-action observation flags (`include_screenshot`, `include_text`, `include_ocr`, `image_format`, `annotate`, `after_wait_ms`).

### `click`
- **Arguments:** `{ window_id: integer, element_index?: integer, element_token?: string, screenshot_id?: string, x?: number, y?: number, text?: string, ocr_lang?: string, mouse_button?: "left"|"right"|"middle", click_count?: integer, strict?: boolean (false), confirmed?: boolean (false), confirmation_token?: string, delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Notes:** Resolves target via `element_index`, `element_token`, `(x, y)`, or `text`. In background mode, runs UIA `smart_click` (with tight ancestor bounds, `strict: true` direct-match enforcement, `resolved` metadata, and nonce-bound high-risk `confirmed` check) → Win32 `PostMessageW` (for confirmed-unexecuted UIA codes) → `background_unavailable`.

### `click_text`
- **Arguments:** `{ window_id: integer, text: string, exact?: boolean, match_index?: integer, region?: "left"|"right"|"top"|"bottom"|"center", offset_x?: integer, offset_y?: integer, ocr_lang?: string, timeout_seconds?: number (default 2.5), mouse_button?: "left"|"right"|"middle", click_count?: integer, strict?: boolean, confirmed?: boolean, confirmation_token?: string, delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Notes:** Searches cached UIA labels and shared-memory WinRT OCR (auto-retrying with `1.8x` / `2.0x`–`2.5x` upscaling and frame-diff skipping) and dispatches click through the background-first ladder.

### `wait_for`
- **Arguments:** `{ condition: "text"|"title_change"|"visual_change"|"new_window", window_id?: integer, text?: string, exact?: boolean, region?: string, click?: boolean, strict?: boolean, confirmed?: boolean, confirmation_token?: string, ocr_lang?: string, previous_title?: string, title_contains?: string, process_name?: string, baseline_fingerprint?: string, settle_ms?: integer (default 0), timeout_seconds?: number (default 8.0), delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Notes:** Polls asynchronously (interruptible via `notifications/cancelled` without blocking `ping`). Respects `delivery_mode`, `capture_backend`, and optional `click: true`.

### `press_key`
- **Arguments:** `{ window_id: integer, key: string, confirmed?: boolean, confirmation_token?: string, delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Examples:** `"Return"`, `"Tab"`, `"space"`, `"Escape"`, `"Control_L+a"`, `"Control_L+l, Return"`, `"Ctrl+Shift+period"`, `"KP_0"`, `"Alt+F4"`.
- **Notes:** In background mode, supports single non-modifier keys on Win32-safe controls and `Ctrl+A/C/X/V/Z` on Win32 Edit controls; other chords or Chromium/UWP targets return `background_unavailable`. Always rejects `Win`/`Meta`/`Super`, `Ctrl+Alt+Delete`, `Ctrl+Esc`, and `Ctrl+Shift+Esc`; checks focus password state (fail-closed) and high-risk `Return`/`Space`/`Ctrl+Return` confirmation.

### `type_text`
- **Arguments:** `{ window_id: integer, text: string, element_index?: integer, element_token?: string, screenshot_id?: string, x?: number, y?: number, clear_first?: boolean, press_enter?: boolean, confirmed?: boolean, confirmation_token?: string, delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Notes:** In background mode, tries UIA `ValuePattern` (`smart_type`) then Win32 `EM_REPLACESEL`/`WM_CHAR`. Foreground fallback uses `KEYEVENTF_UNICODE` without overriding confirmation gates, failing closed on password fields and gating `press_enter` / non-edit focus clicks.

### `scroll`
- **Arguments:** `{ window_id: integer, scroll_x: integer, scroll_y: integer, element_index?: integer, element_token?: string, screenshot_id?: string, x?: number, y?: number, delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Notes:** Negative `scroll_y` scrolls up; positive scrolls down. In background mode, tries UIA `ScrollPattern` (`smart_scroll`) then Win32 `WM_MOUSEWHEEL`/`WM_MOUSEHWHEEL`.

### `drag`
- **Arguments:** `{ window_id: integer, from_x: number, from_y: number, to_x: number, to_y: number, duration_ms?: integer (default 64), screenshot_id?: string, confirmed?: boolean, confirmation_token?: string, delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Notes:** Checks start/end targets for high-risk confirmation gates. In background mode, uses Win32 `WM_LBUTTONDOWN` → `WM_MOUSEMOVE` → `WM_LBUTTONUP` on pure Win32 controls (WPF/UWP/Chromium return `background_unavailable`).

### `set_value`
- **Arguments:** `{ window_id: integer, value: string, element_index?: integer, element_token?: string }`
- **Notes:** Calls UIA `ValuePattern.SetValue` via `element_index` or `element_token` in background.

### `perform_secondary_action`
- **Arguments:** `{ window_id: integer, action: string, element_index?: integer, element_token?: string, value?: string, confirmed?: boolean (false), confirmation_token?: string }`
- **Supported actions:** `Invoke`, `Toggle`, `Expand`, `Collapse`, `Select`, `Scroll Up`, `Scroll Down`, `Scroll Left`, `Scroll Right`, `Set Range Value` (pass `value`), `Raise`, `Focus`.

### `batch_actions`
- **Arguments:** `{ window_id: integer, actions: Array<{ type: "click"|"click_text"|"type_text"|"press_key"|"scroll"|"drag"|"set_value"|"secondary_action"|"activate"|"wait"|"wait_for_text"|"wait_for_title_change"|"wait_for_change"|"switch_to_new_window", ... }>, stop_on_error?: boolean (true), ocr_lang?: string, delivery_mode?, capture_backend?, include_screenshot?, include_text?, include_ocr?, image_format?, annotate?, after_wait_ms? }`
- **Notes:** Executes up to 20 sequential actions under `_MUTATION_LOCK`, re-validating `window_id` per step. Halts immediately on `stop_on_error: true`, `uncertain_async` (`async_action_uncertain`), `RequestCancelledError` (`code: "cancelled"`), or `BATCH_HARD_STOP_CODES` (`blocked_by_policy`, `blocked_key`, `password_field_blocked`, `confirmation_required`, `target_elevated`, `policy_error`, `action_may_have_executed`, `uia_action_exception`, `helper_timeout`) while preserving completed results.

## Diagnostics

### `doctor`
- **Arguments:** `{}`
- **Returns:** Non-destructive health snapshot (`server_version`, `desktop`, `desktop_is_default`, `elevated`, `python`, `dependencies`, active `policy.json` summary, live `uia`/`ocr` + `ocr_languages`/`capture` WGC pings, and `uia_circuit_breaker` states).
