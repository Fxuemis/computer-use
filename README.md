# Computer Use MCP Server for Windows

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Status:** Initial public pre-release (`v0.4.1-beta.1`, MCP server version `4.1.0`). Expect schema refinements prior to `v1.0.0`. See [`THREAT_MODEL.md`](THREAT_MODEL.md) for security guarantees and boundaries.

Hardened **background-first** Windows desktop & UWP MCP server that operates target applications without stealing focus or hijacking the user's mouse cursor, combining cached UI Automation (`uia_helper.exe`), pooled `Windows.Graphics.Capture` + DPI-aware `PrintWindow` (`capture_helper.exe`), zero-disk shared-memory WinRT OCR (`ocr_helper.exe`), Win32 child routing with UIPI elevation detection, and code-enforced security gates.

---

## Why This Exists (Key Differentiators)

- **No-Foreground Contract (`delivery_mode="background"` default):** All input and observation tools default to background execution and never call `SetForegroundWindow` or move the physical cursor silently. When a control truly requires foreground focus (such as Chromium coordinate clicks, UWP hotkeys, or WPF drags), actions fail explicitly with structured `background_unavailable` (`framework`, `child_class`, `can_retry_foreground`) so agents recover deliberately instead of blind retries or surprise focus theft.
- **3-Rung Action & Observation Pipeline:**
  1. **Rung 1 — Cached & Occluded-Safe UIA (`uia_helper.exe`):** `CacheRequest` inspection with durable `e_xxxxxxxx` `element_token`s, smart ancestor climbing (with `strict` mode & `resolved` metadata), timeout-guarded pattern invocation (`Invoke`/`Toggle`/`Select`/`ExpandCollapse`/`Value`/`Scroll`), and per-process UIA circuit breakers.
  2. **Rung 2 — Win32 Child Routing (`computer_use_mcp.py`):** Routes clicks, `EM_REPLACESEL`/`WM_CHAR` text edits, wheel scrolls, drags, and safe keys straight to Win32 child HWNDs behind occluding windows while blocking unsafe classes (Chromium/UWP input sinks).
  3. **Rung 3 — Verified Hardware `SendInput`:** Explicit opt-in (`"auto"` / `"foreground"`) with UIPI elevation checks (`target_elevated`), `WindowFromPoint` occlusion verification, and foreground-focus ownership checks (`_ensure_foreground_belongs_to_target`) before sending keystrokes.
- **Hybrid Non-Intrusive Capture + Zero-Disk WinRT OCR:** `PrintWindow(PW_RENDERFULLCONTENT)` with DWM extended-frame shadow cropping -> pooled `Windows.Graphics.Capture` (`WGC`, propagating `stale: true` on cached frames) -> Set-of-Mark (`annotate=true`) -> shared-memory `Windows.Media.Ocr` (`ocr_lang` multi-language support) -> excluded-from-capture cyan Agent Cursor overlay (`WDA_EXCLUDEFROMCAPTURE`).
- **Hardened Security & IPC Gates:**
  - Deadlock-free `StdioJsonWorker` (`kill -> wait -> reader.join -> async stream cleanup`), cancellable mutation lock (`_MUTATION_LOCK`), and non-retry semantics on mutating timeouts/exceptions (`action_may_have_executed`, `async_action_uncertain`).
  - Strictly additive, fail-closed [`policy.json`](policy.json) blocking terminals, host IDEs, LockApp/UAC/Security panes (including minimized `ApplicationFrameHost.exe` Settings), password managers, `Win`/`Meta`/`Ctrl+Alt+Delete`/`Ctrl+Esc`, and unallowlisted executables in `launch_app`.
  - Fail-closed password field guards across UIA (`IsPassword` + ancestor/owned-popup/global focus checks), Win32 `ES_PASSWORD`, and Rung 2 `WM_CHAR`.
  - Single-use 60s bound `confirmation_token` gates (EN/SC/TC/JA + NFKC/zero-width normalization + `AutomationId` + dialog context) and per-call random-nonce `<untrusted_ui_text_<hex8>>` wrapping.

---

## Requirements

- **OS:** Windows 10 (1903+) or Windows 11 (x64)
- **Python:** 3.10+ (`Pillow>=10.0.0`, `pywin32>=306`, `psutil>=5.9.0`)
- **.NET:** Built-in Windows `.NET Framework 4.x` x64 (`csc.exe` + Windows WinMetadata `.winmd`) — **no Visual Studio or .NET SDK installation required**

---

## Quick Start

```powershell
git clone https://github.com/Fxuemis/computer-use.git
cd computer-use

pip install -r requirements.txt
powershell -ExecutionPolicy Bypass -File .\build.ps1

# Run full out-of-process Win32/UIA/OCR/WGC test suite (23 tests)
python -m unittest discover -s tests -v
```

`build.ps1` compiles [`uia_helper.cs`](server/uia_helper.cs), [`ocr_helper.cs`](server/ocr_helper.cs), and [`capture_helper.cs`](server/capture_helper.cs) into `bin\*.exe` in a few seconds.

---

## MCP Client Configuration

Copy [`mcp_config.example.json`](mcp_config.example.json) to `mcp_config.json` (git-ignored) and set your Python interpreter and repository path:

```json
{
  "mcpServers": {
    "computer-use": {
      "command": "<PATH_TO_PYTHON>",
      "args": ["-u", "<PATH_TO_PLUGIN>/server/computer_use_mcp.py"],
      "env": {
        "PYTHONIOENCODING": "utf-8"
      }
    }
  }
}
```

You can also point any stdio MCP client (Antigravity, Claude Desktop, Cursor, etc.) at `python -u server/computer_use_mcp.py`, and optionally set `COMPUTER_USE_POLICY_PATH` to a read-only [`policy.json`](policy.json) and `COMPUTER_USE_AGENT_CURSOR=0` to disable the visual overlay.

---

## Tool Overview (17 MCP Tools)

| Category | Tools | Notes |
| --- | --- | --- |
| Discovery | `list_apps`, `list_windows`, `get_window`, `launch_app`, `activate_window` | Start Menu `AppID` / allowlisted `.exe` launching |
| Observation | `get_window_state`, `wait_for` | Screenshot (JPEG/PNG/SoM), UIA tree (`@e_xxxxxxxx`), WinRT OCR (`ocr_lang`), frame-diff / title / new-window polling |
| Background-First Actions | `click`, `click_text`, `type_text`, `press_key`, `scroll`, `drag` | UIA -> Win32 `PostMessageW` -> explicit `background_unavailable` (or `"auto"`/`"foreground"` `SendInput`) |
| UIA & Batching | `set_value`, `perform_secondary_action`, `batch_actions` | Up to 20 steps with `switch_to_new_window`, `stop_on_error`, `async_action_uncertain`, and cancellation support |
| Diagnostics | `doctor` | Reports desktop session (`Default` vs `exebox-*`), elevation, UIA/OCR/WGC helper status, OCR languages, `policy.json` validity, and UIA circuit breakers |

See [`skills/computer-use/references/api.md`](skills/computer-use/references/api.md) and [`skills/computer-use/references/confirmations.md`](skills/computer-use/references/confirmations.md) for full parameter schemas and confirmation rules.

---

## Testing & Verification

The self-contained harness in [`tests/test_computer_use.py`](tests/test_computer_use.py) launches real Win32 target, occluder, and anchor windows and asserts:
- Zero focus theft, zero cursor movement, and unchanged z-order under background operations behind full visual occlusion.
- Helper timeout non-retry, silent-hang termination without reader deadlock, batch hard-stops/cancellation, additive/fail-closed policy enforcement, password fail-closed gates, UIPI checks, `GW_OWNER` popups, and nonce `<untrusted_ui_text>` wrapping.

CI runs the full build and 23-test suite on every push/PR via [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

---

## Troubleshooting

- **`desktop` shows `exebox-...` or windows list is empty:** Your MCP host launched the server in an isolated desktop / Session 0 sandbox separate from `WinSta0\Default`. Run the MCP server inside the interactive user desktop session (diagnose with `doctor()`).
- **`code: "target_elevated"`:** Target process runs as Administrator; Windows UIPI blocks `PostMessageW`/`SendInput` from a non-elevated server (`can_retry_foreground: false`).
- **Blank screenshot under `PrintWindow`:** Retry `get_window_state` with `capture_backend="wgc"` (for GPU/DirectComposition surfaces).

---

## Roadmap (`0.x` Pre-Release)

- Modularize `computer_use_mcp.py` into focused submodules post-stabilization.
- Optional MSAA/IAccessible fallback for legacy UIs where cached UIA hangs.
- Native MCP Elicitation support for host-enforced human confirmation alongside single-use nonces.
- Optional interactive-session daemon / named-pipe bridge for hosts running the MCP client inside Session 0.

---

## License

[MIT](LICENSE) © 2026 fxue
