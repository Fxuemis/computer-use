# Computer Use MCP Server for Windows

[![CI](https://github.com/Fxuemis/computer-use/actions/workflows/ci.yml/badge.svg)](https://github.com/Fxuemis/computer-use/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/release-v0.4.1--beta.1-orange.svg)](https://github.com/Fxuemis/computer-use/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D6.svg)](#requirements)

> **Status:** Pre-release (`v0.4.1-beta.1`, MCP server `4.1.0`). Audited security & IPC hardening, modular `server/cu/` package layout, and self-contained Win32/UIA test suite (24 tests). See [`THREAT_MODEL.md`](THREAT_MODEL.md).

A **background-first** Windows desktop and UWP MCP server built for AI agents. Unlike screenshot + foreground `SendInput` wrappers that hijack your mouse and keyboard, `computer-use` operates target windows **behind your active desktop** via UI Automation, Win32 child messaging, `PrintWindow` / pooled `Windows.Graphics.Capture`, and zero-disk shared-memory WinRT OCR—failing loudly with structured `background_unavailable` whenever a surface genuinely requires foreground focus.

![Background occluded Win32 execution demo](assets/demo.gif)

---

## Quick Start (5 Minutes)

### 1. Build & Verify Locally
Requirements: **Windows 10 (1903+) / 11 (x64)**, **Python 3.10+**, and built-in **`.NET Framework 4.x`** (no Visual Studio or .NET SDK install needed).

```powershell
git clone https://github.com/Fxuemis/computer-use.git
cd computer-use

pip install -r requirements.txt
powershell -ExecutionPolicy Bypass -File .\build.ps1
python -m unittest discover -s tests -v
```

### 2. Connect Your MCP Client
`computer-use` is a standard **stdio JSON-RPC MCP server** (protocols `2024-11-05`, `2025-03-26`, `2025-06-18`) and works with Claude Desktop, Cursor, VS Code, Antigravity, or any MCP client supporting custom local stdio servers. Copy [`mcp_config.example.json`](mcp_config.example.json) to `mcp_config.json` (git-ignored) and set your Python path and clone location:

```json
{
  "mcpServers": {
    "computer-use": {
      "command": "<PATH_TO_PYTHON>",
      "args": ["-u", "<PATH_TO_PLUGIN>/server/computer_use_mcp.py"],
      "env": { "PYTHONIOENCODING": "utf-8" }
    }
  }
}
```

### 3. Minimal Agent Flow
```jsonc
// 1. Discover open windows (gets HWND id + UI framework)
list_windows()

// 2. Click a visible button or type without stealing foreground focus or cursor
click_text({ "window_id": 123456, "text": "Run Task" })
type_text({ "window_id": 123456, "text": "Hello", "element_token": "e_4a661472" })
```

---

## Framework Background Support Matrix

All tools default to **`delivery_mode="background"`**. Rather than silently stealing focus or dropping input, unsupported operations return `code: "background_unavailable"` (`framework`, `child_class`, `can_retry_foreground: true`) so the agent can decide whether to escalate to `"auto"` or `"foreground"`.

| App Framework | Examples | Capture & OCR (Background) | Click (`click` / `click_text`) | Text Input (`type_text` / `set_value`) | Wheel Scroll (`scroll`) | Drag & Multi-Mod Hotkeys |
| --- | --- | --- | --- | --- | --- | --- |
| **Win32 (Classic)** | Notepad, Explorer dialogs, Legacy tools | Yes (`PrintWindow` -> `WGC`) | **Yes** (`UIA` -> `PostMessageW`) | **Yes** (`UIA` -> `EM_REPLACESEL`) | **Yes** (`UIA` -> `WM_MOUSEWHEEL`) | **Yes** (`PostMessageW` / `EM_*` / `WM_*` shortcuts) |
| **UWP / WinUI 3** | Settings, Calculator, Photos, WinUI apps | Yes (`PrintWindow` -> `WGC`) | **Yes** (when UIA exposes Invoke/Toggle/Select) | **Yes** (when UIA exposes `ValuePattern`; `press_enter` falls back) | **Yes** (UIA `ScrollPattern`) | `background_unavailable` (escalate to `foreground`/`auto`) |
| **WPF** | Desktop .NET apps, VS utilities | Yes (`PrintWindow` -> `WGC`) | **Yes** (when UIA exposes Invoke/Toggle/Select) | **Yes** (UIA `ValuePattern` / `WM_CHAR`) | **Yes** (UIA `ScrollPattern` / wheel) | Partial (`drag` requires `foreground`/`auto`) |
| **Qt** | Qt desktop tools | Yes (`PrintWindow` -> `WGC`) | **Yes** (UIA / child `PostMessageW`) | **Yes** (UIA / `WM_CHAR`) | **Yes** | Single keys background; `drag` / chords often need `foreground` |
| **Chromium / Electron** | Chrome, Edge, VS Code, Discord, Slack | **Yes** (`WGC` / `PrintWindow` + WinRT OCR) | UIA controls **Yes**; raw `(x, y)` **returns `background_unavailable`** | UIA `ValuePattern` controls **Yes**; canvas/custom inputs **require `foreground`** | UIA scrollables **Yes**; raw canvas **returns `background_unavailable`** | `background_unavailable` (`Chrome_RenderWidgetHostHWND` drops background `PostMessageW`) |

> **Practical note on Chromium / Electron:** Observation (`get_window_state`, `WGC` capture, `ocr_lang` OCR) works in the background without stealing focus. For accessible buttons/inputs (`UIA`), background actions work; for web DOM, canvas UIs, or hotkeys inside Chrome/Edge/Electron, Chrome's render widget intentionally ignores synthetic `PostMessageW`, so either escalate that call with `delivery_mode="auto"` / `"foreground"` or pair `computer-use` with a dedicated browser/CDP MCP for web pages.

---

## Key Capabilities & Security Architecture

- **3-Rung Action Delivery Ladder:**
  1. **UIA Smart Patterns (`uia_helper.exe`):** Cached `CacheRequest` trees with durable `@e_xxxxxxxx` `element_token`s, smart ancestor climbing (`strict` mode & `resolved` metadata), timeout-guarded invocation (`1.5s–2.0s`), and per-process UIA circuit breakers.
  2. **Win32 Child Routing ([`server/cu/input_delivery.py`](server/cu/input_delivery.py)):** Occluded-safe child HWND dispatch blocking unsafe Chromium/UWP sinks.
  3. **Verified Hardware `SendInput` (`"auto"` / `"foreground"`):** UIPI elevation check (`target_elevated`), `WindowFromPoint` occlusion verification, and foreground ownership check (`_ensure_foreground_belongs_to_target`) before keystrokes.
- **Hybrid Non-Intrusive Observation:** `PrintWindow(PW_RENDERFULLCONTENT)` with DWM extended-frame shadow cropping -> pooled `Windows.Graphics.Capture` (`WGC`, marking cached frames `stale: true`) -> Set-of-Mark (`annotate=true`) -> zero-disk shared-memory WinRT OCR (`ocr_helper.exe`, multi-language `ocr_lang`) -> excluded-from-capture cyan Agent Cursor (`WDA_EXCLUDEFROMCAPTURE`).
- **Code-Enforced Safety & IPC Hardening:**
  - Deadlock-free `StdioJsonWorker`, global cancellable `_MUTATION_LOCK`, and non-retry semantics on mutating timeouts/exceptions (`action_may_have_executed`, `async_action_uncertain`).
  - Fail-closed password field blocking across UIA (`IsPassword` + ancestor + `GW_OWNER` owned-popup + global focus checks), Win32 `ES_PASSWORD`, and Rung 2 `WM_CHAR`.
  - Single-use 60s bound `confirmation_token` gates (EN/SC/TC/JA + NFKC/zero-width normalization + `AutomationId` + dialog context) and per-call random-nonce `<untrusted_ui_text_<hex8>>` wrapping. **Important:** `confirmation_token` is a structural double-check against accidental or injected retries, **not** a cryptographic human-approval boundary—keep your MCP host's human approval enabled for mutating tools (native MCP Elicitation is on the roadmap). See [`THREAT_MODEL.md`](THREAT_MODEL.md).

---

## Architecture & Audit Map

[`server/computer_use_mcp.py`](server/computer_use_mcp.py) is a thin backward-compatible stdio entrypoint/facade delegating to focused modules under [`server/cu/`](server/cu):

| Module / Source | Responsibility |
| --- | --- |
| [`server/cu/security.py`](server/cu/security.py) | **Primary Security Boundary:** Fail-closed `policy.json` loader, password guards, confirmation nonces, elevation checks, and random-nonce `<untrusted_ui_text>` wrapping |
| [`server/cu/win32_api.py`](server/cu/win32_api.py) & [`server/cu/windows.py`](server/cu/windows.py) | Private `ctypes.WinDLL` 64-bit Win32 signatures, DPI init, desktop/process/elevation inspection, framework detection |
| [`server/cu/state.py`](server/cu/state.py), [`server/cu/ipc.py`](server/cu/ipc.py), [`server/cu/errors.py`](server/cu/errors.py) | Cancellation context, cancellable `_MUTATION_LOCK`, UIA circuit breakers, deadlock-free `StdioJsonWorker`, shared-memory buffers, structured errors |
| [`server/cu/capture.py`](server/cu/capture.py) & [`server/cu/overlay.py`](server/cu/overlay.py) | `PrintWindow` / pooled `WGC` capture, SoM annotation, WinRT OCR matching, excluded-from-capture Agent Cursor overlay |
| [`server/cu/input_delivery.py`](server/cu/input_delivery.py) | Rung 2 Win32 child `PostMessageW` routing and Rung 3 verified foreground `SendInput` |
| [`server/cu/tools_*.py`](server/cu), [`server/cu/schemas.py`](server/cu/schemas.py), [`server/cu/rpc.py`](server/cu/rpc.py) | 17 MCP tools (`discovery`, `pointer`, `text`, `batch`), JSON schemas/annotations, async JSON-RPC dispatch loop |
| `server/*.cs` (`uia_helper`, `ocr_helper`, `capture_helper`) | Self-contained .NET Framework 4.x helpers compiled cleanly from source via `build.ps1` |

---

## Policy Customization (`policy.json`)

[`policy.json`](policy.json) is **intentionally additive-only and fail-closed** (overrides via `COMPUTER_USE_POLICY_PATH`):

- **Why built-in terminal / IDE / password-manager blocks cannot be weakened via `policy.json`:** Allowing a JSON config file to set `override_defaults: true` or `require_confirmation_for_high_risk: false` would let prompt-injected text or a workspace edit unlock `cmd.exe`, `powershell.exe`, password managers, or UAC prompts. Shell/CLI work should go through dedicated shell/file tools rather than GUI-automating a terminal window.
- **What you configure in `policy.json`:** Explicitly allowlist apps that `launch_app` may start (and pass `args` to), and append domain-specific blocked processes, protected titles, or high-risk keywords:

```json
{
  "require_confirmation_for_high_risk": true,
  "blocked_process_names": ["custom_vault.exe"],
  "blocked_title_substrings": ["production database"],
  "high_risk_keywords": ["deploy", "drop table"],
  "allowed_launch_apps": ["notepad.exe", "C:\\Program Files\\MyApp\\MyApp.exe"],
  "allowed_launch_arg_apps": []
}
```

If you are developing inside an **isolated sandbox/VM** and deliberately want to loosen built-in defaults, edit `BLOCKED_PROCESS_NAMES` directly in [`server/cu/security.py`](server/cu/security.py) (keep `policy.json` read-only in production).

---

## Windows Defender / Source-Build Transparency

- **No precompiled `.exe` binaries in Git:** `bin/*.exe` is git-ignored (`build.ps1` compiles [`server/uia_helper.cs`](server/uia_helper.cs), [`server/ocr_helper.cs`](server/ocr_helper.cs), and [`server/capture_helper.cs`](server/capture_helper.cs) cleanly from readable C# source using Windows' inbox `csc.exe`).
- **Heuristic AV notices:** Because desktop automation uses cross-window `PostMessageW`, Win32/WGC screen capture, and `WDA_EXCLUDEFROMCAPTURE` (used strictly so the cyan Agent Cursor indicator does not pollute OCR/screenshots), some endpoint scanners may flag freshly compiled unsigned local binaries. You can inspect the C# sources before compiling, add your clone's `bin\` folder as a local exclusion, or set `COMPUTER_USE_AGENT_CURSOR=0` to disable the cursor overlay.

---

## Tool Overview (17 MCP Tools)

| Category | Tools | Summary |
| --- | --- | --- |
| Discovery & Apps | `list_apps`, `list_windows`, `get_window`, `launch_app`, `activate_window` | Enumerate windows/frameworks; launch Start Menu `AppID`s or allowlisted `.exe`s |
| Observation | `get_window_state`, `wait_for` | Capture screenshot (`PrintWindow`/`WGC`), SoM annotations, UIA tree (`@e_xxxxxxxx`), WinRT OCR (`ocr_lang`), frame-diff / title / new-window waits |
| Background-First Input | `click`, `click_text`, `type_text`, `press_key`, `scroll`, `drag` | UIA -> Win32 child messaging -> structured `background_unavailable` (or `"auto"` / `"foreground"`) |
| UIA & Batching | `set_value`, `perform_secondary_action`, `batch_actions` | Pattern actions & up to 20-step batches with `switch_to_new_window`, `stop_on_error`, `async_action_uncertain`, and cancellation |
| Diagnostics | `doctor` | Inspects active desktop (`Default` vs `exebox-*`), elevation, helper binaries, OCR language packs, `policy.json` validity, and UIA circuit breakers |

Full schemas and confirmation rules: [`skills/computer-use/references/api.md`](skills/computer-use/references/api.md) and [`skills/computer-use/references/confirmations.md`](skills/computer-use/references/confirmations.md).

---

## Testing & Verification

```powershell
python -m unittest discover -s tests -v
```

[`tests/test_computer_use.py`](tests/test_computer_use.py) spawns real out-of-process target, topmost-occluder, and anchor Win32 windows and verifies 24 scenarios: invariant foreground/cursor/z-order during occluded background actions, non-blocking modal invocations, sleeping-helper timeout & silent-hang `_terminate` without deadlock, batch hard-stops/cancellation, additive/fail-closed `policy.json`, UIPI elevation checks, `GW_OWNER` popups, multi-language OCR, minimized window respect, nonce `<untrusted_ui_text>` wrapping, and modular package integrity.

GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) compiles all three C# helpers from source (`.\build.ps1`) and runs the full 24-test suite on `windows-latest` on every push and pull request.

---

## Troubleshooting

- **`desktop` reports `exebox-...` or empty windows list:** Your MCP host sandboxed the server onto an isolated desktop away from `WinSta0\Default`. Configure the host to run `computer-use` on the interactive desktop (verify via `doctor()`).
- **`code: "target_elevated"`:** Target window runs as Administrator; Windows UIPI blocks `PostMessageW`/`SendInput` from a non-elevated process (`can_retry_foreground: false`).
- **Blank `PrintWindow` capture on GPU apps:** Pass `capture_backend: "wgc"` on `get_window_state`.

---

## Roadmap (`0.x` Pre-Release)

- Optional MSAA/`IAccessible` fallback for legacy controls where cached UIA hangs.
- Native MCP Elicitation integration alongside single-use `confirmation_token` nonces.
- Optional interactive-session daemon / named-pipe bridge for hosts running the MCP client inside Session 0.

---

## License

[MIT](LICENSE) © 2026 fxue
