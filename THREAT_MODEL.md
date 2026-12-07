# Threat Model — `computer-use` MCP Server

This document states what security and safety boundaries `computer-use` enforces in code, what it explicitly does **not** guarantee, and how operators should deploy it safely.

---

## 1. Assets & Adversary Model

`computer-use` gives an AI agent programmatic observation and input control over Windows desktop/UWP applications on the current user session. The primary risks are:

1. **Indirect prompt injection via screen content:** Malicious or untrusted text inside window titles, web pages, emails, dialogs, UIA properties, or OCR output attempting to hijack the agent into performing unintended actions.
2. **Unintended destructive or high-impact GUI actions:** Clicking `Delete`, `Send`, `Pay`, `Uninstall`, submitting forms with `Enter`/`Space`, or repeating mutating actions when UIA patterns fail or hang.
3. **Focus/cursor hijacking:** Delivering keystrokes or clicks into the wrong foreground window (e.g., user's terminal or password manager) because focus changed or could not be acquired.
4. **Credential/password exposure & privilege escalation:** Reading values from password fields, typing/pasting into password boxes, or interacting with elevated (Administrator), UAC, lock-screen, or terminal/host-IDE windows.

---

## 2. Code-Enforced Controls

### 2.1 No-Foreground Contract & Foreground Target Verification
- All input and observation tools default to `delivery_mode="background"`, which operates via UIA patterns (`uia_helper.exe`) and Win32 child `PostMessageW` / `EM_REPLACESEL` without calling `SetForegroundWindow` or moving the physical mouse cursor.
- Unsupported surfaces fail explicitly with structured `background_unavailable` (`framework`, `child_class`, `can_retry_foreground`) rather than silently dropping input or hijacking focus.
- Before hardware `SendInput` in `foreground` or `auto` fallback:
  - Pointer tools verify `_ensure_point_belongs_to_target` (`WindowFromPoint` -> `GA_ROOT` matches target window/PID).
  - Keyboard tools (`press_key`, `type_text`) verify `_ensure_foreground_belongs_to_target` (`GetForegroundWindow()` belongs to target window/PID and is not a blocked window; on `Default` desktop, refuses `SendInput` if no active foreground window was acquired).

### 2.2 Strictly Additive, Fail-Closed `policy.json`
- Loaded from `COMPUTER_USE_POLICY_PATH` or `policy.json` in the plugin root.
- `override_defaults: true` and `require_confirmation_for_high_risk: false` are ignored with a warning (`policy.json` cannot weaken built-in guardrails).
- Malformed or unreadable policy files fail closed (`policy_error` on mutating/target calls and `doctor.ok = false`).

### 2.3 Blocked Applications, Windows, Settings Panes & OS Hotkeys
- **Blocked processes:** Terminals (`WindowsTerminal.exe`, `wt.exe`, `cmd.exe`, `powershell.exe`, `pwsh.exe`, `conhost.exe`), lock/UAC/credential UIs (`LockApp.exe`, `LogonUI.exe`, `consent.exe`, `CredentialUIBroker.exe`, `SecHealthUI.exe`, `MSASCui.exe`, `smartscreen.exe`), system admin tools (`taskmgr.exe`, `regedit.exe`, `mmc.exe`, `mstsc.exe`), password managers (`KeePass`, `KeePassXC`, `Bitwarden`, `1Password`, `Dashlane`, `Enpass`, `LastPass`, `RoboForm`), and host agent/IDE processes (`antigravity.exe`, `codex.exe`).
- **Title/dialog blocks:** Normalized (NFKC + format/zero-width stripped) matching in EN, Simplified Chinese, Traditional Chinese, and Japanese for UAC prompts, Windows Security, `Run` dialogs (`#32770`), and security/account/privacy/password panes under `systemsettings.exe` **and** minimized/suspended UWP `applicationframehost.exe`.
- **Blocked keys:** `Win`/`LWin`/`RWin`/`Windows`/`Meta`/`Super`/`OS`/`Cmd`/`Command`, `Ctrl+Alt+Delete`, `Ctrl+Esc`, and `Ctrl+Shift+Esc` regardless of token spelling.

### 2.4 Restricted `launch_app`
- Direct filesystem paths, arbitrary scripts/installers (`.bat`, `.cmd`, `.ps1`, `.vbs`, `.msi`, `.lnk`, `.hta`, etc.), and interpreters (`python.exe`, `node.exe`, `rundll32.exe`, `mshta.exe`, `curl.exe`, etc.) are blocked by default.
- Executables are permitted **only** after resolving `os.path.realpath()` to a `.exe` allowlisted in `policy.json` `allowed_launch_apps` (and `allowed_launch_arg_apps` if `args` are supplied).
- Start Menu `AppID` / `DisplayName` launches allow **no `args`** and check both `appId` and `displayName` against the full merged blocklist (`blocked_process_names` + `BLOCKED_LAUNCH_INTERPRETERS`).

### 2.5 Fail-Closed Password Protection
- UIA inspection (`IsPasswordProperty`) redacts values as `[REDACTED_PASSWORD]`, and C# `SafeIsPasswordLive` / `SafeIsPasswordCached` / `SafeIsPasswordWithAncestors` fail closed (exception -> treated as password).
- `type_text`, `set_value`, `perform_secondary_action(set_value)`, Rung 2 `WM_CHAR` (non-`Edit` HWNDs), and non-navigation `press_key` all enforce Win32 `ES_PASSWORD` + UIA `inspect_focused` (with `GW_OWNER` popup chain and global `global_focused_is_password` fail-closed checks; only `Tab`/`Shift+Tab`/`Esc` navigation chords are exempt so focus can leave a password box).

### 2.6 Non-Idempotent Write Safety & Hard-Stop Batches
- Mutating helper calls (`smart_click`, `smart_type`, `action`) never blindly retry on timeout or crash; timeouts/crashes return `action_may_have_executed: true`.
- Rung 2/3 click fallbacks only occur for an explicit `UIA_CONFIRMED_UNEXECUTED_CODES` whitelist (`no_uia_element`, `element_disabled`, `no_uia_click_pattern`, etc.); pattern exceptions return `uia_action_exception` without falling back.
- Slow/modal invocations return `outcome: "uncertain_async"` (`requires_reobserve: true`) and halt remaining steps in `batch_actions` (`async_action_uncertain`).

### 2.7 Prompt-Injection Boundary (`<untrusted_ui_text_<hex8>>`)
- Screen-derived strings—UIA trees, `focused_element`, `selected_elements`, `selected_text`, `document_text`, OCR `text_map`, window `title`/`previous_title`, `click_text` `match.matched_text`, `launch_app.new_windows`, `uia`/`resolved.name`, and `ConfirmationRequiredError` labels/errors/details—are wrapped in per-call random-nonce `<untrusted_ui_text_<hex8>>` tags with case-insensitive `</untrusted_ui_text...>` closing-tag escaping.

---

## 3. Explicit Non-Goals & Residual Risks

1. **Confirmation nonces are not human-in-the-loop authentication:**
   - When a high-risk target is hit (`Delete`/`Send`/`Pay`/install/etc. in EN/SC/TC/JA, camelCase/snake_case `AutomationId`, generic confirm buttons like `OK`/`确定`/`続行` in high-risk dialogs, `InspectPoint` icon-button ancestor climb, `press_key` `Return`/`Space`/`Ctrl+Return`, `type_text(press_enter=true)`, or `drag`), the server issues a single-use, 60-second `confirmation_token` bound to `(window_id, action, target_key, normalized_label)`.
   - This enforces that the model *sees* the block and must issue a second explicitly-confirmed request targeting the exact control—preventing single-turn blind execution—**but** a compromised or misaligned model still holds capability to echo the token unless the **MCP host** enforces user approval (e.g., IDE tool approval prompt or future MCP Elicitation support).
2. **Not an OS security sandbox:**
   - The server runs under the signed-in user's account on `WinSta0\Default`. It enforces policy in application code, not kernel isolation.
   - Windows at Higher Integrity (Administrator) are rejected by Windows UIPI (`target_elevated`); non-elevated automation cannot bypass UIPI.
   - Running inside Session 0 or an isolated desktop (`exebox-*`) prevents seeing interactive user windows (diagnosed by `doctor()`).
3. **Heuristic keyword coverage:**
   - High-risk keyword defaults cover EN, Simplified Chinese, Traditional Chinese, and Japanese. Applications using custom icons without accessible labels, canvas rendering without OCR matches, or other locales require adding keywords to `policy.json` and keeping host tool approvals enabled.

---

## 4. Operator Hardening Checklist

- Keep `policy.json` (and `rules/` / `server/`) **read-only** or outside any workspace where an agent has file-write permissions.
- Keep `allowed_launch_apps` and `allowed_launch_arg_apps` empty unless specifically required.
- Run `computer-use` non-elevated.
- Keep your MCP host's interactive confirmation enabled for mutating tools (especially when running with `delivery_mode="auto"` or `"foreground"`).
