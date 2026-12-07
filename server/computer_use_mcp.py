"""Windows Computer Use MCP server v4.1.0 — Hardened background-first hybrid automation.

Thin backward-compatible entrypoint and public facade delegating to modular
submodules in ``server/cu/``:
- ``cu.win32_api``: Win32 constants, ctypes structs, private WinDLL handles, DPI init
- ``cu.errors``: structured MCP exception classes and retry/hard-stop code sets
- ``cu.state``: paths, executors, cancellation context, observations, UIA circuit breakers
- ``cu.ipc``: persistent stdio JSON helpers and shared-memory image buffers
- ``cu.overlay``: click-through WDA_EXCLUDEFROMCAPTURE Agent Cursor overlay
- ``cu.security``: fail-closed policy, password guards, nonces, and prompt-injection wrapping
- ``cu.windows``: desktop, process, elevation, Start Menu app, and window enumeration
- ``cu.capture``: PrintWindow/WGC capture, SoM annotation, WinRT OCR, text resolution
- ``cu.input_delivery``: Win32 child-HWND background messaging and verified SendInput
- ``cu.tools_discovery`` / ``tools_pointer`` / ``tools_text`` / ``tools_batch``: 17 MCP tools
- ``cu.schemas``: MCP JSON schemas, annotations, and tool handler registry
- ``cu.rpc``: stdio JSON-RPC 2.0 dispatch loop, cancellation, and background prewarm
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

_SERVER_DIR = str(Path(__file__).resolve().parent)
if _SERVER_DIR not in sys.path:
    sys.path.insert(0, _SERVER_DIR)

from cu import (  # noqa: E402
    capture,
    errors,
    input_delivery,
    ipc,
    overlay,
    rpc,
    schemas,
    security,
    state,
    tools_batch,
    tools_discovery,
    tools_pointer,
    tools_text,
    win32_api,
    windows,
)
from cu.errors import (  # noqa: E402
    ActionExecutionError,
    BATCH_HARD_STOP_CODES,
    BackgroundUnavailableError,
    BatchPartialFailureError,
    ConfirmationRequiredError,
    RequestCancelledError,
    SafetyPolicyError,
    TargetElevatedError,
    UIA_CONFIRMED_UNEXECUTED_CODES,
)
from cu.ipc import CAPTURE, CAPTURE_SHM, OCR, OCR_SHM, StdioJsonWorker, UIA  # noqa: E402
from cu.overlay import AGENT_CURSOR  # noqa: E402
from cu.rpc import main  # noqa: E402
from cu.schemas import SUPPORTED_MCP_PROTOCOLS, TOOL_HANDLERS, TOOLS  # noqa: E402
from cu.state import (  # noqa: E402
    OBSERVATIONS,
    PLUGIN_ROOT,
    SERVER_NAME,
    SERVER_VERSION,
    UIA_CIRCUIT_BREAKER,
    _REQ_CTX,
    _mutation_guard,
    _uia_breaker_key,
    _is_uia_circuit_open,
)
from cu.win32_api import (  # noqa: E402
    WDA_EXCLUDEFROMCAPTURE,
    WS_EX_NOACTIVATE,
    WS_EX_TRANSPARENT,
    _GetWindowLongPtr,
    kernel32,
    user32,
)
from cu.security import (  # noqa: E402
    _assess_target_risk,
    _get_security_policy,
    _is_win32_password_edit,
    _issue_confirmation_nonce,
    _match_high_risk_keyword,
    _validate_and_consume_confirmation,
    _wrap_untrusted_ui_text,
)
from cu.windows import (  # noqa: E402
    _enumerate_windows,
    _get_window_class,
    _get_window_rect_extended,
    _get_window_title,
    _is_window_blocked,
    _require_target_window,
    _resolve_process_info,
)
from cu.capture import (  # noqa: E402
    _inspect_uia_with_breaker,
    _is_valid_capture,
)
from cu.input_delivery import _parse_key_chord  # noqa: E402
from cu.tools_discovery import (  # noqa: E402
    tool_activate_window,
    tool_doctor,
    tool_get_window,
    tool_get_window_state,
    tool_launch_app,
    tool_list_apps,
    tool_list_windows,
)
from cu.tools_pointer import (  # noqa: E402
    _dispatch_click_point,
    _exec_scroll,
    tool_click,
    tool_click_text,
    tool_drag,
    tool_scroll,
)
from cu.tools_text import (  # noqa: E402
    tool_perform_secondary_action,
    tool_press_key,
    tool_set_value,
    tool_type_text,
)
from cu.tools_batch import (  # noqa: E402
    tool_batch_actions,
    tool_wait_for,
)

__all__ = [
    # Submodules
    "win32_api",
    "errors",
    "state",
    "ipc",
    "overlay",
    "security",
    "windows",
    "capture",
    "input_delivery",
    "tools_discovery",
    "tools_pointer",
    "tools_text",
    "tools_batch",
    "schemas",
    "rpc",
    # Stdlib modules exposed for test mocks
    "os",
    "subprocess",
    "threading",
    "time",
    # Constants & handles
    "SERVER_NAME",
    "SERVER_VERSION",
    "PLUGIN_ROOT",
    "TOOLS",
    "TOOL_HANDLERS",
    "SUPPORTED_MCP_PROTOCOLS",
    "WDA_EXCLUDEFROMCAPTURE",
    "WS_EX_NOACTIVATE",
    "WS_EX_TRANSPARENT",
    "user32",
    "kernel32",
    "_GetWindowLongPtr",
    # Singletons & state
    "UIA",
    "OCR",
    "CAPTURE",
    "OCR_SHM",
    "CAPTURE_SHM",
    "AGENT_CURSOR",
    "OBSERVATIONS",
    "UIA_CIRCUIT_BREAKER",
    "_REQ_CTX",
    "StdioJsonWorker",
    # Exceptions & error codes
    "ActionExecutionError",
    "BATCH_HARD_STOP_CODES",
    "BackgroundUnavailableError",
    "BatchPartialFailureError",
    "ConfirmationRequiredError",
    "RequestCancelledError",
    "SafetyPolicyError",
    "TargetElevatedError",
    "UIA_CONFIRMED_UNEXECUTED_CODES",
    # Tools & entrypoints
    "tool_list_windows",
    "tool_list_apps",
    "tool_get_window",
    "tool_launch_app",
    "tool_activate_window",
    "tool_get_window_state",
    "tool_click",
    "tool_click_text",
    "tool_wait_for",
    "tool_drag",
    "tool_scroll",
    "tool_press_key",
    "tool_type_text",
    "tool_batch_actions",
    "tool_set_value",
    "tool_perform_secondary_action",
    "tool_doctor",
    "main",
]


if __name__ == "__main__":
    main()
