"""Stdio JSON-RPC 2.0 dispatch loop, request cancellation, and background prewarm."""

from __future__ import annotations

import json
import sys
import threading
from typing import Any, Dict, List

from .errors import (
    ActionExecutionError,
    BackgroundUnavailableError,
    BatchPartialFailureError,
    ConfirmationRequiredError,
    RequestCancelledError,
    SafetyPolicyError,
    TargetElevatedError,
)
from . import state
from . import ipc
from . import windows as _win_mod
from . import capture
from . import schemas

def _json_compact(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _send_rpc(msg: Dict[str, Any]) -> None:
    line = _json_compact(msg) + "\n"
    with state._RPC_LOCK:
        sys.stdout.write(line)
        sys.stdout.flush()


def _run_tool_call_async(req_id: Any, name: str, args: Dict[str, Any], cancel_ev: threading.Event) -> None:
    handler = schemas.TOOL_HANDLERS.get(name)
    if handler is None:
        with state._ACTIVE_CANCEL_LOCK:
            state._ACTIVE_CANCEL_EVENTS.pop(req_id, None)
        _send_rpc({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
                "isError": True,
            },
        })
        return

    state._REQ_CTX.cancel_event = cancel_ev
    state._REQ_CTX.req_id = req_id
    try:
        state._check_cancelled()
        out = handler(args)
        if isinstance(out, tuple):
            if len(out) == 3:
                payload, b64_img, mime_type = out
            else:
                payload, b64_img = out
                mime_type = "image/png"
            content: List[Dict[str, Any]] = [
                {"type": "text", "text": _json_compact(payload)}
            ]
            if b64_img:
                content.append({"type": "image", "data": b64_img, "mimeType": mime_type})
        else:
            content = [{"type": "text", "text": _json_compact(out)}]

        _send_rpc({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": content, "isError": False},
        })
    except (
        BackgroundUnavailableError,
        SafetyPolicyError,
        ConfirmationRequiredError,
        TargetElevatedError,
        ActionExecutionError,
        BatchPartialFailureError,
        RequestCancelledError,
    ) as exc:
        _send_rpc({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": _json_compact(exc.to_dict())}],
                "isError": True,
            },
        })
    except Exception as exc:
        _send_rpc({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                "isError": True,
            },
        })
    finally:
        state._REQ_CTX.cancel_event = None
        state._REQ_CTX.req_id = None
        with state._ACTIVE_CANCEL_LOCK:
            state._ACTIVE_CANCEL_EVENTS.pop(req_id, None)


def _handle_request(req: Dict[str, Any]) -> None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "notifications/cancelled":
        target_id = params.get("requestId") if isinstance(params, dict) else None
        if target_id is not None:
            with state._ACTIVE_CANCEL_LOCK:
                ev = state._ACTIVE_CANCEL_EVENTS.get(target_id)
                if ev is not None:
                    ev.set()
        return

    if method == "notifications/initialized" or req_id is None:
        return

    if method == "initialize":
        req_proto = str(params.get("protocolVersion") or "").strip() if isinstance(params, dict) else ""
        proto = req_proto if req_proto in schemas.SUPPORTED_MCP_PROTOCOLS else "2025-06-18"
        _send_rpc({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": proto,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": state.SERVER_NAME, "version": state.SERVER_VERSION},
            },
        })
        return

    if method == "ping":
        _send_rpc({"jsonrpc": "2.0", "id": req_id, "result": {}})
        return

    if method == "tools/list":
        _send_rpc({"jsonrpc": "2.0", "id": req_id, "result": {"tools": schemas.TOOLS}})
        return

    if method == "tools/call":
        name = params.get("name", "") if isinstance(params, dict) else ""
        args = (params.get("arguments") or {}) if isinstance(params, dict) else {}
        cancel_ev = threading.Event()
        with state._ACTIVE_CANCEL_LOCK:
            state._ACTIVE_CANCEL_EVENTS[req_id] = cancel_ev
        state._TOOL_EXECUTOR.submit(_run_tool_call_async, req_id, name, args, cancel_ev)
        return

    _send_rpc({
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    })


def _prewarm_background() -> None:
    try:
        capture._init_screenshot_history()
        f1 = state.EXECUTOR.submit(ipc.UIA.call, {"op": "ping"})
        f2 = state.EXECUTOR.submit(ipc.OCR.call, {"op": "ping"})
        f3 = state.EXECUTOR.submit(ipc.CAPTURE.call, {"op": "ping"})
        f4 = state.EXECUTOR.submit(_win_mod._get_start_apps)
        for f in (f1, f2, f3, f4):
            try:
                f.result(timeout=10.0)
            except Exception:
                pass
    except Exception:
        pass


def main() -> None:
    threading.Thread(target=_prewarm_background, daemon=True).start()
    try:
        for raw_line in sys.stdin.buffer:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError as exc:
                _send_rpc({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}})
                continue
            if not isinstance(req, dict):
                _send_rpc({
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: JSON-RPC payload must be an object."},
                })
                continue
            try:
                _handle_request(req)
            except Exception as exc:
                req_id = req.get("id")
                if req_id is not None:
                    _send_rpc({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32603, "message": f"Internal error: {type(exc).__name__}: {exc}"},
                    })
    finally:
        with state._ACTIVE_CANCEL_LOCK:
            for ev in state._ACTIVE_CANCEL_EVENTS.values():
                ev.set()
        try:
            ipc.CAPTURE.call({"op": "close_session", "hwnd": 0}, timeout_s=0.4)
        except Exception:
            pass
        ipc.UIA.shutdown()
        ipc.OCR.shutdown()
        ipc.CAPTURE.shutdown()
        ipc.OCR_SHM.close()
        ipc.CAPTURE_SHM.close()
        state._TOOL_EXECUTOR.shutdown(wait=False)
        state.EXECUTOR.shutdown(wait=False)
