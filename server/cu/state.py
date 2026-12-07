"""Process-wide paths, executors, cancellation context, observation cache, and UIA circuit breakers."""

from __future__ import annotations

import ctypes.wintypes as wt
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .errors import RequestCancelledError
from . import win32_api

SERVER_NAME = "computer-use"
SERVER_VERSION = "4.1.0"
PLUGIN_ROOT = Path(__file__).resolve().parent.parent.parent
UIA_HELPER_EXE = PLUGIN_ROOT / "bin" / "uia_helper.exe"
OCR_HELPER_EXE = PLUGIN_ROOT / "bin" / "ocr_helper.exe"
CAPTURE_HELPER_EXE = PLUGIN_ROOT / "bin" / "capture_helper.exe"
DEFAULT_POLICY_PATH = PLUGIN_ROOT / "policy.json"
SCREENSHOT_DIR = PLUGIN_ROOT / ".cache" / "screenshots"
OCR_TMP_DIR = PLUGIN_ROOT / ".cache" / "ocr"
MAX_CACHED_PNGS = 40
MAX_SCREENSHOT_DIM = 1280
MAX_KNOWN_TOKENS = 500
EXECUTOR = ThreadPoolExecutor(max_workers=6)
_TOOL_EXECUTOR = ThreadPoolExecutor(max_workers=4)
_RPC_LOCK = threading.Lock()
_ACTIVE_CANCEL_LOCK = threading.Lock()
_ACTIVE_CANCEL_EVENTS: Dict[Any, threading.Event] = {}
_REQ_CTX = threading.local()


def _check_cancelled() -> None:
    ev = getattr(_REQ_CTX, "cancel_event", None)
    if ev is not None and ev.is_set():
        raise RequestCancelledError(getattr(_REQ_CTX, "req_id", None))


def _sleep_cancellable(seconds: float, chunk: float = 0.05) -> None:
    deadline = time.perf_counter() + max(0.0, seconds)
    while True:
        _check_cancelled()
        rem = deadline - time.perf_counter()
        if rem <= 0:
            break
        time.sleep(min(chunk, rem))


def _submit_with_ctx(fn: Any, *args: Any, **kwargs: Any) -> Any:
    """Submit work to EXECUTOR while propagating the caller's cancellation context."""
    cancel_ev = getattr(_REQ_CTX, "cancel_event", None)
    req_id = getattr(_REQ_CTX, "req_id", None)

    def _wrapped() -> Any:
        _REQ_CTX.cancel_event = cancel_ev
        _REQ_CTX.req_id = req_id
        try:
            return fn(*args, **kwargs)
        finally:
            _REQ_CTX.cancel_event = None
            _REQ_CTX.req_id = None

    return EXECUTOR.submit(_wrapped)


@dataclass
class ScreenshotRecord:
    screenshot_id: str
    window_id: int
    origin_x: int
    origin_y: int
    pixel_width: int
    pixel_height: int
    image_width: int
    image_height: int
    path: str
    created_at: float
    mime_type: str = "image/jpeg"
    fingerprint: str = ""


@dataclass
class WindowObservation:
    window_id: int
    screenshot: Optional[ScreenshotRecord] = None
    elements: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    tokens: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    known_tokens: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    ocr_lines: List[Dict[str, Any]] = field(default_factory=list)
    ocr_origin: Tuple[int, int] = (0, 0)
    ocr_size: Tuple[int, int] = (0, 0)
    uia_slow_until: float = 0.0
    last_fingerprint: str = ""
    capture_backend: str = ""


OBSERVATIONS: Dict[int, WindowObservation] = {}
_OBS_LOCK = threading.RLock()
_MUTATION_LOCK = threading.RLock()
PID_INFO_CACHE: Dict[int, Tuple[float, str, str]] = {}
_PID_CACHE_LOCK = threading.Lock()
_UIA_CB_LOCK = threading.Lock()
UIA_CIRCUIT_BREAKER: Dict[str, Dict[str, Any]] = {}


def _get_obs(hwnd: int) -> Optional[WindowObservation]:
    with _OBS_LOCK:
        return OBSERVATIONS.get(hwnd)


def _ensure_obs(hwnd: int) -> WindowObservation:
    with _OBS_LOCK:
        return OBSERVATIONS.setdefault(hwnd, WindowObservation(window_id=hwnd))


class _mutation_guard:
    """Cancellable RLock context manager serializing mutating GUI actions.

    LOCK ORDER INVARIANT: _MUTATION_LOCK MUST always be acquired BEFORE any
    worker _lock (UIA._lock / OCR._lock / CAPTURE._lock) or _OBS_LOCK.
    """

    def __init__(self, timeout_s: float = 25.0) -> None:
        self._timeout_s = max(0.5, float(timeout_s))
        self._acquired = False

    def __enter__(self) -> "_mutation_guard":
        deadline = time.perf_counter() + self._timeout_s
        while True:
            _check_cancelled()
            if _MUTATION_LOCK.acquire(blocking=False):
                self._acquired = True
                return self
            rem = deadline - time.perf_counter()
            if rem <= 0:
                raise TimeoutError(f"Timed out after {self._timeout_s:.1f}s waiting for global mutation lock.")
            time.sleep(min(0.02, rem))

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._acquired:
            self._acquired = False
            _MUTATION_LOCK.release()


def _uia_breaker_key(process_name: str, window_id: int = 0) -> str:
    pn = (process_name or "").strip().lower()
    return pn if pn else f"hwnd:{int(window_id)}"


def _is_uia_circuit_open(key: str) -> Tuple[bool, float]:
    now = time.time()
    with _UIA_CB_LOCK:
        st = UIA_CIRCUIT_BREAKER.get(key)
        if st and st.get("open_until", 0.0) > now:
            return True, round(st["open_until"] - now, 2)
    return False, 0.0


def _record_uia_success(key: str, elapsed_ms: float = 0.0) -> None:
    with _UIA_CB_LOCK:
        st = UIA_CIRCUIT_BREAKER.setdefault(
            key, {"failures": 0, "open_until": 0.0, "trip_count": 0, "last_error": ""}
        )
        st["failures"] = 0
        st["open_until"] = 0.0
        st["last_latency_ms"] = round(elapsed_ms, 1)


def _record_uia_failure(key: str, reason: str, threshold: int = 2, open_seconds: float = 30.0) -> bool:
    now = time.time()
    with _UIA_CB_LOCK:
        st = UIA_CIRCUIT_BREAKER.setdefault(
            key, {"failures": 0, "open_until": 0.0, "trip_count": 0, "last_error": ""}
        )
        st["failures"] = int(st.get("failures", 0)) + 1
        st["last_error"] = reason
        if st["failures"] >= threshold:
            st["open_until"] = now + open_seconds
            st["trip_count"] = int(st.get("trip_count", 0)) + 1
            return True
    return False


def _maybe_record_uia_mutating_timeout(
    window_id: int, info: Optional[Dict[str, Any]], uia_res: Dict[str, Any]
) -> None:
    if (
        uia_res.get("code") in {"helper_timeout", "helper_busy_timeout"}
        and win32_api.user32.IsWindow(wt.HWND(window_id))
    ):
        key = _uia_breaker_key(str((info or {}).get("process_name") or ""), window_id)
        _record_uia_failure(key, str(uia_res.get("error") or f"UIA {uia_res.get('op', 'mutation')} timeout"))


def _invalidate_observation(window_id: int) -> None:
    with _OBS_LOCK:
        if window_id in OBSERVATIONS:
            OBSERVATIONS[window_id].elements.clear()
            OBSERVATIONS[window_id].tokens.clear()
            OBSERVATIONS[window_id].ocr_lines.clear()
            OBSERVATIONS[window_id].screenshot = None
