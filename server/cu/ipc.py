"""Persistent stdio JSON helpers and shared-memory image buffers (UIA, WinRT OCR, WGC capture)."""

from __future__ import annotations

import json
import mmap
import os
import queue
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from PIL import Image

from . import state

class StdioJsonWorker:
    """Manages a persistent stdio JSON-lines worker subprocess with read timeouts."""

    READ_ONLY_OPS = {
        "ping",
        "inspect",
        "inspect_point",
        "inspect_focused",
        "ocr",
        "ocr_shm",
        "list_languages",
        "capture_shm",
        "close_session",
    }

    def __init__(self, exe_path: Path, label: str) -> None:
        self._exe_path = exe_path
        self._cmd: Optional[List[str]] = None
        self._label = label
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[str]] = None
        self._out_queue: Optional[queue.Queue[Tuple[str, Any]]] = None
        self._reader_thread: Optional[threading.Thread] = None

    def _spawn_reader(self, proc: subprocess.Popen[str]) -> Tuple[queue.Queue[Tuple[str, Any]], threading.Thread]:
        q: queue.Queue[Tuple[str, Any]] = queue.Queue()

        def _reader() -> None:
            try:
                stdout = proc.stdout
                if stdout is None:
                    q.put(("eof", None))
                    return
                for raw_line in stdout:
                    q.put(("line", raw_line))
            except Exception as exc:
                q.put(("error", str(exc)))
            finally:
                q.put(("eof", None))

        t = threading.Thread(target=_reader, daemon=True, name=f"{self._label}-reader")
        t.start()
        return q, t

    def _ensure_started(self) -> Tuple[subprocess.Popen[str], queue.Queue[Tuple[str, Any]]]:
        if self._proc is not None and self._proc.poll() is None and self._out_queue is not None:
            return self._proc, self._out_queue
        if not self._cmd and not self._exe_path.exists():
            raise RuntimeError(f"{self._label} missing at {self._exe_path}")
        cmd = list(self._cmd) if self._cmd else [str(self._exe_path), "--stdio"]
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        self._proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            creationflags=creationflags,
        )
        self._out_queue, self._reader_thread = self._spawn_reader(self._proc)
        return self._proc, self._out_queue

    def _default_timeout(self, op: str) -> float:
        env_ms = os.environ.get("COMPUTER_USE_HELPER_TIMEOUT_MS")
        if env_ms:
            try:
                return max(0.05, float(env_ms) / 1000.0)
            except Exception:
                pass
        if op in {"ping", "list_languages", "close_session"}:
            return 2.0
        if op in {"smart_click", "smart_type", "smart_scroll", "action"}:
            return 5.0
        return 4.5

    def _acquire_lock_cancellable(self, timeout_s: float) -> bool:
        deadline = time.perf_counter() + max(0.05, timeout_s)
        while True:
            state._check_cancelled()
            if self._lock.acquire(blocking=False):
                return True
            rem = deadline - time.perf_counter()
            if rem <= 0:
                return False
            time.sleep(min(0.03, rem))

    def call(
        self,
        payload: Dict[str, Any],
        timeout_s: Optional[float] = None,
        lock_timeout_s: Optional[float] = None,
    ) -> Dict[str, Any]:
        op = str(payload.get("op") or "")
        is_read_only = op in self.READ_ONLY_OPS
        eff_timeout = float(timeout_s) if timeout_s is not None else self._default_timeout(op)
        eff_lock_timeout = float(lock_timeout_s) if lock_timeout_s is not None else max(eff_timeout + 1.0, 2.5)
        line_data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"

        if not self._acquire_lock_cancellable(eff_lock_timeout):
            return {
                "ok": False,
                "code": "helper_busy_timeout",
                "op": op,
                "error": f"{self._label} busy for >{eff_lock_timeout:.2f}s while queued for '{op}'.",
            }
        try:
            max_attempts = 2 if is_read_only else 1
            for attempt in range(max_attempts):
                timed_out = False
                proc, out_q = self._ensure_started()
                assert proc.stdin is not None
                try:
                    proc.stdin.write(line_data)
                    proc.stdin.flush()
                    while True:
                        try:
                            kind, val = out_q.get(timeout=eff_timeout)
                        except queue.Empty:
                            timed_out = True
                            raise TimeoutError(f"{self._label} '{op}' timed out after {eff_timeout:.2f}s")
                        if kind == "line":
                            if not str(val).strip():
                                continue
                            return json.loads(str(val))
                        if kind == "eof":
                            raise EOFError(f"{self._label} closed stdout")
                        raise RuntimeError(f"{self._label} reader error: {val}")
                except Exception as exc:
                    self._terminate()
                    if is_read_only and attempt == 0 and not timed_out:
                        continue
                    res: Dict[str, Any] = {
                        "ok": False,
                        "code": "helper_timeout" if timed_out else "helper_io_error",
                        "op": op,
                        "error": f"{self._label} failed: {exc}",
                    }
                    if not is_read_only:
                        res["action_may_have_executed"] = True
                    return res
            return {"ok": False, "code": "helper_io_error", "error": f"{self._label} failed"}
        finally:
            self._lock.release()

    def _terminate(self) -> None:
        proc = self._proc
        reader = self._reader_thread
        self._proc = None
        self._out_queue = None
        self._reader_thread = None
        if proc is None:
            return
        try:
            proc.kill()
        except Exception:
            pass
        try:
            proc.wait(timeout=0.5)
        except Exception:
            pass
        if reader is not None and reader.is_alive():
            reader.join(timeout=0.5)

        def _close_streams() -> None:
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except Exception:
                        pass

        if reader is None or not reader.is_alive():
            _close_streams()
        else:
            threading.Thread(target=_close_streams, daemon=True, name=f"{self._label}-cleanup").start()

    def shutdown(self) -> None:
        acquired = self._lock.acquire(timeout=0.5)
        try:
            self._terminate()
        finally:
            if acquired:
                self._lock.release()


class _OcrShmBuffer:
    """Thread-safe reusable Windows named shared-memory buffer for zero-disk OCR."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._mm: Optional[mmap.mmap] = None
        self._name: str = ""
        self._capacity: int = 0
        self._gen: int = 0

    def _ensure_mapping(self, size: int) -> Tuple[mmap.mmap, str]:
        if self._mm is not None and self._capacity >= size:
            return self._mm, self._name
        self._gen += 1
        cap = max(size, 1920 * 1080 * 4)
        new_name = f"ag_cu_ocr_{os.getpid()}_{self._gen}"
        new_mm = mmap.mmap(-1, cap, tagname=new_name)
        old_mm = self._mm
        self._mm = new_mm
        self._name = new_name
        self._capacity = cap
        if old_mm is not None:
            try:
                old_mm.close()
            except Exception:
                pass
        return self._mm, self._name

    def run_ocr(self, work_im: Image.Image, ocr_worker: StdioJsonWorker, lang: Optional[str] = None) -> Dict[str, Any]:
        rgba_im = work_im if work_im.mode == "RGBA" else work_im.convert("RGBA")
        bgra_bytes = rgba_im.tobytes("raw", "BGRA")
        nbytes = len(bgra_bytes)
        payload: Dict[str, Any] = {
            "op": "ocr_shm",
            "shm": "",
            "width": rgba_im.width,
            "height": rgba_im.height,
            "size": nbytes,
        }
        if lang and str(lang).strip():
            payload["lang"] = str(lang).strip()
        with self._lock:
            mm, shm_name = self._ensure_mapping(nbytes)
            mm.seek(0)
            mm.write(bgra_bytes)
            payload["shm"] = shm_name
            return ocr_worker.call(payload)

    def close(self) -> None:
        with self._lock:
            if self._mm is not None:
                try:
                    self._mm.close()
                except Exception:
                    pass
                self._mm = None
                self._capacity = 0


class _CaptureShmBuffer:
    """Thread-safe reusable named shared-memory buffer for Windows.Graphics.Capture."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._mm: Optional[mmap.mmap] = None
        self._name: str = ""
        self._capacity: int = 0
        self._gen: int = 0

    def _ensure_mapping(self, size: int) -> Tuple[mmap.mmap, str, int]:
        if self._mm is not None and self._capacity >= size:
            return self._mm, self._name, self._capacity
        self._gen += 1
        cap = max(size, 1920 * 1080 * 4)
        new_name = f"ag_cu_cap_{os.getpid()}_{self._gen}"
        new_mm = mmap.mmap(-1, cap, tagname=new_name)
        old_mm = self._mm
        self._mm = new_mm
        self._name = new_name
        self._capacity = cap
        if old_mm is not None:
            try:
                old_mm.close()
            except Exception:
                pass
        return self._mm, self._name, self._capacity

    def capture_window(self, hwnd: int, timeout_ms: int = 800) -> Tuple[Optional[Image.Image], Dict[str, Any]]:
        with self._lock:
            mm, shm_name, cap = self._ensure_mapping(1920 * 1080 * 4)
            res = CAPTURE.call({
                "op": "capture_shm",
                "hwnd": int(hwnd),
                "shm": shm_name,
                "capacity": cap,
                "timeoutMs": int(timeout_ms),
            })
            if not res.get("ok") and res.get("code") == "buffer_too_small":
                req_bytes = int(res.get("required_bytes") or 0)
                if req_bytes > cap:
                    mm, shm_name, cap = self._ensure_mapping(req_bytes)
                    res = CAPTURE.call({
                        "op": "capture_shm",
                        "hwnd": int(hwnd),
                        "shm": shm_name,
                        "capacity": cap,
                        "timeoutMs": int(timeout_ms),
                    })
            if not res.get("ok"):
                return None, res
            w = int(res.get("width") or 0)
            h = int(res.get("height") or 0)
            nbytes = int(res.get("bytes") or (w * h * 4))
            if w <= 0 or h <= 0 or nbytes < w * h * 4:
                return None, {"ok": False, "error": "Invalid WGC frame dimensions."}
            mm.seek(0)
            raw = mm.read(nbytes)
            im = Image.frombuffer("RGB", (w, h), raw, "raw", "BGRX", 0, 1)
            return im, res

    def close(self) -> None:
        with self._lock:
            if self._mm is not None:
                try:
                    self._mm.close()
                except Exception:
                    pass
                self._mm = None
                self._capacity = 0


UIA = StdioJsonWorker(state.UIA_HELPER_EXE, "UIA helper")
OCR = StdioJsonWorker(state.OCR_HELPER_EXE, "OCR helper")
CAPTURE = StdioJsonWorker(state.CAPTURE_HELPER_EXE, "Capture helper")
OCR_SHM = _OcrShmBuffer()
CAPTURE_SHM = _CaptureShmBuffer()
