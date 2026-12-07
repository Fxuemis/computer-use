"""Click-through WDA_EXCLUDEFROMCAPTURE Agent Cursor visual overlay window."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import queue
import threading
from typing import Any, Optional, Tuple

from PIL import Image, ImageDraw, ImageFont

from . import win32_api

class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD),
        ("biWidth", wt.LONG),
        ("biHeight", wt.LONG),
        ("biPlanes", wt.WORD),
        ("biBitCount", wt.WORD),
        ("biCompression", wt.DWORD),
        ("biSizeImage", wt.DWORD),
        ("biXPelsPerMeter", wt.LONG),
        ("biYPelsPerMeter", wt.LONG),
        ("biClrUsed", wt.DWORD),
        ("biClrImportant", wt.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [
        ("bmiHeader", _BITMAPINFOHEADER),
        ("bmiColors", wt.DWORD * 3),
    ]


class _BLENDFUNCTION(ctypes.Structure):
    _fields_ = [
        ("BlendOp", ctypes.c_ubyte),
        ("BlendFlags", ctypes.c_ubyte),
        ("SourceConstantAlpha", ctypes.c_ubyte),
        ("AlphaFormat", ctypes.c_ubyte),
    ]


class _SIZE(ctypes.Structure):
    _fields_ = [("cx", wt.LONG), ("cy", wt.LONG)]


_WNDPROC_TYPE = ctypes.WINFUNCTYPE(win32_api.LRESULT, wt.HWND, wt.UINT, wt.WPARAM, wt.LPARAM)


class _WNDCLASSEXW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.UINT),
        ("style", wt.UINT),
        ("lpfnWndProc", _WNDPROC_TYPE),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wt.HINSTANCE),
        ("hIcon", wt.HICON),
        ("hCursor", wt.HANDLE),
        ("hbrBackground", wt.HBRUSH),
        ("lpszMenuName", wt.LPCWSTR),
        ("lpszClassName", wt.LPCWSTR),
        ("hIconSm", wt.HICON),
    ]


class _AgentCursorOverlay:
    """Renders an isolated click-through agent cursor excluded from capture."""

    SIZE = 72
    TIP_X = 12
    TIP_Y = 12
    HIDE_MS = 1100
    WM_PULSE = win32_api.WM_APP + 17
    TIMER_ID = 1

    def __init__(self) -> None:
        self._enabled = os.environ.get("COMPUTER_USE_AGENT_CURSOR", "1") != "0"
        self._lock = threading.Lock()
        self._started = False
        self._ready = threading.Event()
        self._thread_id = 0
        self._hwnd = 0
        self._q: "queue.Queue[Tuple[int, int]]" = queue.Queue(maxsize=16)
        self._wndproc_ref: Optional[Any] = None
        self._bitmap_bytes: Optional[bytes] = None
        self._affinity_ok = False

    @property
    def hwnd(self) -> int:
        return self._hwnd

    @property
    def affinity_ok(self) -> bool:
        return self._affinity_ok

    def _build_cursor_bytes(self) -> bytes:
        im = Image.new("RGBA", (self.SIZE, self.SIZE), (0, 0, 0, 0))
        d = ImageDraw.Draw(im)
        # Cyan pulse ring around hotspot tip (12, 12)
        d.ellipse([2, 2, 22, 22], outline=(34, 211, 238, 220), width=2)
        d.ellipse([6, 6, 18, 18], outline=(6, 182, 212, 160), width=1)
        # Crisp arrow pointer
        arrow = [(12, 12), (12, 34), (18, 29), (23, 39), (26, 37), (21, 27), (28, 27)]
        d.polygon(arrow, fill=(14, 165, 233, 245), outline=(255, 255, 255, 255))
        # Compact "AG" pill badge
        d.rounded_rectangle([24, 38, 52, 54], radius=5, fill=(15, 23, 42, 225), outline=(34, 211, 238, 230), width=1)
        d.text((31, 40), "AG", fill=(224, 242, 254, 255), font=ImageFont.load_default())
        raw = im.tobytes("raw", "RGBA")
        # Convert RGBA -> premultiplied BGRA
        out = bytearray(len(raw))
        for i in range(0, len(raw), 4):
            r, g, b, a = raw[i], raw[i + 1], raw[i + 2], raw[i + 3]
            if a == 255:
                out[i], out[i + 1], out[i + 2], out[i + 3] = b, g, r, 255
            elif a > 0:
                out[i] = (b * a) // 255
                out[i + 1] = (g * a) // 255
                out[i + 2] = (r * a) // 255
                out[i + 3] = a
        return bytes(out)

    def _run_loop(self) -> None:
        try:
            self._thread_id = win32_api.kernel32.GetCurrentThreadId()
            self._bitmap_bytes = self._build_cursor_bytes()
            hinst = win32_api.kernel32.GetModuleHandleW(None)
            cls_name = f"AntigravityAgentCursor_{os.getpid()}"

            def wndproc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
                if msg == win32_api.WM_TIMER and wparam == self.TIMER_ID:
                    win32_api.user32.KillTimer(wt.HWND(hwnd), self.TIMER_ID)
                    win32_api.user32.ShowWindow(wt.HWND(hwnd), win32_api.SW_HIDE)
                    return 0
                if msg == win32_api.WM_DESTROY:
                    win32_api.user32.PostQuitMessage(0)
                    return 0
                return win32_api.user32.DefWindowProcW(wt.HWND(hwnd), msg, wparam, lparam)

            self._wndproc_ref = _WNDPROC_TYPE(wndproc)
            wc = _WNDCLASSEXW()
            wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
            wc.lpfnWndProc = self._wndproc_ref
            wc.hInstance = hinst
            wc.lpszClassName = cls_name
            win32_api.user32.RegisterClassExW(ctypes.byref(wc))

            ex_style = win32_api.WS_EX_LAYERED | win32_api.WS_EX_TRANSPARENT | win32_api.WS_EX_TOPMOST | win32_api.WS_EX_NOACTIVATE | win32_api.WS_EX_TOOLWINDOW
            hwnd = win32_api.user32.CreateWindowExW(
                ex_style, cls_name, "", win32_api.WS_POPUP, 0, 0, self.SIZE, self.SIZE, None, None, hinst, None
            )
            self._hwnd = int(hwnd or 0)
            if self._hwnd:
                self._affinity_ok = bool(win32_api.user32.SetWindowDisplayAffinity(wt.HWND(self._hwnd), win32_api.WDA_EXCLUDEFROMCAPTURE))

            screen_dc = win32_api.user32.GetDC(None)
            mem_dc = win32_api.gdi32.CreateCompatibleDC(screen_dc)
            bmi = _BITMAPINFO()
            bmi.bmiHeader.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
            bmi.bmiHeader.biWidth = self.SIZE
            bmi.bmiHeader.biHeight = -self.SIZE
            bmi.bmiHeader.biPlanes = 1
            bmi.bmiHeader.biBitCount = 32
            bmi.bmiHeader.biCompression = 0
            bits = ctypes.c_void_p()
            hbm = win32_api.gdi32.CreateDIBSection(mem_dc, ctypes.byref(bmi), win32_api.DIB_RGB_COLORS, ctypes.byref(bits), None, 0)
            old_bm = win32_api.gdi32.SelectObject(mem_dc, hbm) if hbm else None
            if hbm and bits and self._bitmap_bytes:
                ctypes.memmove(bits, self._bitmap_bytes, len(self._bitmap_bytes))

            self._ready.set()

            msg = wt.MSG()
            sz = _SIZE(self.SIZE, self.SIZE)
            pt_src = wt.POINT(0, 0)
            blend = _BLENDFUNCTION(win32_api.AC_SRC_OVER, 0, 255, win32_api.AC_SRC_ALPHA)

            while win32_api.user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                if msg.message == self.WM_PULSE:
                    latest: Optional[Tuple[int, int]] = None
                    while True:
                        try:
                            latest = self._q.get_nowait()
                        except queue.Empty:
                            break
                    if latest is not None and self._hwnd and hbm:
                        px = int(latest[0]) - self.TIP_X
                        py = int(latest[1]) - self.TIP_Y
                        pt_dst = wt.POINT(px, py)
                        win32_api.user32.UpdateLayeredWindow(
                            wt.HWND(self._hwnd),
                            screen_dc,
                            ctypes.byref(pt_dst),
                            ctypes.byref(sz),
                            mem_dc,
                            ctypes.byref(pt_src),
                            0,
                            ctypes.byref(blend),
                            win32_api.ULW_ALPHA,
                        )
                        win32_api.user32.SetWindowPos(
                            wt.HWND(self._hwnd),
                            wt.HWND(win32_api.HWND_TOPMOST),
                            px,
                            py,
                            self.SIZE,
                            self.SIZE,
                            win32_api.SWP_NOSIZE | win32_api.SWP_NOACTIVATE | win32_api.SWP_SHOWWINDOW,
                        )
                        win32_api.user32.SetTimer(wt.HWND(self._hwnd), self.TIMER_ID, self.HIDE_MS, None)
                    continue
                win32_api.user32.TranslateMessage(ctypes.byref(msg))
                win32_api.user32.DispatchMessageW(ctypes.byref(msg))

            if old_bm:
                win32_api.gdi32.SelectObject(mem_dc, old_bm)
            if hbm:
                win32_api.gdi32.DeleteObject(hbm)
            if mem_dc:
                win32_api.gdi32.DeleteDC(mem_dc)
            if screen_dc:
                win32_api.user32.ReleaseDC(None, screen_dc)
        except Exception:
            self._ready.set()

    def ensure_started(self) -> None:
        if not self._enabled:
            return
        with self._lock:
            if not self._started:
                self._started = True
                threading.Thread(target=self._run_loop, daemon=True).start()
        self._ready.wait(timeout=0.5)

    def pulse(self, sx: Optional[int], sy: Optional[int]) -> None:
        if not self._enabled or sx is None or sy is None:
            return
        try:
            self.ensure_started()
            if not self._hwnd or not self._thread_id:
                return
            if self._q.full():
                try:
                    self._q.get_nowait()
                except queue.Empty:
                    pass
            self._q.put_nowait((int(sx), int(sy)))
            win32_api.user32.PostThreadMessageW(self._thread_id, self.WM_PULSE, 0, 0)
        except Exception:
            pass


AGENT_CURSOR = _AgentCursorOverlay()
