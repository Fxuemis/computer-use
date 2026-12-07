"""Desktop, process, elevation, Start Menu app, and window enumeration helpers."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import json
import os
import shutil
import subprocess
import threading
import time
import winreg
from typing import Any, Dict, List, Optional, Tuple

import psutil
import win32gui
import win32process

from .errors import SafetyPolicyError
from . import win32_api
from . import state
from . import security

START_APPS_CACHE: Tuple[float, List[Dict[str, str]]] = (0.0, [])
START_APPS_LOCK = threading.Lock()


def _current_desktop_name() -> str:
    hdesk = win32_api.user32.GetThreadDesktop(win32_api.kernel32.GetCurrentThreadId())
    if not hdesk:
        return ""
    buf = ctypes.create_unicode_buffer(256)
    needed = wt.DWORD(0)
    if win32_api.user32.GetUserObjectInformationW(hdesk, 2, buf, 512, ctypes.byref(needed)):
        return buf.value
    return ""


def _get_window_rect_extended(hwnd: int) -> Tuple[int, int, int, int]:
    rect = wt.RECT()
    hr = win32_api.dwmapi.DwmGetWindowAttribute(
        wt.HWND(hwnd), win32_api.DWMWA_EXTENDED_FRAME_BOUNDS, ctypes.byref(rect), ctypes.sizeof(rect)
    )
    if hr == 0:
        return rect.left, rect.top, rect.right, rect.bottom
    win32_api.user32.GetWindowRect(wt.HWND(hwnd), ctypes.byref(rect))
    return rect.left, rect.top, rect.right, rect.bottom


def _is_cloaked(hwnd: int) -> bool:
    cloaked = ctypes.c_int(0)
    hr = win32_api.dwmapi.DwmGetWindowAttribute(
        wt.HWND(hwnd), win32_api.DWMWA_CLOAKED, ctypes.byref(cloaked), ctypes.sizeof(cloaked)
    )
    return hr == 0 and cloaked.value != 0


def _query_pid_info(pid: int) -> Tuple[str, str]:
    now = time.time()
    with state._PID_CACHE_LOCK:
        cached = state.PID_INFO_CACHE.get(pid)
        if cached and (now - cached[0]) < 5.0:
            return cached[1], cached[2]

    exe_path = ""
    proc_name = ""
    h_proc = win32_api.kernel32.OpenProcess(0x1000, False, int(pid))
    if h_proc:
        try:
            buf = ctypes.create_unicode_buffer(512)
            size = wt.DWORD(512)
            if win32_api.kernel32.QueryFullProcessImageNameW(h_proc, 0, buf, ctypes.byref(size)):
                exe_path = buf.value
                proc_name = os.path.basename(exe_path)
        finally:
            win32_api.kernel32.CloseHandle(h_proc)

    if not proc_name:
        try:
            proc = psutil.Process(pid)
            proc_name = proc.name()
            try:
                exe_path = proc.exe()
            except Exception:
                exe_path = proc_name
        except Exception:
            pass

    with state._PID_CACHE_LOCK:
        if len(state.PID_INFO_CACHE) > 256:
            state.PID_INFO_CACHE.clear()
        state.PID_INFO_CACHE[pid] = (now, proc_name, exe_path)
    return proc_name, exe_path


def _resolve_process_info(hwnd: int) -> Tuple[int, str, str]:
    _, pid = win32process.GetWindowThreadProcessId(hwnd)
    proc_name, exe_path = _query_pid_info(pid)

    # Unwrap ApplicationFrameHost UWP wrapper windows when possible.
    if proc_name.lower() == "applicationframehost.exe":
        child_pids: List[int] = []

        def child_cb(child_hwnd: int, _: int) -> bool:
            _, cpid = win32process.GetWindowThreadProcessId(child_hwnd)
            if cpid and cpid != pid:
                child_pids.append(cpid)
                return False
            return True

        try:
            win32gui.EnumChildWindows(hwnd, child_cb, 0)
        except Exception:
            pass
        if child_pids:
            c_name, c_exe = _query_pid_info(child_pids[0])
            if c_name:
                pid, proc_name, exe_path = child_pids[0], c_name, c_exe

    return pid, proc_name, exe_path


def _get_window_class(hwnd: int) -> str:
    if not hwnd:
        return ""
    class_buf = ctypes.create_unicode_buffer(128)
    win32_api.user32.GetClassNameW(wt.HWND(hwnd), class_buf, 128)
    return class_buf.value


def _detect_window_framework(hwnd: int, cls_name: str, proc_name: str) -> str:
    cls_low = (cls_name or "").lower()
    proc_low = (proc_name or "").lower()

    if "chrome_widgetwin" in cls_low or "chrome_renderwidgethosthwnd" in cls_low:
        return "chromium"
    if cls_low in {"applicationframewindow", "windows.ui.core.corewindow"} or "winuidestopwindow" in cls_low or "winuidesktopwindow" in cls_low:
        return "uwp_winui"
    if cls_low.startswith("hwndwrapper["):
        return "wpf"
    if cls_low.startswith("qt") and ("qwindow" in cls_low or "icon" in cls_low):
        return "qt"

    child_classes: List[str] = []

    def _cb(child_hwnd: int, _: int) -> bool:
        c = _get_window_class(child_hwnd).lower()
        if c:
            child_classes.append(c)
        return len(child_classes) < 24

    try:
        win32gui.EnumChildWindows(hwnd, _cb, 0)
    except Exception:
        pass

    for c in child_classes:
        if "chrome_renderwidgethosthwnd" in c or "chrome_widgetwin" in c:
            return "chromium"
    for c in child_classes:
        if "windows.ui." in c or "applicationframeinputsinkwindow" in c or "desktopwindowcontentsource" in c:
            return "uwp_winui"
    for c in child_classes:
        if c.startswith("hwndwrapper["):
            return "wpf"
    for c in child_classes:
        if c.startswith("qt") and "qwindow" in c:
            return "qt"

    if proc_low in {"chrome.exe", "msedge.exe", "brave.exe", "electron.exe", "code.exe", "discord.exe", "slack.exe", "spotify.exe", "obsidian.exe"}:
        return "chromium"
    if cls_low:
        return "win32"
    return "unknown"


def _is_process_elevated(pid: int) -> bool:
    if not pid:
        return False
    ctypes.set_last_error(0)
    h_proc = win32_api.kernel32_err.OpenProcess(0x1000, False, int(pid))
    if not h_proc:
        return ctypes.get_last_error() == win32_api.ERROR_ACCESS_DENIED
    h_token = wt.HANDLE()
    try:
        ctypes.set_last_error(0)
        if not win32_api.advapi32_err.OpenProcessToken(h_proc, win32_api.TOKEN_QUERY, ctypes.byref(h_token)):
            return ctypes.get_last_error() == win32_api.ERROR_ACCESS_DENIED
        try:
            elevation = wt.DWORD(0)
            ret_len = wt.DWORD(0)
            ok = win32_api.advapi32_err.GetTokenInformation(
                h_token,
                win32_api.TOKEN_ELEVATION_CLASS,
                ctypes.byref(elevation),
                ctypes.sizeof(elevation),
                ctypes.byref(ret_len),
            )
            return bool(ok and elevation.value != 0)
        finally:
            win32_api.kernel32_err.CloseHandle(h_token)
    finally:
        win32_api.kernel32_err.CloseHandle(h_proc)


_CURRENT_PROCESS_ELEVATED = _is_process_elevated(os.getpid())


def _is_window_blocked(proc_name: str, cls_name: str, title: str) -> Tuple[bool, str]:
    policy = security._get_security_policy()
    if not policy.get("valid", True):
        return True, f"Security policy file is malformed ({policy.get('parse_error')}); failing closed."
    proc_low = (proc_name or "").strip().lower()
    cls_low = (cls_name or "").strip().lower()
    title_low = security._normalize_for_policy(title).lower()

    if proc_low in policy["blocked_process_names"]:
        return True, f"Safety policy blocks protected/terminal/host/password-manager app '{proc_name}'."

    if proc_low == "explorer.exe" and cls_low == "#32770" and title_low in security.RUN_DIALOG_TITLES:
        return True, "Safety policy blocks automating the Windows Run dialog."

    if proc_low in {"systemsettings.exe", "applicationframehost.exe"}:
        for kw in policy["system_settings_security_titles"]:
            kw_norm = security._normalize_for_policy(kw).lower()
            if kw_norm and kw_norm in title_low:
                return True, f"Safety policy blocks Windows security/accounts Settings pane '{title}'."

    for sub in policy["blocked_title_substrings"]:
        sub_norm = security._normalize_for_policy(sub).lower()
        if sub_norm and sub_norm in title_low:
            return True, f"Safety policy blocks window with protected title matching '{sub}'."

    return False, ""


def _describe_window(hwnd: int) -> Optional[Dict[str, Any]]:
    if not win32_api.user32.IsWindow(wt.HWND(hwnd)) or not win32_api.user32.IsWindowVisible(wt.HWND(hwnd)):
        return None
    if _is_cloaked(hwnd):
        return None

    length = win32_api.user32.GetWindowTextLengthW(wt.HWND(hwnd))
    title = ""
    if length > 0:
        buf = ctypes.create_unicode_buffer(length + 1)
        win32_api.user32.GetWindowTextW(wt.HWND(hwnd), buf, length + 1)
        title = buf.value

    if not title:
        return None

    cls_name = _get_window_class(hwnd)
    if cls_name in {"Progman", "WorkerW", "Shell_TrayWnd", "Shell_SecondaryTrayWnd"}:
        return None

    left, top, right, bottom = _get_window_rect_extended(hwnd)
    width = right - left
    height = bottom - top
    is_min = bool(win32_api.user32.IsIconic(wt.HWND(hwnd)))
    if not is_min and (width < 40 or height < 30):
        return None

    pid, proc_name, exe_path = _resolve_process_info(hwnd)
    dpi = win32_api.user32.GetDpiForWindow(wt.HWND(hwnd)) or 96
    blocked, block_reason = _is_window_blocked(proc_name, cls_name, title)
    elevated = _is_process_elevated(pid)
    framework = _detect_window_framework(hwnd, cls_name, proc_name)

    res: Dict[str, Any] = {
        "id": int(hwnd),
        "app": exe_path or proc_name or f"pid:{pid}",
        "process_name": proc_name,
        "pid": pid,
        "title": title,
        "window_class": cls_name,
        "framework": framework,
        "bounds": {"x": left, "y": top, "width": max(0, width), "height": max(0, height)},
        "dpi": dpi,
        "scale_factor": round(dpi / 96.0, 2),
        "is_minimized": is_min,
        "is_foreground": win32_api._get_foreground_hwnd() == int(hwnd),
        "elevated": elevated,
        "blocked_for_input": blocked,
    }
    if blocked:
        res["blocked_reason"] = block_reason
    return res


def _enumerate_windows() -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    seen: set[int] = set()

    def cb(hwnd: int, _: int) -> bool:
        h = int(hwnd or 0)
        if h and h not in seen:
            seen.add(h)
            info = _describe_window(h)
            if info is not None:
                results.append(info)
        return True

    win32_api.user32.EnumWindows(win32_api._WNDENUMPROC(cb), 0)
    return results


def _require_target_window(window_id: int) -> Dict[str, Any]:
    security._assert_policy_valid()
    if not win32_api.user32.IsWindow(wt.HWND(window_id)):
        raise ValueError(f"Window id {window_id} is no longer open; refresh with list_windows/list_apps.")
    info = _describe_window(window_id)
    if info is None:
        # Allow minimized windows with valid PID lookup when rehydrating.
        pid, proc_name, exe_path = _resolve_process_info(window_id)
        if not proc_name:
            raise ValueError(f"Window id {window_id} could not be inspected; refresh with list_windows.")
        left, top, right, bottom = _get_window_rect_extended(window_id)
        cls_name = _get_window_class(window_id)
        title = win32gui.GetWindowText(window_id) or ""
        framework = _detect_window_framework(window_id, cls_name, proc_name)
        blocked, block_reason = _is_window_blocked(proc_name, cls_name, title)
        info = {
            "id": int(window_id),
            "app": exe_path or proc_name,
            "process_name": proc_name,
            "pid": pid,
            "title": title,
            "window_class": cls_name,
            "framework": framework,
            "bounds": {"x": left, "y": top, "width": max(0, right - left), "height": max(0, bottom - top)},
            "dpi": win32_api.user32.GetDpiForWindow(wt.HWND(window_id)) or 96,
            "is_minimized": bool(win32_api.user32.IsIconic(wt.HWND(window_id))),
            "is_foreground": win32_api._get_foreground_hwnd() == int(window_id),
            "elevated": _is_process_elevated(pid),
            "blocked_for_input": blocked,
            "blocked_reason": block_reason,
        }
    if info.get("blocked_for_input"):
        raise SafetyPolicyError(
            str(info.get("blocked_reason") or f"Safety policy blocks automating '{info.get('process_name')}'."),
            window_id=window_id,
            process_name=str(info.get("process_name") or ""),
        )
    return info


def _get_start_apps() -> List[Dict[str, str]]:
    global START_APPS_CACHE
    with START_APPS_LOCK:
        now = time.time()
        if now - START_APPS_CACHE[0] < 60.0 and START_APPS_CACHE[1]:
            return START_APPS_CACHE[1]

        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; Get-StartApps | Select-Object Name,AppID | ConvertTo-Json -Compress",
        ]
        try:
            out = subprocess.check_output(
                cmd, text=True, encoding="utf-8", errors="replace", timeout=8, creationflags=creationflags
            )
            parsed = json.loads(out) if out.strip() else []
            if isinstance(parsed, dict):
                parsed = [parsed]
            apps = [
                {"displayName": item.get("Name", ""), "appId": item.get("AppID", "")}
                for item in parsed
                if item.get("AppID")
            ]
            START_APPS_CACHE = (now, apps)
            return apps
        except Exception:
            return START_APPS_CACHE[1]


def _get_window_title(hwnd: int) -> str:
    length = win32_api.user32.GetWindowTextLengthW(wt.HWND(hwnd))
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 1)
    win32_api.user32.GetWindowTextW(wt.HWND(hwnd), buf, length + 1)
    return buf.value


def _resolve_exe_path(app: str) -> Optional[str]:
    if os.path.exists(app):
        return app
    found = shutil.which(app)
    if found:
        return found
    base = os.path.basename(app)
    candidates = [base] if base.lower().endswith(".exe") else [base, f"{base}.exe"]
    for root_key in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        for name in candidates:
            sub = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}"
            try:
                with winreg.OpenKey(root_key, sub) as key:
                    val, _ = winreg.QueryValueEx(key, "")
                    if val:
                        cleaned = str(val).strip().strip('"')
                        if os.path.exists(cleaned):
                            return cleaned
            except OSError:
                continue
    return None


def _match_start_app(app: str) -> Optional[Dict[str, str]]:
    clean = app.strip().lower()
    if not clean:
        return None
    for sa in _get_start_apps():
        app_id = str(sa.get("appId") or "")
        disp = str(sa.get("displayName") or "")
        if app_id.lower() == clean or disp.lower() == clean:
            return sa
    return None
