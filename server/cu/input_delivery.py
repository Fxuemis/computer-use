"""Win32 child-HWND background messaging and verified SendInput delivery primitives."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import math
import time
from typing import Any, Dict, List, Optional, Tuple

import win32gui
import win32process

from .errors import SafetyPolicyError, TargetElevatedError
from . import win32_api
from . import security
from . import windows as _win_mod

def _send_inputs(inputs: List[win32_api.INPUT]) -> None:
    arr = (win32_api.INPUT * len(inputs))(*inputs)
    sent = win32_api.user32.SendInput(len(inputs), arr, ctypes.sizeof(win32_api.INPUT))
    if sent != len(inputs):
        err = win32_api.kernel32.GetLastError()
        raise OSError(f"SendInput sent {sent}/{len(inputs)} events (WinError {err}).")


def _screen_to_abs_virtual(sx: int, sy: int) -> Tuple[int, int]:
    vx = win32_api.user32.GetSystemMetrics(win32_api.SM_XVIRTUALSCREEN)
    vy = win32_api.user32.GetSystemMetrics(win32_api.SM_YVIRTUALSCREEN)
    vw = max(2, win32_api.user32.GetSystemMetrics(win32_api.SM_CXVIRTUALSCREEN))
    vh = max(2, win32_api.user32.GetSystemMetrics(win32_api.SM_CYVIRTUALSCREEN))
    ax = int(round((sx - vx) * 65535.0 / (vw - 1)))
    ay = int(round((sy - vy) * 65535.0 / (vh - 1)))
    return max(0, min(65535, ax)), max(0, min(65535, ay))


def _mouse_input(flags: int, sx: int = 0, sy: int = 0, mouse_data: int = 0) -> win32_api.INPUT:
    ax, ay = _screen_to_abs_virtual(sx, sy) if (flags & win32_api.MOUSEEVENTF_ABSOLUTE) else (0, 0)
    return win32_api.INPUT(
        type=win32_api.INPUT_MOUSE,
        mi=win32_api.MOUSEINPUT(
            dx=ax,
            dy=ay,
            mouseData=wt.DWORD(mouse_data & 0xFFFFFFFF),
            dwFlags=flags,
            time=0,
            dwExtraInfo=0,
        ),
    )


def _resolve_vk(token: str) -> int:
    clean = token.strip()
    low = clean.lower()
    policy = security._assert_policy_valid()
    if low in policy["blocked_keys"]:
        raise SafetyPolicyError(f"Safety policy forbids sending OS/Windows key '{clean}'.", code="blocked_key")
    if low in win32_api.KEYSYM_TO_VK:
        return win32_api.KEYSYM_TO_VK[low]
    if len(clean) == 1:
        vk_scan = win32_api.user32.VkKeyScanW(ord(clean))
        if vk_scan != -1 and (vk_scan & 0xFF) != 0xFF:
            return vk_scan & 0xFF
    raise ValueError(f"Unknown key token '{clean}'.")


def _kb_input(vk: int, key_up: bool = False) -> win32_api.INPUT:
    flags = win32_api.KEYEVENTF_KEYUP if key_up else 0
    if vk in win32_api.EXTENDED_VKS:
        flags |= win32_api.KEYEVENTF_EXTENDEDKEY
    scan = win32_api.user32.MapVirtualKeyW(vk, 0) & 0xFF
    return win32_api.INPUT(
        type=win32_api.INPUT_KEYBOARD,
        ki=win32_api.KEYBDINPUT(wVk=vk, wScan=scan, dwFlags=flags, time=0, dwExtraInfo=0),
    )


def _send_unicode_text(text: str) -> None:
    utf16 = text.encode("utf-16-le")
    code_units = [int.from_bytes(utf16[i:i + 2], "little") for i in range(0, len(utf16), 2)]
    events: List[win32_api.INPUT] = []
    for unit in code_units:
        events.append(win32_api.INPUT(type=win32_api.INPUT_KEYBOARD, ki=win32_api.KEYBDINPUT(wVk=0, wScan=unit, dwFlags=win32_api.KEYEVENTF_UNICODE, time=0, dwExtraInfo=0)))
        events.append(win32_api.INPUT(type=win32_api.INPUT_KEYBOARD, ki=win32_api.KEYBDINPUT(wVk=0, wScan=unit, dwFlags=win32_api.KEYEVENTF_UNICODE | win32_api.KEYEVENTF_KEYUP, time=0, dwExtraInfo=0)))
    if events:
        # Send in chunks to avoid giant SendInput batches.
        for i in range(0, len(events), 200):
            _send_inputs(events[i:i + 200])


_CTRL_VKS = {0x11, 0xA2, 0xA3}
_SHIFT_VKS = {0x10, 0xA0, 0xA1}
_ALT_VKS = {0x12, 0xA4, 0xA5}
_MODIFIER_VKS = _CTRL_VKS | _SHIFT_VKS | _ALT_VKS


def _is_descendant_or_same(hwnd: int, root_hwnd: int) -> bool:
    if not hwnd or not win32_api.user32.IsWindow(wt.HWND(hwnd)):
        return False
    if int(hwnd) == int(root_hwnd):
        return True
    try:
        root_at = win32_api.user32.GetAncestor(wt.HWND(hwnd), win32_api.GA_ROOT)
        return int(root_at or 0) == int(root_hwnd)
    except Exception:
        return False


def _child_window_at_screen_point(root_hwnd: int, sx: int, sy: int) -> int:
    cur = int(root_hwnd)
    flags = win32_api.CWP_SKIPINVISIBLE | win32_api.CWP_SKIPDISABLED | win32_api.CWP_SKIPTRANSPARENT
    for _ in range(16):
        pt = wt.POINT(int(sx), int(sy))
        if not win32_api.user32.ScreenToClient(wt.HWND(cur), ctypes.byref(pt)):
            break
        nxt = win32_api.user32.ChildWindowFromPointEx(wt.HWND(cur), pt, flags)
        nxt_int = int(nxt or 0)
        if not nxt_int or nxt_int == cur:
            break
        cur = nxt_int
    return cur


def _find_editable_child_hwnd(root_hwnd: int) -> Optional[int]:
    matches: List[int] = []

    def _cb(child_hwnd: int, _: int) -> bool:
        if not win32_api.user32.IsWindowVisible(wt.HWND(child_hwnd)) or not win32_api.user32.IsWindowEnabled(wt.HWND(child_hwnd)):
            return True
        cls_low = _win_mod._get_window_class(child_hwnd).lower()
        if cls_low in win32_api._EDIT_CHILD_CLASSES:
            matches.append(int(child_hwnd))
        return True

    try:
        win32gui.EnumChildWindows(root_hwnd, _cb, 0)
    except Exception:
        pass
    return matches[0] if matches else None


def _is_postmessage_safe(child_hwnd: int, root_framework: str) -> bool:
    if not child_hwnd or not win32_api.user32.IsWindow(wt.HWND(child_hwnd)):
        return False
    cls_low = _win_mod._get_window_class(child_hwnd).lower()
    if cls_low in win32_api._EDIT_CHILD_CLASSES:
        return True
    if cls_low in win32_api._POSTMESSAGE_UNSAFE_CLASSES:
        return False
    if root_framework in {"chromium", "uwp_winui"}:
        return cls_low in win32_api._WIN32_CONTROL_CLASSES
    return True


def _get_gui_focused_hwnd(hwnd: int) -> int:
    try:
        tid, _ = win32process.GetWindowThreadProcessId(int(hwnd))
        if not tid:
            return 0
        gti = win32_api.GUITHREADINFO()
        gti.cbSize = ctypes.sizeof(win32_api.GUITHREADINFO)
        if win32_api.user32.GetGUIThreadInfo(wt.DWORD(tid), ctypes.byref(gti)):
            return int(gti.hwndFocus or 0)
    except Exception:
        return 0
    return 0


def _get_global_gui_focused_hwnd() -> int:
    try:
        gti = win32_api.GUITHREADINFO()
        gti.cbSize = ctypes.sizeof(win32_api.GUITHREADINFO)
        if win32_api.user32.GetGUIThreadInfo(wt.DWORD(0), ctypes.byref(gti)):
            return int(gti.hwndFocus or 0)
    except Exception:
        return 0
    return 0


_NAV_ONLY_MODS = {0x10, 0xA0, 0xA1}


def _is_focus_navigation_only_chords(parsed_chords: List[List[int]]) -> bool:
    if not parsed_chords:
        return False
    for vks in parsed_chords:
        s = set(vks)
        if s <= ({0x09} | _NAV_ONLY_MODS) and 0x09 in s:
            continue
        if s == {0x1B}:
            continue
        return False
    return True


def _checked_post_message(
    target_hwnd: int,
    msg: int,
    wparam: int,
    lparam: int,
    *,
    action: str,
    window_id: int,
    info: Optional[Dict[str, Any]] = None,
) -> None:
    proc_name = str((info or {}).get("process_name") or "")
    child_cls = _win_mod._get_window_class(target_hwnd)
    if (info or {}).get("elevated") and not _win_mod._CURRENT_PROCESS_ELEVATED:
        raise TargetElevatedError(
            action=action,
            window_id=window_id or target_hwnd,
            process_name=proc_name,
            child_class=child_cls,
            reason="Target window runs with elevated (administrator) privileges (UIPI blocks PostMessageW).",
        )
    ctypes.set_last_error(0)
    ok = bool(win32_api.user32_err.PostMessageW(wt.HWND(target_hwnd), int(msg), wt.WPARAM(wparam), wt.LPARAM(lparam)))
    if not ok:
        err = ctypes.get_last_error()
        if err == win32_api.ERROR_ACCESS_DENIED:
            raise TargetElevatedError(
                action=action,
                window_id=window_id or target_hwnd,
                process_name=proc_name,
                child_class=child_cls,
                reason=f"PostMessageW(0x{msg:04X}) rejected by UIPI (ERROR_ACCESS_DENIED).",
            )
        raise RuntimeError(f"PostMessageW(0x{msg:04X}) failed for HWND {target_hwnd} (WinError {err}).")


def _pack_points_lparam(x: int, y: int) -> int:
    return ((int(y) & 0xFFFF) << 16) | (int(x) & 0xFFFF)


def _post_background_click(
    target_hwnd: int,
    sx: int,
    sy: int,
    button: str = "left",
    count: int = 1,
    window_id: int = 0,
    info: Optional[Dict[str, Any]] = None,
) -> None:
    btn = str(button).strip().lower()
    btn_map = {
        "left": (win32_api.WM_LBUTTONDOWN, win32_api.WM_LBUTTONUP, win32_api.WM_LBUTTONDBLCLK, win32_api.MK_LBUTTON),
        "l": (win32_api.WM_LBUTTONDOWN, win32_api.WM_LBUTTONUP, win32_api.WM_LBUTTONDBLCLK, win32_api.MK_LBUTTON),
        "right": (win32_api.WM_RBUTTONDOWN, win32_api.WM_RBUTTONUP, win32_api.WM_RBUTTONDBLCLK, win32_api.MK_RBUTTON),
        "r": (win32_api.WM_RBUTTONDOWN, win32_api.WM_RBUTTONUP, win32_api.WM_RBUTTONDBLCLK, win32_api.MK_RBUTTON),
        "middle": (win32_api.WM_MBUTTONDOWN, win32_api.WM_MBUTTONUP, win32_api.WM_MBUTTONDBLCLK, win32_api.MK_MBUTTON),
        "m": (win32_api.WM_MBUTTONDOWN, win32_api.WM_MBUTTONUP, win32_api.WM_MBUTTONDBLCLK, win32_api.MK_MBUTTON),
    }
    if btn not in btn_map:
        raise ValueError(f"Unsupported mouse_button '{btn}'. Use left, right, or middle.")
    down_msg, up_msg, dbl_msg, mk_flag = btn_map[btn]

    pt = wt.POINT(int(sx), int(sy))
    win32_api.user32.ScreenToClient(wt.HWND(target_hwnd), ctypes.byref(pt))
    lp = _pack_points_lparam(pt.x, pt.y)

    has_dblclks = bool(win32_api.user32.GetClassLongPtrW(wt.HWND(target_hwnd), win32_api.GCL_STYLE) & win32_api.CS_DBLCLKS)
    _checked_post_message(target_hwnd, win32_api.WM_MOUSEMOVE, 0, lp, action="click", window_id=window_id, info=info)
    for i in range(max(1, min(int(count), 3))):
        msg_down = dbl_msg if (i == 1 and has_dblclks) else down_msg
        _checked_post_message(target_hwnd, msg_down, mk_flag, lp, action="click", window_id=window_id, info=info)
        _checked_post_message(target_hwnd, up_msg, 0, lp, action="click", window_id=window_id, info=info)
        if i + 1 < count:
            time.sleep(0.01)


def _post_background_scroll(
    target_hwnd: int,
    sx: int,
    sy: int,
    scroll_x: int,
    scroll_y: int,
    window_id: int = 0,
    info: Optional[Dict[str, Any]] = None,
) -> None:
    # WM_MOUSEWHEEL / WM_MOUSEHWHEEL lParam uses screen coordinates.
    lp = _pack_points_lparam(sx, sy)
    if scroll_y != 0:
        delta = ctypes.c_short(-int(scroll_y)).value & 0xFFFF
        wp = delta << 16
        _checked_post_message(target_hwnd, win32_api.WM_MOUSEWHEEL, wp, lp, action="scroll", window_id=window_id, info=info)
    if scroll_x != 0:
        delta = ctypes.c_short(int(scroll_x)).value & 0xFFFF
        wp = delta << 16
        _checked_post_message(target_hwnd, win32_api.WM_MOUSEHWHEEL, wp, lp, action="scroll", window_id=window_id, info=info)


def _post_vk_stroke(
    target_hwnd: int,
    vk: int,
    window_id: int = 0,
    info: Optional[Dict[str, Any]] = None,
    action: str = "press_key",
) -> None:
    scan = win32_api.user32.MapVirtualKeyW(vk, 0) & 0xFF
    ext = (1 << 24) if vk in win32_api.EXTENDED_VKS else 0
    down_lp = 1 | (scan << 16) | ext
    up_lp = down_lp | (1 << 30) | (1 << 31)
    _checked_post_message(target_hwnd, win32_api.WM_KEYDOWN, vk, down_lp, action=action, window_id=window_id, info=info)
    if vk in {0x0D, 0x09, 0x08, 0x1B, 0x20}:
        _checked_post_message(target_hwnd, win32_api.WM_CHAR, vk, down_lp, action=action, window_id=window_id, info=info)
    elif (0x30 <= vk <= 0x39) or (0x41 <= vk <= 0x5A):
        ch = win32_api.user32.MapVirtualKeyW(vk, 2) & 0xFFFF
        if ch:
            ch_str = chr(ch).lower()
            _checked_post_message(
                target_hwnd, win32_api.WM_CHAR, ord(ch_str), down_lp, action=action, window_id=window_id, info=info
            )
    _checked_post_message(target_hwnd, win32_api.WM_KEYUP, vk, up_lp, action=action, window_id=window_id, info=info)


def _post_background_type(
    target_hwnd: int,
    text: str,
    clear_first: bool,
    press_enter: bool,
    window_id: int = 0,
    info: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str]:
    cls_low = _win_mod._get_window_class(target_hwnd).lower()
    if cls_low in win32_api._EDIT_CHILD_CLASSES:
        security._assert_not_elevated_for_sendmessage(target_hwnd, action="type_text", window_id=window_id, info=info)
        if clear_first:
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.EM_SETSEL, 0, -1)
            empty_buf = ctypes.create_unicode_buffer("")
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.EM_REPLACESEL, 1, ctypes.addressof(empty_buf))
        if text:
            edit_text = text.replace("\r\n", "\n").replace("\n", "\r\n")
            txt_buf = ctypes.create_unicode_buffer(edit_text)
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.EM_REPLACESEL, 1, ctypes.addressof(txt_buf))
        if press_enter:
            _post_vk_stroke(target_hwnd, 0x0D, window_id=window_id, info=info, action="type_text")
        return True, "win32_em_replacesel"

    if clear_first:
        return False, ""
    if text:
        utf16 = text.encode("utf-16-le")
        code_units = [int.from_bytes(utf16[i:i + 2], "little") for i in range(0, len(utf16), 2)]
        for unit in code_units:
            _checked_post_message(
                target_hwnd, win32_api.WM_CHAR, unit, 1, action="type_text", window_id=window_id, info=info
            )
    if press_enter:
        _post_vk_stroke(target_hwnd, 0x0D, window_id=window_id, info=info, action="type_text")
    return True, "win32_wm_char"


def _can_post_key_chord(target_hwnd: int, root_framework: str, vks: List[int]) -> bool:
    if not _is_postmessage_safe(target_hwnd, root_framework):
        return False
    mods = [v for v in vks if v in _MODIFIER_VKS]
    non_mods = [v for v in vks if v not in _MODIFIER_VKS]
    if len(non_mods) != 1:
        return False
    cls_low = _win_mod._get_window_class(target_hwnd).lower()
    if not mods:
        return True
    if all(m in _CTRL_VKS for m in mods) and cls_low in win32_api._EDIT_CHILD_CLASSES:
        return non_mods[0] in {0x41, 0x43, 0x58, 0x56, 0x5A}
    return False


def _post_background_key_chord(
    target_hwnd: int,
    vks: List[int],
    window_id: int = 0,
    info: Optional[Dict[str, Any]] = None,
) -> None:
    mods = [v for v in vks if v in _MODIFIER_VKS]
    non_mods = [v for v in vks if v not in _MODIFIER_VKS]
    vk = non_mods[0]
    if mods and all(m in _CTRL_VKS for m in mods):
        security._assert_not_elevated_for_sendmessage(target_hwnd, action="press_key", window_id=window_id, info=info)
        if vk == 0x41:
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.EM_SETSEL, 0, -1)
        elif vk == 0x43:
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.WM_COPY, 0, 0)
        elif vk == 0x58:
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.WM_CUT, 0, 0)
        elif vk == 0x56:
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.WM_PASTE, 0, 0)
        elif vk == 0x5A:
            win32_api.user32.SendMessageW(wt.HWND(target_hwnd), win32_api.WM_UNDO, 0, 0)
        return
    _post_vk_stroke(target_hwnd, vk, window_id=window_id, info=info, action="press_key")


def _post_background_drag(
    target_hwnd: int,
    sx1: int,
    sy1: int,
    sx2: int,
    sy2: int,
    duration_ms: int,
    window_id: int = 0,
    info: Optional[Dict[str, Any]] = None,
) -> None:
    pt1 = wt.POINT(int(sx1), int(sy1))
    pt2 = wt.POINT(int(sx2), int(sy2))
    win32_api.user32.ScreenToClient(wt.HWND(target_hwnd), ctypes.byref(pt1))
    win32_api.user32.ScreenToClient(wt.HWND(target_hwnd), ctypes.byref(pt2))

    steps = max(4, min(16, duration_ms // 8 if duration_ms > 0 else 8))
    step_sleep = (duration_ms / 1000.0 / steps) if duration_ms > 0 else 0.008

    lp1 = _pack_points_lparam(pt1.x, pt1.y)
    _checked_post_message(target_hwnd, win32_api.WM_MOUSEMOVE, 0, lp1, action="drag", window_id=window_id, info=info)
    _checked_post_message(target_hwnd, win32_api.WM_LBUTTONDOWN, win32_api.MK_LBUTTON, lp1, action="drag", window_id=window_id, info=info)
    for i in range(1, steps + 1):
        t = i / float(steps)
        eased = 0.5 - 0.5 * math.cos(math.pi * t)
        ix = int(round(pt1.x + (pt2.x - pt1.x) * eased))
        iy = int(round(pt1.y + (pt2.y - pt1.y) * eased))
        _checked_post_message(
            target_hwnd, win32_api.WM_MOUSEMOVE, win32_api.MK_LBUTTON, _pack_points_lparam(ix, iy), action="drag", window_id=window_id, info=info
        )
        if step_sleep > 0:
            time.sleep(step_sleep)
    lp2 = _pack_points_lparam(pt2.x, pt2.y)
    _checked_post_message(target_hwnd, win32_api.WM_LBUTTONUP, 0, lp2, action="drag", window_id=window_id, info=info)


def _parse_key_chord(chord_expr: str) -> List[int]:
    tokens = [t.strip() for t in chord_expr.split("+") if t.strip()]
    if not tokens:
        raise ValueError(f"Empty key chord in '{chord_expr}'.")
    vks = [_resolve_vk(t) for t in tokens]
    vk_set = set(vks)
    has_ctrl = bool(vk_set & {0x11, 0xA2, 0xA3})
    has_alt = bool(vk_set & {0x12, 0xA4, 0xA5})
    # Block Ctrl+Alt+Delete regardless of token spelling.
    if has_ctrl and has_alt and 0x2E in vk_set:
        raise SafetyPolicyError("Safety policy forbids sending Ctrl+Alt+Delete.", code="blocked_key")
    # Block Ctrl+Esc (Start menu) and Ctrl+Shift+Esc (Task Manager) regardless of spelling.
    if has_ctrl and 0x1B in vk_set:
        raise SafetyPolicyError("Safety policy forbids sending Ctrl+Esc / Ctrl+Shift+Esc.", code="blocked_key")
    return vks


def _send_key_chord(vks: List[int]) -> None:
    downs = [_kb_input(vk, key_up=False) for vk in vks]
    ups = [_kb_input(vk, key_up=True) for vk in reversed(vks)]
    _send_inputs(downs + ups)
