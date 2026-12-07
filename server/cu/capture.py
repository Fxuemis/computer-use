"""Window activation, PrintWindow/WGC capture, SoM annotation, WinRT OCR, and text resolution."""

from __future__ import annotations

import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import io
import re
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

import win32con
import win32gui
import win32ui
from PIL import Image, ImageDraw, ImageFont, ImageGrab

from .errors import BackgroundUnavailableError
from . import win32_api
from . import state
from . import ipc
from . import security
from . import windows as _win_mod

_SCREENSHOT_LOCK = threading.Lock()
_SCREENSHOT_HISTORY: Optional[Deque[Path]] = None


def _activate_hwnd(hwnd: int) -> None:
    if win32_api.user32.IsIconic(wt.HWND(hwnd)):
        win32_api.user32.ShowWindow(wt.HWND(hwnd), win32con.SW_RESTORE)
        time.sleep(0.025)

    fg = win32_api._get_foreground_hwnd()
    if fg == int(hwnd):
        return

    fg_tid = win32_api.user32.GetWindowThreadProcessId(wt.HWND(fg), None) if fg else 0
    cur_tid = win32_api.kernel32.GetCurrentThreadId()
    attached = False
    try:
        if fg_tid and fg_tid != cur_tid:
            attached = bool(win32_api.user32.AttachThreadInput(cur_tid, fg_tid, True))
        win32_api.user32.BringWindowToTop(wt.HWND(hwnd))
        win32_api.user32.SetForegroundWindow(wt.HWND(hwnd))
    finally:
        if attached:
            win32_api.user32.AttachThreadInput(cur_tid, fg_tid, False)

    deadline = time.perf_counter() + 0.040
    while win32_api._get_foreground_hwnd() != int(hwnd) and time.perf_counter() < deadline:
        time.sleep(0.005)


def _init_screenshot_history() -> Deque[Path]:
    global _SCREENSHOT_HISTORY
    with _SCREENSHOT_LOCK:
        if _SCREENSHOT_HISTORY is not None:
            return _SCREENSHOT_HISTORY
        if state.SCREENSHOT_DIR.exists():
            files = sorted(
                (p for p in state.SCREENSHOT_DIR.iterdir() if p.suffix.lower() in {".png", ".jpg", ".jpeg"}),
                key=lambda p: p.stat().st_mtime,
            )
            while len(files) > state.MAX_CACHED_PNGS:
                stale = files.pop(0)
                try:
                    stale.unlink()
                except Exception:
                    pass
            _SCREENSHOT_HISTORY = deque(files)
        else:
            _SCREENSHOT_HISTORY = deque()
        return _SCREENSHOT_HISTORY


def _record_and_prune_screenshot(out_path: Path) -> None:
    hist = _init_screenshot_history()
    with _SCREENSHOT_LOCK:
        hist.append(out_path)
        while len(hist) > state.MAX_CACHED_PNGS:
            stale = hist.popleft()
            try:
                if stale != out_path:
                    stale.unlink(missing_ok=True)
            except Exception:
                pass


def _image_fingerprint(im: Image.Image) -> str:
    thumb = im.resize((64, 64), Image.Resampling.NEAREST).convert("L")
    return hashlib.blake2b(thumb.tobytes(), digest_size=8).hexdigest()


def _is_valid_capture(im: Optional[Image.Image]) -> bool:
    """Reject all-black or uniform/flat blank frames from PrintWindow/WGC across all pixels."""
    if im is None or im.width < 1 or im.height < 1:
        return False
    ext = im.getextrema()
    if isinstance(ext, tuple) and ext and isinstance(ext[0], (int, float)):
        ext = [ext]
    has_non_black = any(hi > 0 for _, hi in ext)
    has_contrast = any((hi - lo) >= 3 for lo, hi in ext)
    return has_non_black and has_contrast


def _capture_print_window(
    hwnd: int, wr: wt.RECT, el: int, et: int, er: int, eb: int
) -> Optional[Image.Image]:
    rw = max(1, wr.right - wr.left)
    rh = max(1, wr.bottom - wr.top)
    hwnd_dc = win32gui.GetWindowDC(hwnd)
    mfc_dc = win32ui.CreateDCFromHandle(hwnd_dc)
    save_dc = mfc_dc.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    try:
        bmp.CreateCompatibleBitmap(mfc_dc, rw, rh)
        save_dc.SelectObject(bmp)
        ok = win32_api.user32.PrintWindow(wt.HWND(hwnd), wt.HDC(save_dc.GetSafeHdc()), win32_api.PW_RENDERFULLCONTENT)
        if ok:
            bmpinfo = bmp.GetInfo()
            bmpstr = bmp.GetBitmapBits(True)
            full_im = Image.frombuffer(
                "RGB", (bmpinfo["bmWidth"], bmpinfo["bmHeight"]), bmpstr, "raw", "BGRX", 0, 1
            )
            crop_l = max(0, el - wr.left)
            crop_t = max(0, et - wr.top)
            crop_r = min(full_im.width, max(crop_l + 1, er - wr.left))
            crop_b = min(full_im.height, max(crop_t + 1, eb - wr.top))
            cropped = full_im.crop((crop_l, crop_t, crop_r, crop_b))
            if _is_valid_capture(cropped):
                return cropped
    finally:
        win32gui.DeleteObject(bmp.GetHandle())
        save_dc.DeleteDC()
        mfc_dc.DeleteDC()
        win32gui.ReleaseDC(hwnd, hwnd_dc)
    return None


def _capture_wgc_window(
    hwnd: int, wr: wt.RECT, el: int, et: int, er: int, eb: int
) -> Tuple[Optional[Image.Image], bool]:
    raw_im, res = ipc.CAPTURE_SHM.capture_window(hwnd, timeout_ms=800)
    if raw_im is None:
        return None, False
    stale = bool(res.get("frame_cached"))
    rw = max(1, wr.right - wr.left)
    rh = max(1, wr.bottom - wr.top)
    ew = max(1, er - el)
    eh = max(1, eb - et)
    if abs(raw_im.width - rw) <= 4 and abs(raw_im.height - rh) <= 4:
        crop_l = max(0, el - wr.left)
        crop_t = max(0, et - wr.top)
        crop_r = min(raw_im.width, max(crop_l + 1, er - wr.left))
        crop_b = min(raw_im.height, max(crop_t + 1, eb - wr.top))
        cropped = raw_im.crop((crop_l, crop_t, crop_r, crop_b))
    elif raw_im.width >= ew and raw_im.height >= eh and (raw_im.width != ew or raw_im.height != eh):
        cropped = raw_im.crop((0, 0, ew, eh))
    else:
        cropped = raw_im
    if _is_valid_capture(cropped):
        return cropped, stale
    return None, False


def _capture_window_image_ex(
    hwnd: int,
    allow_foreground_fallback: bool = True,
    capture_backend: str = "auto",
) -> Tuple[Image.Image, Tuple[int, int, int, int], str, bool]:
    backend = (capture_backend or "auto").strip().lower()
    if backend not in win32_api.VALID_CAPTURE_BACKENDS:
        raise ValueError(f"Unsupported capture_backend '{capture_backend}'. Use auto, print_window, or wgc.")

    wr = wt.RECT()
    win32_api.user32.GetWindowRect(wt.HWND(hwnd), ctypes.byref(wr))
    el, et, er, eb = _win_mod._get_window_rect_extended(hwnd)
    ew = max(1, er - el)
    eh = max(1, eb - et)

    if backend == "wgc":
        im, stale = _capture_wgc_window(hwnd, wr, el, et, er, eb)
        if im is not None:
            return im, (el, et, im.width, im.height), "wgc", stale
        im = _capture_print_window(hwnd, wr, el, et, er, eb)
        if im is not None:
            return im, (el, et, im.width, im.height), "print_window", False
    elif backend == "print_window":
        im = _capture_print_window(hwnd, wr, el, et, er, eb)
        if im is not None:
            return im, (el, et, im.width, im.height), "print_window", False
    else:
        im = _capture_print_window(hwnd, wr, el, et, er, eb)
        if im is not None:
            return im, (el, et, im.width, im.height), "print_window", False
        im, stale = _capture_wgc_window(hwnd, wr, el, et, er, eb)
        if im is not None:
            return im, (el, et, im.width, im.height), "wgc", stale

    if not allow_foreground_fallback:
        _, proc_name, _ = _win_mod._resolve_process_info(hwnd)
        cls_name = _win_mod._get_window_class(hwnd)
        fw = _win_mod._detect_window_framework(hwnd, cls_name, proc_name)
        raise BackgroundUnavailableError(
            action="capture",
            window_id=hwnd,
            process_name=proc_name,
            framework=fw,
            child_class=cls_name,
            reason="Non-intrusive window capture (PrintWindow/WGC) returned no readable surface in background.",
        )

    if win32_api._get_foreground_hwnd() != int(hwnd):
        _activate_hwnd(hwnd)
    im = ImageGrab.grab(bbox=(el, et, el + ew, et + eh), all_screens=True).convert("RGB")
    return im, (el, et, ew, eh), "foreground_grab", False


def _capture_window_image(
    hwnd: int,
    allow_foreground_fallback: bool = True,
    capture_backend: str = "auto",
) -> Tuple[Image.Image, Tuple[int, int, int, int], str]:
    im, bounds, backend, _ = _capture_window_image_ex(
        hwnd,
        allow_foreground_fallback=allow_foreground_fallback,
        capture_backend=capture_backend,
    )
    return im, bounds, backend


def _annotate_screenshot(
    display_im: Image.Image,
    ox: int,
    oy: int,
    pw: int,
    ph: int,
    elements: Optional[Dict[int, Dict[str, Any]]] = None,
    ocr_lines: Optional[List[Dict[str, Any]]] = None,
) -> Image.Image:
    """Draw Set-of-Mark numbered bounding boxes onto a copy of display_im."""
    out = display_im.copy()
    draw = ImageDraw.Draw(out)
    sx_scale = out.width / float(max(1, pw))
    sy_scale = out.height / float(max(1, ph))
    font = ImageFont.load_default()

    boxes: List[Tuple[str, int, int, int, int, Tuple[int, int, int]]] = []
    interactive_types = {
        "Button", "Edit", "CheckBox", "RadioButton", "ComboBox",
        "ListItem", "MenuItem", "TabItem", "Slider", "Hyperlink", "TreeItem",
    }

    if elements:
        for idx in sorted(elements.keys()):
            el = elements[idx]
            rect = el.get("rect")
            if not rect or len(rect) != 4:
                continue
            ctype = el.get("control_type", "")
            patterns = el.get("patterns") or []
            if ctype not in interactive_types and not patterns:
                continue
            x0 = int(round((rect[0] - ox) * sx_scale))
            y0 = int(round((rect[1] - oy) * sy_scale))
            x1 = int(round((rect[2] - ox) * sx_scale))
            y1 = int(round((rect[3] - oy) * sy_scale))
            if x1 <= x0 + 2 or y1 <= y0 + 2:
                continue
            if x1 < 0 or y1 < 0 or x0 >= out.width or y0 >= out.height:
                continue
            boxes.append((f"[{idx}]", max(0, x0), max(0, y0), min(out.width - 1, x1), min(out.height - 1, y1), (220, 38, 38)))
            if len(boxes) >= 60:
                break

    if not boxes and ocr_lines:
        for ln in ocr_lines[:60]:
            rect = ln.get("rect")
            if not rect or len(rect) != 4:
                continue
            x0 = int(round(rect[0] * sx_scale))
            y0 = int(round(rect[1] * sy_scale))
            x1 = int(round(rect[2] * sx_scale))
            y1 = int(round(rect[3] * sy_scale))
            if x1 <= x0 + 2 or y1 <= y0 + 2:
                continue
            boxes.append((f"[O{ln.get('index', '?')}]", max(0, x0), max(0, y0), min(out.width - 1, x1), min(out.height - 1, y1), (37, 99, 235)))

    for label, x0, y0, x1, y1, color in boxes:
        draw.rectangle([x0, y0, x1, y1], outline=color, width=2)
        tw = len(label) * 6 + 6
        th = 13
        ly0 = max(0, y0 - th)
        lx1 = min(out.width - 1, x0 + tw)
        draw.rectangle([x0, ly0, lx1, ly0 + th], fill=color)
        draw.text((x0 + 3, ly0 + 1), label, fill=(255, 255, 255), font=font)

    return out


def _save_screenshot(
    hwnd: int,
    raw_im: Optional[Image.Image] = None,
    bounds: Optional[Tuple[int, int, int, int]] = None,
    image_format: str = "jpeg",
    jpeg_quality: int = 82,
    annotate: bool = False,
    elements: Optional[Dict[int, Dict[str, Any]]] = None,
    ocr_lines: Optional[List[Dict[str, Any]]] = None,
    fingerprint: Optional[str] = None,
) -> Tuple[state.ScreenshotRecord, str, str]:
    if raw_im is None or bounds is None:
        raw_im, bounds, _ = _capture_window_image(hwnd)
    ox, oy, pw, ph = bounds
    fp = fingerprint or _image_fingerprint(raw_im)

    display_im = raw_im
    if max(raw_im.width, raw_im.height) > state.MAX_SCREENSHOT_DIM:
        scale = state.MAX_SCREENSHOT_DIM / float(max(raw_im.width, raw_im.height))
        new_size = (max(1, int(round(raw_im.width * scale))), max(1, int(round(raw_im.height * scale))))
        display_im = raw_im.resize(new_size, Image.Resampling.BILINEAR)

    if annotate:
        display_im = _annotate_screenshot(display_im, ox, oy, pw, ph, elements=elements, ocr_lines=ocr_lines)

    fmt_norm = (image_format or "jpeg").strip().lower()
    use_png = fmt_norm == "png"
    ext = "png" if use_png else "jpg"
    mime_type = "image/png" if use_png else "image/jpeg"

    state.SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
    sid = f"shot_{int(time.time() * 1000)}_{uuid.uuid4().hex[:8]}"
    out_path = state.SCREENSHOT_DIR / f"{sid}.{ext}"

    buf = io.BytesIO()
    if use_png:
        display_im.save(buf, format="PNG", compress_level=1)
    else:
        rgb_im = display_im if display_im.mode == "RGB" else display_im.convert("RGB")
        rgb_im.save(buf, format="JPEG", quality=max(40, min(int(jpeg_quality), 95)), subsampling=0)

    img_bytes = buf.getvalue()
    out_path.write_bytes(img_bytes)
    _record_and_prune_screenshot(out_path)

    record = state.ScreenshotRecord(
        screenshot_id=sid,
        window_id=hwnd,
        origin_x=ox,
        origin_y=oy,
        pixel_width=pw,
        pixel_height=ph,
        image_width=display_im.width,
        image_height=display_im.height,
        path=str(out_path),
        created_at=time.time(),
        mime_type=mime_type,
        fingerprint=fp,
    )
    b64_img = base64.b64encode(img_bytes).decode("ascii")
    return record, b64_img, mime_type


def _is_cjk(ch: str) -> bool:
    code = ord(ch)
    return (0x2E80 <= code <= 0x9FFF) or (0xF900 <= code <= 0xFAFF) or (0xFF00 <= code <= 0xFFEF)


def _norm_text(text: str) -> str:
    s = re.sub(r"\s+", " ", (text or "").strip().lower())
    out: List[str] = []
    for i, ch in enumerate(s):
        if ch == " " and i > 0 and i + 1 < len(s):
            if _is_cjk(s[i - 1]) or _is_cjk(s[i + 1]):
                continue
        out.append(ch)
    return "".join(out)


def _inspect_uia_with_breaker(
    hwnd: int,
    process_name: str = "",
    max_nodes: int = 250,
    max_depth: int = 14,
) -> Dict[str, Any]:
    key = state._uia_breaker_key(process_name, hwnd)
    is_open, remaining = state._is_uia_circuit_open(key)
    if is_open:
        return {
            "ok": False,
            "code": "uia_circuit_open",
            "circuit_open": True,
            "error": f"UIA circuit breaker open for '{key}' ({remaining:.1f}s left); degrading to OCR.",
        }
    t0 = time.perf_counter()
    res = ipc.UIA.call({"op": "inspect", "hwnd": int(hwnd), "maxNodes": int(max_nodes), "maxDepth": int(max_depth)})
    elapsed = (time.perf_counter() - t0) * 1000.0
    if res.get("ok"):
        state._record_uia_success(key, float(res.get("elapsed_ms") or elapsed))
    elif win32_api.user32.IsWindow(wt.HWND(hwnd)):
        state._record_uia_failure(key, str(res.get("error") or "UIA inspect failed"))
    return res


def _run_ocr_on_image(
    hwnd: int,
    raw_im: Image.Image,
    ox: int,
    oy: int,
    scale: float = 1.0,
    crop_box: Optional[Tuple[int, int, int, int]] = None,
    max_dim: int = 2900,
    ocr_lang: Optional[str] = None,
) -> Dict[str, Any]:
    cx0, cy0 = 0, 0
    work_im = raw_im
    if crop_box is not None:
        cx0 = max(0, min(raw_im.width - 1, int(crop_box[0])))
        cy0 = max(0, min(raw_im.height - 1, int(crop_box[1])))
        cx1 = max(cx0 + 1, min(raw_im.width, int(crop_box[2])))
        cy1 = max(cy0 + 1, min(raw_im.height, int(crop_box[3])))
        work_im = raw_im.crop((cx0, cy0, cx1, cy1))

    eff_scale = 1.0
    if scale > 1.0:
        eff_scale = min(scale, float(max_dim) / float(max(1, work_im.width, work_im.height)))
        if eff_scale > 1.05:
            nw = max(1, int(round(work_im.width * eff_scale)))
            nh = max(1, int(round(work_im.height * eff_scale)))
            work_im = work_im.resize((nw, nh), Image.Resampling.BILINEAR)
        else:
            eff_scale = 1.0

    # Primary fast path: zero-disk shared memory transfer.
    res = ipc.OCR_SHM.run_ocr(work_im, ipc.OCR, lang=ocr_lang)
    if not res.get("ok"):
        # Legacy disk BMP fallback if shared memory fails for any reason.
        state.OCR_TMP_DIR.mkdir(parents=True, exist_ok=True)
        tmp_bmp = state.OCR_TMP_DIR / f"ocr_{hwnd}_{threading.get_ident()}.bmp"
        work_im.save(str(tmp_bmp), format="BMP")
        try:
            payload: Dict[str, Any] = {"op": "ocr", "path": str(tmp_bmp)}
            if ocr_lang and str(ocr_lang).strip():
                payload["lang"] = str(ocr_lang).strip()
            res = ipc.OCR.call(payload)
        finally:
            try:
                tmp_bmp.unlink()
            except Exception:
                pass

    if not res.get("ok"):
        return res

    norm_lines: List[Dict[str, Any]] = []
    for line in res.get("lines", []):
        lrect = line.get("rect") or [0, 0, 0, 0]
        rx0 = cx0 + int(round(lrect[0] / eff_scale))
        ry0 = cy0 + int(round(lrect[1] / eff_scale))
        rx1 = cx0 + int(round(lrect[2] / eff_scale))
        ry1 = cy0 + int(round(lrect[3] / eff_scale))
        words_scaled: List[Dict[str, Any]] = []
        for w in line.get("words", []):
            wr = w.get("rect") or [0, 0, 0, 0]
            words_scaled.append({
                "text": w.get("text", ""),
                "rect": [
                    cx0 + int(round(wr[0] / eff_scale)),
                    cy0 + int(round(wr[1] / eff_scale)),
                    cx0 + int(round(wr[2] / eff_scale)),
                    cy0 + int(round(wr[3] / eff_scale)),
                ],
            })
        cx = int(round((rx0 + rx1) / 2.0))
        cy = int(round((ry0 + ry1) / 2.0))
        norm_lines.append({
            "index": line.get("index"),
            "text": line.get("text", ""),
            "rect": [rx0, ry0, rx1, ry1],
            "cx": cx,
            "cy": cy,
            "sx": ox + cx,
            "sy": oy + cy,
            "words": words_scaled,
        })

    res["lines"] = norm_lines
    res["width"] = raw_im.width
    res["height"] = raw_im.height
    return res


def _format_ocr_block(
    ocr_res: Dict[str, Any],
    pw: int,
    ph: int,
    shot: Optional[state.ScreenshotRecord],
) -> Dict[str, Any]:
    if not ocr_res.get("ok"):
        return {"error": ocr_res.get("error", "OCR failed")}
    sx_scale = (shot.image_width / float(max(1, pw))) if shot else 1.0
    sy_scale = (shot.image_height / float(max(1, ph))) if shot else 1.0
    lines = ocr_res.get("lines", [])
    compact_lines: List[str] = []
    for ln in lines[:80]:
        ix = int(round(ln["cx"] * sx_scale))
        iy = int(round(ln["cy"] * sy_scale))
        txt = ln["text"].replace("\r", " ").replace("\n", " ")
        compact_lines.append(f'[O{ln["index"]}] "{txt}" @({ix},{iy})')
    out: Dict[str, Any] = {
        "language": ocr_res.get("language", ""),
        "elapsed_ms": ocr_res.get("elapsed_ms", 0),
        "line_count": len(lines),
        "truncated": len(lines) > 80,
        "text_map": security._wrap_untrusted_ui_text("\n".join(compact_lines)) if compact_lines else "",
    }
    if ocr_res.get("requested_language"):
        out["requested_language"] = ocr_res["requested_language"]
    if ocr_res.get("requested_lang_fallback"):
        out["requested_lang_fallback"] = True
    return out


def _in_region(sx: int, sy: int, ox: int, oy: int, pw: int, ph: int, region: Optional[str]) -> bool:
    if not region:
        return True
    r = region.strip().lower()
    rx = (sx - ox) / float(max(1, pw))
    ry = (sy - oy) / float(max(1, ph))
    if r == "left":
        return rx <= 0.45
    if r == "right":
        return rx >= 0.55
    if r == "top":
        return ry <= 0.35
    if r == "bottom":
        return ry >= 0.65
    if r == "center":
        return 0.2 <= rx <= 0.8 and 0.2 <= ry <= 0.8
    return True


def _match_word_span_rect(line: Dict[str, Any], norm_q: str, exact: bool) -> Optional[Tuple[int, int, int, int]]:
    line_norm = _norm_text(line.get("text", ""))
    if exact:
        if line_norm != norm_q:
            return None
        r = line["rect"]
        return r[0], r[1], r[2], r[3]
    if norm_q not in line_norm:
        return None
    words = line.get("words") or []
    if not words:
        r = line["rect"]
        return r[0], r[1], r[2], r[3]
    best_span: Optional[Tuple[int, Tuple[int, int, int, int]]] = None
    n = len(words)
    for i in range(n):
        acc = ""
        x0, y0, x1, y1 = 10**9, 10**9, -10**9, -10**9
        for j in range(i, n):
            w = words[j]
            wt_txt = w.get("text", "")
            if acc and wt_txt and not _is_cjk(acc[-1]) and not _is_cjk(wt_txt[0]):
                acc += " " + wt_txt
            else:
                acc += wt_txt
            wr = w["rect"]
            x0, y0 = min(x0, wr[0]), min(y0, wr[1])
            x1, y1 = max(x1, wr[2]), max(y1, wr[3])
            if norm_q in _norm_text(acc):
                span_len = j - i + 1
                if best_span is None or span_len < best_span[0]:
                    best_span = (span_len, (x0, y0, x1, y1))
                break
    if best_span is not None:
        return best_span[1]
    r = line["rect"]
    return r[0], r[1], r[2], r[3]


def _maybe_mark_slow_uia(obs: state.WindowObservation, uia_res: Dict[str, Any], elapsed_ms: float) -> None:
    elements = uia_res.get("elements", []) or []
    named_count = sum(1 for el in elements if (el.get("name") or "").strip())
    if named_count < 5 and elapsed_ms > 500.0:
        obs.uia_slow_until = time.time() + 5.0


def _store_uia_observation(obs: state.WindowObservation, uia_res: Dict[str, Any]) -> None:
    with state._OBS_LOCK:
        elements = {int(el["index"]): el for el in uia_res.get("elements", []) if "index" in el}
        obs.elements = elements
        tokens: Dict[str, Dict[str, Any]] = {}
        for el in elements.values():
            tok = el.get("token")
            if tok:
                tokens[str(tok)] = el
                obs.known_tokens[str(tok)] = el
        obs.tokens = tokens
        while len(obs.known_tokens) > state.MAX_KNOWN_TOKENS:
            oldest_key = next(iter(obs.known_tokens))
            del obs.known_tokens[oldest_key]


def _normalize_delivery_mode(raw: Any) -> str:
    mode = "background" if raw is None else str(raw).strip().lower()
    if not mode:
        mode = "background"
    if mode not in win32_api.VALID_DELIVERY_MODES:
        raise ValueError(f"Unsupported delivery_mode '{raw}'. Use background, auto, or foreground.")
    return mode


def _normalize_capture_backend(raw: Any) -> str:
    backend = "auto" if raw is None else str(raw).strip().lower()
    if not backend:
        backend = "auto"
    if backend not in win32_api.VALID_CAPTURE_BACKENDS:
        raise ValueError(f"Unsupported capture_backend '{raw}'. Use auto, print_window, or wgc.")
    return backend


def _find_text_in_window(
    hwnd: int,
    query: str,
    exact: bool = False,
    match_index: int = 0,
    region: Optional[str] = None,
    use_uia: bool = True,
    use_ocr: bool = True,
    pre_captured: Optional[Tuple[Image.Image, Tuple[int, int, int, int], str]] = None,
    allow_foreground_fallback: bool = True,
    capture_backend: str = "auto",
    ocr_lang: Optional[str] = None,
    process_name: str = "",
) -> Optional[Dict[str, Any]]:
    norm_q = _norm_text(query)
    if not norm_q:
        raise ValueError("'text' query cannot be empty.")

    ox, oy, er, eb = _win_mod._get_window_rect_extended(hwnd)
    pw, ph = max(1, er - ox), max(1, eb - oy)
    obs = state._ensure_obs(hwnd)

    def collect_uia_matches(elements: Dict[int, Dict[str, Any]]) -> List[Dict[str, Any]]:
        found: List[Dict[str, Any]] = []
        for idx in sorted(elements.keys()):
            el = elements[idx]
            rect = el.get("rect")
            if not rect or len(rect) != 4:
                continue
            cand = _norm_text(el.get("name", ""))
            if not cand:
                continue
            matched = (cand == norm_q) if exact else (norm_q in cand)
            if not matched:
                continue
            sx = int(round((rect[0] + rect[2]) / 2.0))
            sy = int(round((rect[1] + rect[3]) / 2.0))
            if _in_region(sx, sy, ox, oy, pw, ph, region):
                found.append({
                    "source": "uia",
                    "matched_text": el.get("name", ""),
                    "element_index": idx,
                    "element_token": el.get("token"),
                    "screen_x": sx,
                    "screen_y": sy,
                })
        return found

    def collect_ocr_matches(lines: List[Dict[str, Any]], cap_ox: int, cap_oy: int) -> List[Dict[str, Any]]:
        found: List[Dict[str, Any]] = []
        for ln in lines:
            span = _match_word_span_rect(ln, norm_q, exact)
            if span is None:
                continue
            cx = int(round((span[0] + span[2]) / 2.0))
            cy = int(round((span[1] + span[3]) / 2.0))
            sx, sy = cap_ox + cx, cap_oy + cy
            if _in_region(sx, sy, cap_ox, cap_oy, pw, ph, region):
                found.append({
                    "source": "ocr",
                    "matched_text": ln.get("text", ""),
                    "screen_x": sx,
                    "screen_y": sy,
                })
        return found

    def pick_match(cands: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not cands:
            return None
        try:
            return cands[match_index]
        except IndexError:
            return None

    # 1. Fast path: check cached UIA or cached OCR first.
    if use_uia and obs.elements:
        m = pick_match(collect_uia_matches(obs.elements))
        if m:
            return m
    if use_ocr and obs.ocr_lines:
        m = pick_match(collect_ocr_matches(obs.ocr_lines, obs.ocr_origin[0], obs.ocr_origin[1]))
        if m:
            return m

    # 2. Live parallel refresh: capture image for 1x OCR + run UIA if requested and not suppressed.
    raw_im: Optional[Image.Image] = None
    cap_ox, cap_oy, cap_pw, cap_ph = ox, oy, pw, ph
    uia_fut = None
    uia_t0 = time.perf_counter()
    if use_uia and not obs.elements and time.time() >= obs.uia_slow_until:
        uia_fut = state._submit_with_ctx(_inspect_uia_with_breaker, hwnd, process_name, 250, 14)

    if use_ocr:
        if pre_captured is not None:
            raw_im, (cap_ox, cap_oy, cap_pw, cap_ph), fp = pre_captured
        else:
            raw_im, (cap_ox, cap_oy, cap_pw, cap_ph), cap_be = _capture_window_image(
                hwnd, allow_foreground_fallback=allow_foreground_fallback, capture_backend=capture_backend
            )
            obs.capture_backend = cap_be
            fp = _image_fingerprint(raw_im)
        obs.last_fingerprint = fp
        ox, oy, pw, ph = cap_ox, cap_oy, cap_pw, cap_ph
        ocr_res = _run_ocr_on_image(hwnd, raw_im, cap_ox, cap_oy, scale=1.0, ocr_lang=ocr_lang)
        if ocr_res.get("ok"):
            obs.ocr_lines = ocr_res.get("lines", [])
            obs.ocr_origin = (cap_ox, cap_oy)
            obs.ocr_size = (cap_pw, cap_ph)
            m = pick_match(collect_ocr_matches(obs.ocr_lines, cap_ox, cap_oy))
            if m:
                return m

    if uia_fut is not None:
        uia_res = uia_fut.result()
        uia_elapsed = (time.perf_counter() - uia_t0) * 1000.0
        if uia_res.get("ok"):
            _store_uia_observation(obs, uia_res)
            _maybe_mark_slow_uia(obs, uia_res, float(uia_res.get("elapsed_ms", uia_elapsed)))
            m = pick_match(collect_uia_matches(obs.elements))
            if m:
                return m

    # 3. Smart upscaled OCR fallback for small UI labels.
    if use_ocr and raw_im is not None:
        w, h = raw_im.width, raw_im.height
        reg = region.strip().lower() if region else ""
        if reg == "left":
            passes: List[Tuple[float, Optional[Tuple[int, int, int, int]], int]] = [
                (2.0, (0, 0, int(w * 0.45), h), 2400)
            ]
        elif reg == "right":
            passes = [(2.0, (int(w * 0.55), 0, w, h), 2400)]
        elif reg == "top":
            passes = [(2.0, (0, 0, w, int(h * 0.35)), 2400)]
        elif reg == "bottom":
            passes = [(2.0, (0, int(h * 0.65), w, h), 2400)]
        elif reg == "center":
            passes = [(2.0, (int(w * 0.2), int(h * 0.2), int(w * 0.8), int(h * 0.8)), 2400)]
        else:
            # Single full-frame 1.8x pass first (fast via shared memory), then left+top high-res tiles only if still missed.
            passes = [
                (1.8, None, 2400),
                (2.5, (0, 0, int(w * 0.36), h), 2400),
                (2.5, (0, 0, w, int(h * 0.32)), 2400),
            ]
        for sc, box, mdim in passes:
            ocr_hi = _run_ocr_on_image(
                hwnd, raw_im, cap_ox, cap_oy, scale=sc, crop_box=box, max_dim=mdim, ocr_lang=ocr_lang
            )
            if ocr_hi.get("ok"):
                hi_lines = ocr_hi.get("lines", [])
                m = pick_match(collect_ocr_matches(hi_lines, cap_ox, cap_oy))
                if m:
                    m["source"] = "ocr_upscaled" if box is None else "ocr_tile"
                    return m

    return None


def _resolve_element_ref(
    hwnd: int,
    element_index: Optional[int],
    element_token: Optional[str],
) -> Tuple[Optional[Dict[str, Any]], Optional[List[int]], Optional[str]]:
    with state._OBS_LOCK:
        obs = state.OBSERVATIONS.get(hwnd)
        if element_index is not None:
            idx = int(element_index)
            if not obs or idx not in obs.elements:
                raise ValueError(
                    f"element_index={idx} is not in cached UIA observation for window {hwnd}; "
                    "call get_window_state(include_text=true) first."
                )
            el = obs.elements[idx]
            return el, el.get("runtime_id"), el.get("token")

        if element_token is not None:
            tok = str(element_token).strip()
            if not tok:
                raise ValueError("'element_token' cannot be empty.")
            if obs:
                if tok in obs.tokens:
                    el = obs.tokens[tok]
                    return el, el.get("runtime_id"), tok
                if tok in obs.known_tokens:
                    el = obs.known_tokens[tok]
                    return el, el.get("runtime_id"), tok
            return None, None, tok

    return None, None, None


def _resolve_screen_point(
    hwnd: int,
    x: Optional[float],
    y: Optional[float],
    element_index: Optional[int],
    screenshot_id: Optional[str],
    element_token: Optional[str] = None,
) -> Tuple[int, int]:
    obs = state._get_obs(hwnd)

    if element_index is not None or element_token is not None:
        el, _, _ = _resolve_element_ref(hwnd, element_index, element_token)
        if el is None:
            raise ValueError(
                f"Element reference ({element_index or element_token}) has no cached coordinates; "
                "call get_window_state(include_text=true) first."
            )
        rect = el.get("rect")
        if not rect or len(rect) != 4:
            raise ValueError(f"Element ({element_index or element_token}) has no bounding rectangle.")
        return int(round((rect[0] + rect[2]) / 2.0)), int(round((rect[1] + rect[3]) / 2.0))

    if x is None or y is None:
        raise ValueError("Provide element_index, element_token, or both x and y.")

    if screenshot_id is not None:
        if not obs or not obs.screenshot or obs.screenshot.screenshot_id != screenshot_id:
            raise ValueError(
                f"screenshot_id '{screenshot_id}' is stale or missing for window {hwnd}; "
                "capture a fresh state with get_window_state."
            )
        shot = obs.screenshot
        if x < 0 or y < 0 or x > shot.image_width or y > shot.image_height:
            raise ValueError(
                f"Coordinates ({x}, {y}) are outside screenshot bounds ({shot.image_width}x{shot.image_height})."
            )
        sx = shot.origin_x + int(round(x * shot.pixel_width / float(shot.image_width)))
        sy = shot.origin_y + int(round(y * shot.pixel_height / float(shot.image_height)))
        return sx, sy

    el, et, er, eb = _win_mod._get_window_rect_extended(hwnd)
    w = max(1, er - el)
    h = max(1, eb - et)
    if x < 0 or y < 0 or x > w or y > h:
        raise ValueError(f"Coordinates ({x}, {y}) are outside window bounds ({w}x{h}).")
    return el + int(round(x)), et + int(round(y))
