"""Fail-closed security policy, password guards, confirmation nonces, and untrusted UI text wrapping."""

from __future__ import annotations

import ctypes.wintypes as wt
import json
import os
import re
import secrets
import threading
import time
import unicodedata
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import win32gui
import win32process

from .errors import ConfirmationRequiredError, SafetyPolicyError, TargetElevatedError
from . import win32_api
from . import state
from . import ipc
from . import windows as _win_mod
from . import capture
from . import input_delivery

BLOCKED_PROCESS_NAMES = {
    "lockapp.exe",
    "logonui.exe",
    "consent.exe",
    "credentialuibroker.exe",
    "sechealthui.exe",
    "msascui.exe",
    "smartscreen.exe",
    "windowsterminal.exe",
    "wt.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "antigravity.exe",
    "codex.exe",
    "taskmgr.exe",
    "regedit.exe",
    "mmc.exe",
    "mstsc.exe",
    "keepass.exe",
    "keepassxc.exe",
    "bitwarden.exe",
    "1password.exe",
    "dashlane.exe",
    "enpass.exe",
    "lastpass.exe",
    "roboform.exe",
}


DEFAULT_BLOCKED_TITLE_SUBSTRINGS = [
    "user account control",
    "用户帐户控制",
    "使用者帳戶控制",
    "ユーザー アカウント制御",
    "windows security",
    "windows 安全中心",
    "windows 安全性",
    "windows セキュリティ",
    "keepass",
    "bitwarden",
    "1password",
    "lastpass",
    "dashlane",
    "enpass",
]


SYSTEM_SETTINGS_SECURITY_TITLES = [
    "windows update",
    "windows 更新",
    "windows 安全",
    "windows 安全性",
    "windows セキュリティ",
    "accounts",
    "账户",
    "帳戶",
    "アカウント",
    "privacy",
    "隐私",
    "隱私權",
    "プライバシー",
    "security",
    "安全性",
    "セキュリティ",
    "sign-in",
    "登录选项",
    "登入選項",
    "サインイン オプション",
    "password",
    "密码",
    "密碼",
    "パスワード",
]


DEFAULT_HIGH_RISK_KEYWORDS = [
    "delete",
    "remove",
    "erase",
    "destroy",
    "send",
    "submit",
    "pay",
    "purchase",
    "buy",
    "checkout",
    "transfer",
    "install",
    "uninstall",
    "format",
    "reset",
    # Simplified Chinese
    "删除",
    "移除",
    "发送",
    "提交",
    "支付",
    "付款",
    "购买",
    "转账",
    "安装",
    "卸载",
    "格式化",
    "重置",
    # Traditional Chinese
    "刪除",
    "發送",
    "傳送",
    "送出",
    "購買",
    "轉帳",
    "轉賬",
    "安裝",
    "解除安裝",
    "卸載",
    "重設",
    "清除",
    "抹除",
    "銷毀",
    # Japanese
    "削除",
    "消去",
    "送信",
    "提出",
    "支払",
    "購入",
    "送金",
    "振込",
    "インストール",
    "アンインストール",
    "フォーマット",
    "初期化",
    "リセット",
]


RUN_DIALOG_TITLES = {"run", "运行", "執行", "ファイル名を指定して実行"}


GENERIC_CONFIRM_BUTTON_LABELS = {
    "ok",
    "yes",
    "continue",
    "confirm",
    "proceed",
    "accept",
    "agree",
    "allow",
    "确定",
    "確定",
    "是",
    "继续",
    "繼續",
    "确认",
    "確認",
    "允许",
    "允許",
    "同意",
    "はい",
    "続行",
    "続ける",
    "実行",
    "許可",
}


CLICKABLE_CONTROL_TYPES = frozenset({"Button", "SplitButton", "MenuItem", "Hyperlink"})


def _normalize_for_policy(text: str) -> str:
    raw = unicodedata.normalize("NFKC", str(text or ""))
    return "".join(
        ch for ch in raw
        if unicodedata.category(ch) != "Cf" and ch != "\u180e"
    ).strip()


def _split_identifier_tokens(raw: str) -> str:
    if not raw:
        return ""
    sep = re.sub(r"[_\-.:/]+", " ", str(raw))
    return re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", sep).strip()


BLOCKED_LAUNCH_EXTENSIONS = {
    ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".ps1", ".psm1", ".msi", ".msp", ".scr", ".com", ".hta", ".reg",
    ".inf", ".cpl", ".msc", ".lnk", ".pif",
}


BLOCKED_LAUNCH_INTERPRETERS = {
    "python.exe", "pythonw.exe", "py.exe", "node.exe", "deno.exe", "bun.exe",
    "ruby.exe", "perl.exe", "php.exe", "java.exe", "javaw.exe",
    "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
    "msiexec.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "sc.exe",
    "net.exe", "net1.exe", "wmic.exe", "bash.exe", "wsl.exe", "ssh.exe",
    "curl.exe", "tar.exe", "forfiles.exe", "pcalua.exe", "hh.exe", "control.exe",
    "mmc.exe", "regedit.exe", "taskmgr.exe", "mstsc.exe", "cmd.exe",
    "powershell.exe", "pwsh.exe", "windowsterminal.exe", "wt.exe", "conhost.exe",
}


BLOCKED_KEY_TOKENS = {
    "win",
    "lwin",
    "rwin",
    "windows",
    "meta",
    "meta_l",
    "meta_r",
    "super",
    "super_l",
    "super_r",
    "os",
    "cmd",
    "command",
}


_POLICY_CACHE_LOCK = threading.Lock()
_POLICY_CACHE_SIG: Any = None
_POLICY_CACHE: Tuple[str, Any, Dict[str, Any]] = ("", None, {})


def _get_security_policy() -> Dict[str, Any]:
    """Load merged additive security policy from COMPUTER_USE_POLICY_PATH or plugin policy.json."""
    global _POLICY_CACHE
    path_str = os.environ.get("COMPUTER_USE_POLICY_PATH") or str(state.DEFAULT_POLICY_PATH)
    path = Path(path_str)
    stat_sig: Any = None
    try:
        if path.is_file():
            st = path.stat()
            stat_sig = (st.st_mtime_ns, st.st_size)
    except Exception as exc:
        stat_sig = ("stat_error", str(exc))

    with _POLICY_CACHE_LOCK:
        cached_path, cached_sig, cached_data = _POLICY_CACHE
        if cached_path == path_str and cached_sig == stat_sig and cached_data:
            return cached_data

        procs = set(BLOCKED_PROCESS_NAMES)
        titles = list(DEFAULT_BLOCKED_TITLE_SUBSTRINGS)
        sys_titles = list(SYSTEM_SETTINGS_SECURITY_TITLES)
        risks = list(DEFAULT_HIGH_RISK_KEYWORDS)
        blocked_keys = set(BLOCKED_KEY_TOKENS)
        allowed_launch_apps: set[str] = set()
        allowed_launch_arg_apps: set[str] = set()
        require_confirm = True
        valid = True
        parse_error = ""
        warnings: List[str] = []

        def _norm_allow_entry(val: str) -> str:
            s = str(val).strip()
            if not s:
                return ""
            if "\\" in s or "/" in s:
                return os.path.normcase(os.path.realpath(s)).lower()
            return s.lower()

        if isinstance(stat_sig, tuple) and len(stat_sig) == 2 and stat_sig[0] == "stat_error":
            valid = False
            parse_error = str(stat_sig[1])
        elif stat_sig is not None:
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(raw, dict):
                    valid = False
                    parse_error = f"Security policy root must be a JSON object, got {type(raw).__name__}."
                else:
                    if raw.get("override_defaults"):
                        warnings.append("override_defaults=true ignored; security policy is strictly additive-only.")
                    if "blocked_process_names" in raw and isinstance(raw["blocked_process_names"], list):
                        custom_procs = {str(p).strip().lower() for p in raw["blocked_process_names"] if str(p).strip()}
                        procs = procs | custom_procs
                    if "blocked_title_substrings" in raw and isinstance(raw["blocked_title_substrings"], list):
                        custom_titles = [str(t).strip().lower() for t in raw["blocked_title_substrings"] if str(t).strip()]
                        titles = list(dict.fromkeys(titles + custom_titles))
                    if "system_settings_security_titles" in raw and isinstance(raw["system_settings_security_titles"], list):
                        custom_sys = [str(t).strip().lower() for t in raw["system_settings_security_titles"] if str(t).strip()]
                        sys_titles = list(dict.fromkeys(sys_titles + custom_sys))
                    if "high_risk_keywords" in raw and isinstance(raw["high_risk_keywords"], list):
                        custom_risks = [str(k).strip() for k in raw["high_risk_keywords"] if str(k).strip()]
                        risks = list(dict.fromkeys(risks + custom_risks))
                    if "blocked_keys" in raw and isinstance(raw["blocked_keys"], list):
                        custom_keys = {str(k).strip().lower() for k in raw["blocked_keys"] if str(k).strip()}
                        blocked_keys = blocked_keys | custom_keys
                    if "allowed_launch_apps" in raw and isinstance(raw["allowed_launch_apps"], list):
                        allowed_launch_apps = {
                            norm for x in raw["allowed_launch_apps"] if (norm := _norm_allow_entry(str(x)))
                        }
                    if "allowed_launch_arg_apps" in raw and isinstance(raw["allowed_launch_arg_apps"], list):
                        allowed_launch_arg_apps = {
                            norm for x in raw["allowed_launch_arg_apps"] if (norm := _norm_allow_entry(str(x)))
                        }
                    if "require_confirmation_for_high_risk" in raw:
                        if raw["require_confirmation_for_high_risk"] is False:
                            warnings.append(
                                "require_confirmation_for_high_risk=false ignored; security policy is strictly additive-only."
                            )
                        require_confirm = True
            except Exception as exc:
                valid = False
                parse_error = f"{type(exc).__name__}: {exc}"

        policy = {
            "policy_path": path_str,
            "policy_file_loaded": stat_sig is not None and isinstance(stat_sig, tuple) and len(stat_sig) == 2 and isinstance(stat_sig[0], int),
            "valid": valid,
            "parse_error": parse_error,
            "warnings": warnings,
            "blocked_process_names": procs,
            "blocked_title_substrings": titles,
            "system_settings_security_titles": sys_titles,
            "high_risk_keywords": risks,
            "blocked_keys": blocked_keys,
            "allowed_launch_apps": allowed_launch_apps,
            "allowed_launch_arg_apps": allowed_launch_arg_apps,
            "require_confirmation_for_high_risk": require_confirm,
        }
        _POLICY_CACHE = (path_str, stat_sig, policy)
        return policy


def _assert_policy_valid(policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    pol = policy or _get_security_policy()
    if not pol.get("valid", True):
        raise SafetyPolicyError(
            f"Security policy file '{pol.get('policy_path')}' is malformed ({pol.get('parse_error')}); failing closed.",
            code="policy_error",
        )
    return pol


CONFIRM_NONCE_TTL_SECONDS = 60.0
_CONFIRM_LOCK = threading.Lock()
_CONFIRM_NONCES: Dict[str, Dict[str, Any]] = {}


def _canonical_confirm_action(action: str) -> str:
    a = _normalize_for_policy(action).lower().replace("-", "_").replace(" ", "_")
    return a or "action"


def _canonical_confirm_label(label: str) -> str:
    return re.sub(r"\s+", " ", _normalize_for_policy(label)).lower()


def _prune_expired_nonces_locked(now: float) -> None:
    expired = [k for k, v in _CONFIRM_NONCES.items() if now > float(v.get("expires_at", 0.0))]
    for k in expired:
        _CONFIRM_NONCES.pop(k, None)
    if len(_CONFIRM_NONCES) >= 512:
        oldest = sorted(_CONFIRM_NONCES.items(), key=lambda kv: float(kv[1].get("expires_at", 0.0)))
        for k, _ in oldest[:128]:
            _CONFIRM_NONCES.pop(k, None)


def _issue_confirmation_nonce(
    window_id: int,
    action: str,
    target_key: str,
    target_label: str,
    matched_keyword: str,
) -> str:
    now = time.monotonic()
    tok = f"cu_conf_{secrets.token_urlsafe(18)}"
    with _CONFIRM_LOCK:
        _prune_expired_nonces_locked(now)
        _CONFIRM_NONCES[tok] = {
            "window_id": int(window_id),
            "action": _canonical_confirm_action(action),
            "target_key": str(target_key or ""),
            "label_norm": _canonical_confirm_label(target_label),
            "matched_keyword": str(matched_keyword or ""),
            "expires_at": now + CONFIRM_NONCE_TTL_SECONDS,
        }
    return tok


def _validate_and_consume_confirmation(
    confirmation_token: Optional[str],
    *,
    window_id: int,
    action: str,
    target_key: str,
    target_label: str,
) -> Tuple[bool, str]:
    tok = str(confirmation_token or "").strip()
    if not tok:
        return False, "Missing confirmation_token; obtain one from a confirmation_required error first."
    now = time.monotonic()
    with _CONFIRM_LOCK:
        _prune_expired_nonces_locked(now)
        entry = _CONFIRM_NONCES.get(tok)
        if entry is None:
            return False, "Confirmation token is invalid, expired, or has already been used."
        if int(entry["window_id"]) != int(window_id):
            return False, "Confirmation token window_id mismatch."
        if entry["action"] != _canonical_confirm_action(action):
            return False, "Confirmation token action mismatch."
        exp_tkey = str(entry["target_key"] or "")
        got_tkey = str(target_key or "")
        if exp_tkey != got_tkey:
            return False, "Confirmation token target mismatch."
        exp_lbl = str(entry["label_norm"] or "")
        got_lbl = _canonical_confirm_label(target_label)
        if exp_lbl != got_lbl:
            return False, "Confirmation token target label mismatch."
        _CONFIRM_NONCES.pop(tok, None)
        return True, ""


def _enforce_or_consume_confirmation(
    *,
    confirmed: bool,
    confirmation_token: Optional[str],
    window_id: int,
    action: str,
    target_key: str,
    target_label: str,
    matched_keyword: str,
    process_name: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> None:
    det = dict(details or {})
    if confirmed:
        ok, reason = _validate_and_consume_confirmation(
            confirmation_token,
            window_id=window_id,
            action=action,
            target_key=target_key,
            target_label=target_label,
        )
        if ok:
            return
        det["confirmation_error"] = reason
    nonce = _issue_confirmation_nonce(window_id, action, target_key, target_label, matched_keyword)
    raise ConfirmationRequiredError(
        action=action,
        target_label=target_label,
        matched_keyword=matched_keyword,
        window_id=window_id,
        process_name=process_name,
        confirmation_token=nonce,
        details=det,
    )


def _wrap_untrusted_ui_text(text: str) -> str:
    """Wrap screen-derived UI/OCR text with a random-nonce tag to reduce prompt-injection risk."""
    if not text:
        return ""
    tag = f"untrusted_ui_text_{secrets.token_hex(4)}"
    safe = re.sub(
        r"</\s*untrusted_ui_text[^>]*>",
        lambda m: m.group(0).replace("</", "<\\/"),
        str(text),
        flags=re.IGNORECASE,
    )
    return f"<{tag}>\n{safe}\n</{tag}>"


def _copy_window_with_wrapped_title(w: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(w)
    if out.get("title"):
        out["title"] = _wrap_untrusted_ui_text(str(out["title"]))
    return out


def _wrap_match_dict(match: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(match)
    if out.get("matched_text"):
        out["matched_text"] = _wrap_untrusted_ui_text(str(out["matched_text"]))
    return out


def _wrap_if_unwrapped(val: Any) -> Any:
    if not isinstance(val, str) or not val:
        return val
    if re.match(r"^<untrusted_ui_text_[0-9a-f]{8}>\n", val):
        return val
    return _wrap_untrusted_ui_text(val)


def _sanitize_untrusted_dict(data: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(data)
    for k in ("name", "target_label", "matched_text", "title", "previous_title"):
        if out.get(k):
            out[k] = _wrap_if_unwrapped(str(out[k]))
    if isinstance(out.get("resolved"), dict):
        res_copy = dict(out["resolved"])
        if res_copy.get("name"):
            res_copy["name"] = _wrap_if_unwrapped(str(res_copy["name"]))
        out["resolved"] = res_copy
    return out


def _ensure_point_belongs_to_target(hwnd: int, target_pid: int, sx: int, sy: int) -> None:
    capture._activate_hwnd(hwnd)
    pt_hwnd = int(win32_api.user32.WindowFromPoint(wt.POINT(sx, sy)) or 0)
    if not pt_hwnd:
        raise RuntimeError(f"No window found at target screen coordinate ({sx}, {sy}); re-observe first.")
    root_at_pt = int(win32_api.user32.GetAncestor(wt.HWND(pt_hwnd), win32_api.GA_ROOT) or 0) or pt_hwnd
    if root_at_pt != int(hwnd):
        _, pt_pid = win32process.GetWindowThreadProcessId(root_at_pt)
        if pt_pid != target_pid:
            raise RuntimeError(
                f"Point ({sx}, {sy}) is currently covered by another process window (HWND {root_at_pt}); "
                "re-capture window state with get_window_state before retrying."
            )


def _ensure_foreground_belongs_to_target(window_id: int, info: Dict[str, Any], action: str) -> None:
    """Verify foreground activation reached target window/process before hardware SendInput."""
    fg = win32_api._get_foreground_hwnd()
    if not fg:
        if (_win_mod._current_desktop_name() or "").strip().lower() == "default":
            raise RuntimeError(
                f"Target window {window_id} did not acquire foreground focus (no active foreground window); "
                f"refusing blind foreground SendInput for '{action}'."
            )
        return
    fg_root = int(win32_api.user32.GetAncestor(wt.HWND(fg), win32_api.GA_ROOT) or 0) or fg
    if fg == int(window_id) or fg_root == int(window_id):
        return
    fg_pid, fg_proc, _ = _win_mod._resolve_process_info(fg_root)
    fg_cls = _win_mod._get_window_class(fg_root)
    fg_title = _win_mod._get_window_title(fg_root)
    blocked, block_reason = _win_mod._is_window_blocked(fg_proc, fg_cls, fg_title)
    if blocked:
        raise SafetyPolicyError(
            block_reason or f"Foreground focus remained on blocked window '{fg_proc}'; refusing SendInput.",
            code="blocked_by_policy",
            window_id=window_id,
            process_name=fg_proc,
        )
    target_pid = int(info.get("pid") or 0)
    if not target_pid or fg_pid != target_pid:
        raise RuntimeError(
            f"Target window {window_id} did not acquire foreground focus "
            f"(active foreground HWND {fg_root} belongs to '{fg_proc or fg_pid}'); "
            f"refusing blind foreground SendInput for '{action}'."
        )


def _is_win32_password_edit(hwnd: int) -> bool:
    if not hwnd or not win32_api.user32.IsWindow(wt.HWND(hwnd)):
        return False
    cls_low = _win_mod._get_window_class(hwnd).lower()
    if cls_low not in win32_api._EDIT_CHILD_CLASSES:
        return False
    try:
        style = int(win32_api._GetWindowLongPtr(wt.HWND(hwnd), win32_api.GWL_STYLE))
        return bool(style & win32_api.ES_PASSWORD)
    except Exception:
        return True


def _assert_focused_not_password(
    window_id: int,
    info: Dict[str, Any],
    *,
    global_focus: bool = False,
) -> None:
    proc_name = str(info.get("process_name") or "")
    gui_focus_hwnd = input_delivery._get_gui_focused_hwnd(window_id)
    if gui_focus_hwnd and _is_win32_password_edit(gui_focus_hwnd):
        raise SafetyPolicyError(
            "Refusing input into a Win32 ES_PASSWORD focused control.",
            code="password_field_blocked",
            window_id=window_id,
            process_name=proc_name,
        )
    if global_focus:
        global_gui_hwnd = input_delivery._get_global_gui_focused_hwnd()
        if global_gui_hwnd and _is_win32_password_edit(global_gui_hwnd):
            raise SafetyPolicyError(
                "Refusing foreground input into a globally focused Win32 ES_PASSWORD control.",
                code="password_field_blocked",
                window_id=window_id,
                process_name=proc_name,
            )
    res = ipc.UIA.call({"op": "inspect_focused", "hwnd": window_id})
    if not res.get("ok"):
        raise SafetyPolicyError(
            f"Failing closed: could not verify focused control is not a password field ({res.get('error') or res.get('code') or 'uia_unavailable'}).",
            code="password_field_blocked",
            window_id=window_id,
            process_name=proc_name,
        )
    if (res.get("found") and res.get("is_password")) or (
        global_focus and (res.get("is_password") or res.get("global_focused_is_password"))
    ):
        raise SafetyPolicyError(
            "Refusing input into a UIA password field.",
            code="password_field_blocked",
            window_id=window_id,
            process_name=proc_name,
        )


def _match_high_risk_keyword(label: str, keywords: Optional[List[str]] = None) -> Optional[str]:
    text = _normalize_for_policy(label)
    if not text:
        return None
    kw_list = keywords if keywords is not None else _get_security_policy()["high_risk_keywords"]
    for raw_kw in kw_list:
        kw = _normalize_for_policy(str(raw_kw))
        if not kw:
            continue
        if re.fullmatch(r"[A-Za-z0-9_]+", kw):
            if re.search(rf"\b{re.escape(kw)}\b", text, re.IGNORECASE):
                return kw
        elif kw.lower() in text.lower():
            return kw
    return None


def _clean_button_confirm_label(label: str) -> str:
    norm = re.sub(r"\s+", " ", _normalize_for_policy(label)).strip().lower()
    norm = re.sub(r"\s*\(&?[a-z0-9]\)$", "", norm)
    norm = norm.lstrip("&").strip(" .:!?。")
    return norm


def _collect_dialog_context_text(window_id: int) -> str:
    chunks: List[str] = []
    cls_low = _win_mod._get_window_class(window_id).lower()
    if cls_low == "#32770":
        def _cb(child_hwnd: int, _: int) -> bool:
            try:
                if _win_mod._get_window_class(child_hwnd).lower() == "static":
                    txt = win32gui.GetWindowText(child_hwnd) or ""
                    if txt.strip():
                        chunks.append(txt.strip())
            except Exception:
                pass
            return True
        try:
            win32gui.EnumChildWindows(window_id, _cb, 0)
        except Exception:
            pass
    with state._OBS_LOCK:
        obs = state.OBSERVATIONS.get(window_id)
        if obs and obs.elements:
            for el in obs.elements.values():
                if el.get("control_type") in {"Text", "Document"}:
                    nm = str(el.get("name") or "").strip()
                    if nm and len(chunks) < 20:
                        chunks.append(nm)
    return " ".join(chunks)


def _assess_target_risk(
    window_id: int,
    label: str,
    *,
    automation_id: str = "",
    control_type: str = "",
    win_title: str = "",
    keywords: Optional[List[str]] = None,
) -> Tuple[Optional[str], str]:
    kw_list = keywords if keywords is not None else _get_security_policy()["high_risk_keywords"]
    clean_lbl = _normalize_for_policy(label)
    if clean_lbl:
        matched = _match_high_risk_keyword(clean_lbl, kw_list)
        if matched:
            return matched, label

    clean_aid = _normalize_for_policy(automation_id)
    if clean_aid:
        matched_aid = _match_high_risk_keyword(_split_identifier_tokens(clean_aid), kw_list)
        if matched_aid:
            return matched_aid, label or f"automation_id:{clean_aid}"

    confirm_clean = _clean_button_confirm_label(label)
    if confirm_clean and confirm_clean in GENERIC_CONFIRM_BUTTON_LABELS:
        w_title = win_title or _win_mod._get_window_title(window_id)
        title_kw = _match_high_risk_keyword(w_title, kw_list)
        if title_kw:
            return f"{confirm_clean}+{title_kw}", f"{label} [window: {w_title}]"
        ctx_text = _collect_dialog_context_text(window_id)
        if ctx_text:
            ctx_kw = _match_high_risk_keyword(ctx_text, kw_list)
            if ctx_kw:
                return f"{confirm_clean}+{ctx_kw}", f"{label} [dialog: {w_title}]"

    if not clean_lbl and control_type in CLICKABLE_CONTROL_TYPES:
        w_title = win_title or _win_mod._get_window_title(window_id)
        title_kw = _match_high_risk_keyword(w_title, kw_list)
        if title_kw:
            return title_kw, f"unnamed_{control_type} [window: {w_title}]"

    return None, label


def _assert_not_elevated_for_sendmessage(
    target_hwnd: int, *, action: str, window_id: int, info: Optional[Dict[str, Any]] = None
) -> None:
    if (info or {}).get("elevated") and not _win_mod._CURRENT_PROCESS_ELEVATED:
        raise TargetElevatedError(
            action=action,
            window_id=window_id or target_hwnd,
            process_name=str((info or {}).get("process_name") or ""),
            child_class=_win_mod._get_window_class(target_hwnd),
            reason="Target window runs with elevated (administrator) privileges (UIPI blocks SendMessageW).",
        )


def _assert_not_elevated_for_foreground(
    window_id: int, info: Dict[str, Any], action: str
) -> None:
    if _win_mod._CURRENT_PROCESS_ELEVATED:
        return
    pid = int(info.get("pid") or 0)
    elevated = bool(info.get("elevated")) or (pid > 0 and _win_mod._is_process_elevated(pid))
    if elevated:
        raise TargetElevatedError(
            action=action,
            window_id=window_id,
            process_name=str(info.get("process_name") or ""),
            child_class=str(info.get("window_class") or _win_mod._get_window_class(window_id)),
            reason="Target window runs with elevated (administrator) privileges; Windows UIPI blocks foreground SendInput from a non-elevated process.",
        )


def _inspect_point_label_for_risk(window_id: int, sx: int, sy: int) -> Tuple[str, str, str]:
    label = ""
    aid = ""
    ct = ""
    child_hwnd = input_delivery._child_window_at_screen_point(window_id, sx, sy)
    if child_hwnd and child_hwnd != window_id:
        try:
            label = win32gui.GetWindowText(child_hwnd) or ""
        except Exception:
            label = ""
    pt_info = ipc.UIA.call({"op": "inspect_point", "hwnd": window_id, "x": sx, "y": sy})
    if pt_info.get("ok") and pt_info.get("found"):
        if not label:
            label = str(pt_info.get("name") or "")
        aid = str(pt_info.get("automation_id") or "")
        ct = str(pt_info.get("control_type") or "")
    return label, aid, ct


def _check_submit_key_confirmation(
    window_id: int,
    info: Dict[str, Any],
    parsed_chords: List[List[int]],
    *,
    confirmed: bool,
    confirmation_token: Optional[str],
    action: str = "press_key",
) -> bool:
    policy = _get_security_policy()
    if not policy["require_confirmation_for_high_risk"]:
        return False

    has_enter = any(0x0D in chord for chord in parsed_chords)
    has_space_activate = any(
        0x20 in chord and not (set(chord) & {0x11, 0xA2, 0xA3, 0x12, 0xA4, 0xA5})
        for chord in parsed_chords
    )
    if not has_enter and not has_space_activate:
        return False

    kw_list = policy["high_risk_keywords"]
    w_title = _win_mod._get_window_title(window_id)
    foc_info = ipc.UIA.call({"op": "inspect_focused", "hwnd": window_id})
    foc_name = ""
    foc_aid = ""
    foc_ct = ""
    foc_tok = ""
    if foc_info.get("ok") and foc_info.get("found"):
        foc_name = str(foc_info.get("name") or "")
        foc_aid = str(foc_info.get("automation_id") or "")
        foc_ct = str(foc_info.get("control_type") or "")
        foc_tok = str(foc_info.get("token") or "")

    tkey_base = f"vks:{parsed_chords}"
    matched_kw, disp_lbl = _assess_target_risk(
        window_id,
        foc_name,
        automation_id=foc_aid,
        control_type=foc_ct,
        win_title=w_title,
        keywords=kw_list,
    )
    if matched_kw:
        tkey = f"{tkey_base}:{foc_tok}" if foc_tok else tkey_base
        _enforce_or_consume_confirmation(
            confirmed=confirmed,
            confirmation_token=confirmation_token,
            window_id=window_id,
            action=action,
            target_key=tkey,
            target_label=disp_lbl,
            matched_keyword=matched_kw,
            process_name=str(info.get("process_name") or ""),
        )
        return True

    if has_enter:
        title_kw = _match_high_risk_keyword(w_title, kw_list)
        if title_kw:
            _enforce_or_consume_confirmation(
                confirmed=confirmed,
                confirmation_token=confirmation_token,
                window_id=window_id,
                action=action,
                target_key=tkey_base,
                target_label=f"Enter [window: {w_title}]",
                matched_keyword=title_kw,
                process_name=str(info.get("process_name") or ""),
            )
            return True
        ctx_text = _collect_dialog_context_text(window_id)
        if ctx_text:
            ctx_kw = _match_high_risk_keyword(ctx_text, kw_list)
            if ctx_kw:
                _enforce_or_consume_confirmation(
                    confirmed=confirmed,
                    confirmation_token=confirmation_token,
                    window_id=window_id,
                    action=action,
                    target_key=tkey_base,
                    target_label=f"Enter [dialog: {w_title}]",
                    matched_keyword=ctx_kw,
                    process_name=str(info.get("process_name") or ""),
                )
                return True
    return False


def _wrap_action_result_untrusted(res: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(res)
    if isinstance(out.get("match"), dict):
        out["match"] = _wrap_match_dict(out["match"])
    if isinstance(out.get("switched_to_window"), dict):
        out["switched_to_window"] = _copy_window_with_wrapped_title(out["switched_to_window"])
    if isinstance(out.get("window"), dict):
        out["window"] = _copy_window_with_wrapped_title(out["window"])
    if isinstance(out.get("uia"), dict):
        out["uia"] = _sanitize_untrusted_dict(out["uia"])
    if isinstance(out.get("click"), dict):
        out["click"] = _wrap_action_result_untrusted(out["click"])
    for k in ("title", "previous_title", "name", "target_label"):
        if out.get(k):
            out[k] = _wrap_if_unwrapped(str(out[k]))
    return out
