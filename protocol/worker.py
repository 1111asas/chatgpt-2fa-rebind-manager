# -*- coding: utf-8 -*-
"""Pure-protocol worker for ChatGPT 2FA rotation & email rebind.

Reads a single JSON payload from stdin so credentials never appear on the
command line. Streams UTF-8 lines to stdout:
  [log] <message>
  [pending] <new_totp_secret>
  [result] <json>
"""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))


def _configure_stdio() -> None:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass


def _log(msg) -> None:
    text = str(msg).replace("\r", " ").replace("\n", " ").strip()
    if text:
        print(f"[log] {text}", flush=True)


def _pending(secret: str) -> None:
    s = str(secret or "").strip()
    if s:
        print(f"[pending] {s}", flush=True)


def _result(payload: dict) -> int:
    print(f"[result] {json.dumps(payload, ensure_ascii=False)}", flush=True)
    return 0 if payload.get("ok") else 1


_CODE_MAP = {
    "password_incorrect": ("LOGIN_FAILED", "登录失败：用户名或密码错误"),
    "invalid_credentials": ("LOGIN_FAILED", "登录失败：用户名或密码错误"),
    "invalid_password": ("LOGIN_FAILED", "登录失败：用户名或密码错误"),
    "wrong_password": ("LOGIN_FAILED", "登录失败：用户名或密码错误"),
    "incorrect_password": ("LOGIN_FAILED", "登录失败：用户名或密码错误"),
    "password_flow_unavailable": ("LOGIN_FAILED", "该账号只支持邮箱验证码登录，未开放密码通道"),
    "password_missing": ("LOGIN_FAILED", "登录失败：缺少密码"),
    "totp_invalid": ("MFA_FAILED", "2FA 校验失败：TOTP 密钥错误或本机时间不同步"),
    "incorrect_code": ("MFA_FAILED", "2FA 校验失败：TOTP 密钥错误或本机时间不同步"),
    "totp_factor_missing": ("MFA_FAILED", "2FA 校验失败：未识别到 2FA 因子 factor_id"),
    "phone_required": ("PHONE_REQUIRED", "该账号要求手机号验证，纯协议无法自动完成"),
    "phone_verification_required": ("PHONE_REQUIRED", "该账号要求手机号验证，纯协议无法自动完成"),
    "email_verification_required": ("EMAIL_VERIFY_REQUIRED", "该账号要求邮箱验证码，请先在「账号仓库」导入该邮箱收件凭证后重试"),
    "proxy_error": ("PROXY_ERROR", "网络/代理连接失败，请检查代理配置"),
    "rate_limited": ("RATE_LIMITED", "触发上游限流（429），请稍后重试或降低并发"),
    "challenge_blocked": ("CHALLENGE_BLOCKED", "被 Cloudflare 人机校验拦截，请更换干净代理或切换「无痕 Chrome」模式"),
    "NOT_ELIGIBLE": ("NOT_ELIGIBLE", "该账号当前不能换绑邮箱"),
    "not_eligible": ("NOT_ELIGIBLE", "该账号当前不能换绑邮箱"),
    "ELIGIBILITY_FAILED": ("ELIGIBILITY_FAILED", "查询换绑资格失败"),
    "BEGIN_FAILED": ("BEGIN_FAILED", "向新邮箱发送验证码失败"),
    "VERIFY_FAILED": ("VERIFY_FAILED", "验证码校验失败"),
    "invalid_email": ("LOGIN_FAILED", "旧邮箱格式不正确"),
    "invalid_new_email": ("BEGIN_FAILED", "新邮箱格式不正确"),
    "same_email": ("BEGIN_FAILED", "新邮箱不能与旧邮箱相同"),
}


class _CodeErr(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _map_error(exc: Exception, default_code: str = "FAILED") -> tuple[str, str]:
    raw = str(getattr(exc, "code", "") or "").strip()
    msg = str(exc).strip() or type(exc).__name__
    if raw in _CODE_MAP:
        code, hint = _CODE_MAP[raw]
        if raw in ("NOT_ELIGIBLE", "ELIGIBILITY_FAILED", "BEGIN_FAILED", "VERIFY_FAILED", "invalid_new_email", "same_email"):
            return code, msg
        if raw in ("proxy_error", "totp_invalid", "challenge_blocked"):
            return code, f"{hint}（{msg}）"
        return code, hint
    if raw:
        return raw.upper(), msg
    return default_code, msg


def _cookie_list(cookies) -> list[dict]:
    out = []
    try:
        for ck in list(cookies.jar):
            out.append({
                "domain": getattr(ck, "domain", "") or "",
                "path": getattr(ck, "path", "/") or "/",
                "name": getattr(ck, "name", "") or "",
                "value": getattr(ck, "value", "") or "",
            })
    except Exception:
        pass
    return out


def _timeout(v) -> float:
    try:
        return max(10.0, min(180.0, float(v)))
    except Exception:
        return 40.0


def _extract_mail_creds(payload: dict) -> tuple[dict | None, str]:
    raw = payload.get("mail_creds")
    if not isinstance(raw, dict):
        return None, ""
    client_id = str(raw.get("client_id") or raw.get("clientId") or "").strip()
    refresh_token = str(raw.get("refresh_token") or raw.get("refreshToken") or "").strip()
    if not client_id or not refresh_token:
        return None, ""
    mc = {
        "email": str(raw.get("email") or "").strip().lower(),
        "client_id": client_id,
        "refresh_token": refresh_token,
        "mail_server": str(raw.get("mail_server") or raw.get("mailServer") or "").strip(),
    }
    return mc, refresh_token


def _mail_refresh_update(mail_creds: dict | None, orig_rt: str) -> str:
    if not isinstance(mail_creds, dict):
        return ""
    cur_rt = str(mail_creds.get("refresh_token") or "").strip()
    return cur_rt if (cur_rt and cur_rt != orig_rt) else ""


def _restore_rebind_session(state_file: str, proxy: str, timeout: float):
    from gpt2fa.email_rebind import EmailRebindSession
    from gpt2fa.protocol_login import ProtocolSession

    path = Path(state_file)
    if not path.exists():
        raise _CodeErr("STATE_MISSING")
    state = json.loads(path.read_text(encoding="utf-8"))
    use_proxy = str(proxy or state.get("proxy") or "").strip()
    ps = ProtocolSession(proxy=use_proxy, timeout=timeout, log=_log)
    ps.device_id = str(state.get("device_id") or ps.device_id)
    for ck in state.get("cookies") or []:
        try:
            ps.session.cookies.set(
                ck["name"],
                ck["value"],
                domain=ck.get("domain") or "",
                path=ck.get("path") or "/",
            )
        except Exception:
            pass
    session = EmailRebindSession(
        ps,
        state.get("access_token") or "",
        state.get("account_id") or "",
        state.get("old_email") or "",
        state.get("new_email") or "",
    )
    return state, session


def cmd_check(_payload: dict) -> int:
    import curl_cffi
    from gpt2fa import fingerprint, rebind, email_rebind, chatgpt_ops, protocol_login  # noqa: F401

    return _result({
        "ok": True,
        "python": sys.executable,
        "curl_cffi": getattr(curl_cffi, "__version__", "unknown"),
        "impersonate": str(getattr(fingerprint, "IMPERSONATE", "")),
    })


def cmd_rotate2fa(payload: dict) -> int:
    from gpt2fa.rebind import rebind_account

    email = str(payload.get("email") or "").strip()
    password = str(payload.get("password") or "")
    totp_secret = str(payload.get("totp_secret") or "").strip()
    proxy = str(payload.get("proxy") or "").strip()
    timeout = _timeout(payload.get("timeout", 40))
    logout_all = bool(payload.get("logout_all", True))
    mail_creds, orig_mail_rt = _extract_mail_creds(payload)

    if not email or not password or not totp_secret:
        return _result({"ok": False, "code": "INVALID_INPUT", "message": "纯协议改 2FA 必须提供邮箱、密码和当前 2FA 密钥"})

    try:
        outcome = rebind_account(
            email=email,
            password=password,
            totp_secret=totp_secret,
            proxy=proxy,
            timeout=timeout,
            clear_chats=False,
            logout_all=logout_all,
            log=_log,
            on_enrolled=_pending,
            on_activated=lambda _sec: None,
            mail_creds=mail_creds,
        )
    except Exception as exc:
        code, msg = _map_error(exc, "ROTATE_FAILED")
        out = {"ok": False, "code": code, "message": msg}
        upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
        if upd_rt:
            out["mail_refresh_token"] = upd_rt
        return _result(out)

    new_secret = str(getattr(outcome, "new_secret", "") or "").strip()
    upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
    if not getattr(outcome, "ok", False) or not new_secret:
        raw_code = str(getattr(outcome, "error_code", "") or "ROTATE_FAILED")
        raw_msg = str(getattr(outcome, "error", "") or "2FA 更换失败")
        code, hint = _map_error(_CodeErr(raw_code), "ROTATE_FAILED")
        message = hint if (not raw_msg or raw_msg == raw_code or raw_msg == hint) else f"{hint}（{raw_msg}）"
        out = {
            "ok": False,
            "code": code,
            "message": message,
            "new_secret": new_secret,
        }
        if upd_rt:
            out["mail_refresh_token"] = upd_rt
        return _result(out)

    plan_info = getattr(outcome, "plan", {}) or {}
    plan_type = str(plan_info.get("primary_plan") or plan_info.get("planType") or "")
    logged_out = int(getattr(outcome, "logged_out_devices", 0) or 0)
    _log("纯协议 2FA 更换成功")
    out = {
        "ok": True,
        "email": email,
        "new_secret": new_secret,
        "plan_type": plan_type,
        "logged_out_devices": logged_out,
    }
    if upd_rt:
        out["mail_refresh_token"] = upd_rt
    return _result(out)


def cmd_rebind_begin(payload: dict) -> int:
    from gpt2fa.email_rebind import begin_email_rebind

    old_email = str(payload.get("old_email") or "").strip()
    password = str(payload.get("password") or "")
    totp_secret = str(payload.get("totp_secret") or "").strip()
    new_email = str(payload.get("new_email") or "").strip().lower()
    proxy = str(payload.get("proxy") or "").strip()
    timeout = _timeout(payload.get("timeout", 40))
    state_file = str(payload.get("state_file") or "").strip()
    mail_creds, orig_mail_rt = _extract_mail_creds(payload)

    if not old_email or not password or not totp_secret or not new_email or not state_file:
        return _result({"ok": False, "code": "INVALID_INPUT", "message": "纯协议换绑缺少必要参数"})

    try:
        session = begin_email_rebind(
            email=old_email,
            password=password,
            totp_secret=totp_secret,
            new_email=new_email,
            proxy=proxy,
            timeout=timeout,
            log=_log,
            mail_creds=mail_creds,
        )
    except Exception as exc:
        code, msg = _map_error(exc, "REBIND_FAILED")
        out = {"ok": False, "code": code, "message": msg}
        upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
        if upd_rt:
            out["mail_refresh_token"] = upd_rt
        return _result(out)

    state = {
        "version": 1,
        "old_email": session.old_email,
        "new_email": session.new_email,
        "access_token": session.access_token,
        "account_id": session.account_id,
        "device_id": session.device_id,
        "proxy": proxy,
        "cookies": _cookie_list(session.ps.session.cookies),
    }
    p = Path(state_file)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    out = {"ok": True, "old_email": session.old_email, "new_email": session.new_email, "state_file": state_file}
    upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
    if upd_rt:
        out["mail_refresh_token"] = upd_rt
    return _result(out)


def cmd_rebind_resend(payload: dict) -> int:
    from gpt2fa.email_rebind import resend_email_rebind_code

    state_file = str(payload.get("state_file") or "").strip()
    proxy = str(payload.get("proxy") or "").strip()
    timeout = _timeout(payload.get("timeout", 40))
    try:
        state, session = _restore_rebind_session(state_file, proxy, timeout)
        resend_email_rebind_code(session)
        state["cookies"] = _cookie_list(session.ps.session.cookies)
        Path(state_file).write_text(json.dumps(state, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:
        code, msg = _map_error(exc, "BEGIN_FAILED")
        return _result({"ok": False, "code": code, "message": msg})

    return _result({"ok": True, "new_email": state.get("new_email", "")})


def cmd_rebind_verify(payload: dict) -> int:
    from gpt2fa.email_rebind import verify_email_rebind
    from gpt2fa.chatgpt_ops import BackendClient, rebind_totp, logout_all_devices

    state_file = str(payload.get("state_file") or "").strip()
    code_str = str(payload.get("code") or "").strip()
    proxy = str(payload.get("proxy") or "").strip()
    timeout = _timeout(payload.get("timeout", 40))
    also_change_2fa = bool(payload.get("also_change_2fa", False))
    logout_all = bool(payload.get("logout_all", True))

    try:
        state, session = _restore_rebind_session(state_file, proxy, timeout)
    except Exception as exc:
        code, msg = _map_error(exc, "STATE_MISSING")
        return _result({"ok": False, "code": code, "message": msg})

    try:
        verify_email_rebind(session, code_str)
    except Exception as exc:
        raw = str(getattr(exc, "code", "") or "")
        if not raw and "代理" in str(exc):
            exc.code = "proxy_error"
        code, msg = _map_error(exc, "VERIFY_FAILED")
        return _result({"ok": False, "code": code, "message": msg})

    old_email = str(state.get("old_email") or "")
    new_email = str(state.get("new_email") or "")
    _log(f"纯协议邮箱换绑成功：{old_email} → {new_email}")

    changed2fa = False
    new_secret = ""
    warn = ""
    if also_change_2fa:
        _log("开始在同一会话内顺带更换 2FA…")
        try:
            client = BackendClient(session.ps, session.access_token, log=_log)
            res = rebind_totp(client, log=_log, on_enrolled=_pending)
            new_secret = str(getattr(res, "new_secret", "") or "").strip()
            if not new_secret:
                raise RuntimeError("未返回新 2FA 密钥")
            changed2fa = True
            _log("顺带更换 2FA 成功")
            if logout_all:
                try:
                    n = logout_all_devices(client, log=_log)
                    _log(f"已退出其他/全部设备会话：{n}")
                except Exception as exc:
                    _log(f"[warn] 退出设备会话失败：{exc}")
        except Exception as exc:
            c2, m2 = _map_error(exc, "ROTATE_FAILED")
            warn = f"邮箱已换绑成功，但顺带改 2FA 失败（{c2}）：{m2}"
            _log(f"[warn] {warn}")

    # Only delete state file after verify succeeds
    try:
        Path(state_file).unlink(missing_ok=True)
    except Exception:
        pass

    out = {
        "ok": True,
        "old_email": old_email,
        "new_email": new_email,
        "changed2fa": changed2fa,
        "new_secret": new_secret,
        "warn": warn,
    }
    # 会话仍有效时顺手带回 token 供免登录测活复用
    if not (changed2fa and logout_all):
        out["access_token"] = str(session.access_token or "")
        out["session_token"] = str(session.ps.session_token() or "")
    return _result(out)


def _jwt_exp_sec(token: str) -> int:
    import base64
    parts = str(token or "").strip().split(".")
    if len(parts) < 2:
        return 0
    try:
        seg = parts[1] + "=" * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(seg))
        val = int(data.get("exp") or 0)
        return val if val > 0 else 0
    except Exception:
        return 0


def _classify_probe_error(exc: Exception) -> tuple[str, str]:
    raw_code = str(getattr(exc, "code", "") or "").strip().lower()
    raw_status = int(getattr(exc, "status", 0) or 0)
    msg = str(exc or "").strip() or type(exc).__name__
    low = (raw_code + " " + msg).lower()

    if any(k in low for k in ("account_deactivated", "deactivated", "account has been deleted", "suspended", "user_deactivated", "banned")):
        return "banned", "账号已封禁/停用"
    if raw_code in ("password_incorrect", "invalid_credentials", "wrong_password", "incorrect_password", "invalid_password"):
        return "bad_password", "密码错误"
    if raw_code in ("totp_invalid", "incorrect_code", "totp_factor_missing"):
        return "bad_2fa", "2FA 密钥失效"
    if raw_code in ("phone_required", "phone_verification_required", "email_verification_required", "challenge_blocked", "turnstile_required"):
        _, hint = _map_error(exc, "NEED_VERIFY")
        return "need_verify", hint
    if raw_status == 401 or raw_code in ("http_401", "cookie_expired", "session_missing", "missing_cookie", "invalid_grant", "refresh_token_reused", "unauthorized"):
        return "token_expired", "缓存凭证已过期"
    if raw_code == "proxy_error":
        return "error", f"网络/代理失败：{msg}"
    if raw_code == "rate_limited" or raw_status == 429:
        return "need_verify", "触发上游限流（429），请稍后再试"
    return "error", msg[:180]


def _probe_with_access(ps, access_token: str, session_token: str = "") -> tuple[str, str]:
    from gpt2fa.chatgpt_ops import BackendClient
    from gpt2fa.protocol_login import SESSION_COOKIE_NAME

    if session_token:
        try:
            ps.session.cookies.set(SESSION_COOKIE_NAME, session_token, domain="chatgpt.com", path="/")
        except Exception:
            pass
    client = BackendClient(ps, access_token, log=_log)
    summary = client.plan()
    plan_type = str(summary.get("primary_plan") or summary.get("jwt_plan") or "")
    active_until = str(summary.get("active_until") or "")
    return plan_type, active_until


def _refresh_oauth_token_full(ps, refresh_token: str) -> dict:
    from gpt2fa.protocol_login import ProtocolError

    resp = ps.post(
        "https://auth.openai.com/oauth/token",
        headers={"content-type": "application/json", "accept": "application/json"},
        data=json.dumps({
            "grant_type": "refresh_token",
            "client_id": "app_EMoamEEZ73f0CkXaXp7hrann",
            "refresh_token": refresh_token,
        }),
    )
    status = int(getattr(resp, "status_code", 0) or 0)
    text = str(getattr(resp, "text", "") or "")
    if status >= 400:
        low = text.lower()
        if any(k in low for k in ("account_deactivated", "deactivated", "user_deactivated", "suspended")):
            raise ProtocolError("account_deactivated", code="account_deactivated", retryable=False)
        if any(k in low for k in ("invalid_grant", "refresh_token_reused", "refresh_token_expired")) or status == 401:
            raise ProtocolError("refresh_token 已失效", code="invalid_grant", retryable=False)
        raise ProtocolError(f"刷新 OAuth token 失败 HTTP {status}: {text[:160]}", code=f"http_{status}", retryable=False)
    try:
        data = resp.json()
    except Exception as exc:
        raise ProtocolError(f"OAuth token 响应异常: {exc}", code="invalid_json", retryable=False) from exc
    access = str(data.get("access_token") or "").strip()
    id_tok = str(data.get("id_token") or "").strip()
    new_rt = str(data.get("refresh_token") or refresh_token).strip()
    if not access:
        raise ProtocolError("OAuth 未返回 access_token", code="invalid_grant", retryable=False)
    return {"access_token": access, "id_token": id_tok, "refresh_token": new_rt}


def _refresh_oauth_token(ps, refresh_token: str) -> tuple[str, str]:
    data = _refresh_oauth_token_full(ps, refresh_token)
    return data["access_token"], data["refresh_token"]


def cmd_probe_alive(payload: dict) -> int:
    import time
    from gpt2fa.protocol_login import ProtocolSession, login_with_password, refresh_with_cookie

    email = str(payload.get("email") or "").strip()
    password = str(payload.get("password") or "")
    totp_secret = str(payload.get("totp_secret") or "").strip()
    access_token = str(payload.get("access_token") or "").strip()
    session_token = str(payload.get("session_token") or "").strip()
    refresh_token = str(payload.get("refresh_token") or "").strip()
    allow_login = bool(payload.get("allow_login", False))
    proxy = str(payload.get("proxy") or "").strip()
    timeout = _timeout(payload.get("timeout", 40))

    has_any_token = bool(access_token or session_token or refresh_token)
    now_sec = int(time.time())
    last_err_status = ""
    last_err_msg = ""

    # 1. 未过期的 accessToken 直接只读测活（0 登录）
    if access_token and _jwt_exp_sec(access_token) > now_sec + 60:
        _log("使用缓存 accessToken 测活（免登录）")
        try:
            ps = ProtocolSession(proxy=proxy, timeout=timeout, log=_log)
            plan_type, active_until = _probe_with_access(ps, access_token, session_token)
            return _result({
                "ok": True,
                "status": "alive",
                "source": "access_token",
                "message": "存活（复用缓存 Token）",
                "plan_type": plan_type,
                "active_until": active_until,
            })
        except Exception as exc:
            st, msg = _classify_probe_error(exc)
            if st == "banned":
                return _result({"ok": True, "status": "banned", "source": "access_token", "message": msg})
            last_err_status, last_err_msg = st, msg
            _log(f"缓存 accessToken 测活未通过：{msg}")

    # 2. session-token Cookie 静默刷新（不走密码+2FA登录）
    if session_token:
        _log("使用缓存 session-token 静默刷新测活")
        try:
            lr = refresh_with_cookie(session_token, proxy=proxy, timeout=timeout, log=_log)
            new_at = str((lr.session or {}).get("accessToken") or "").strip()
            new_st = str(lr.session_token or session_token).strip()
            ps = ProtocolSession(proxy=proxy, timeout=timeout, log=_log)
            plan_type, active_until = _probe_with_access(ps, new_at, new_st)
            return _result({
                "ok": True,
                "status": "alive",
                "source": "session_cookie",
                "message": "存活（Cookie 静默刷新）",
                "plan_type": plan_type,
                "active_until": active_until,
                "access_token": new_at,
                "session_token": new_st,
            })
        except Exception as exc:
            st, msg = _classify_probe_error(exc)
            if st == "banned":
                return _result({"ok": True, "status": "banned", "source": "session_cookie", "message": msg})
            last_err_status, last_err_msg = st, msg
            _log(f"session-token 刷新未通过：{msg}")

    # 3. OAuth refresh_token 静默刷新（不走密码+2FA登录）
    if refresh_token:
        _log("使用缓存 refresh_token 静默刷新测活")
        try:
            ps = ProtocolSession(proxy=proxy, timeout=timeout, log=_log)
            new_at, new_rt = _refresh_oauth_token(ps, refresh_token)
            plan_type, active_until = _probe_with_access(ps, new_at)
            return _result({
                "ok": True,
                "status": "alive",
                "source": "oauth_refresh",
                "message": "存活（OAuth 静默续期）",
                "plan_type": plan_type,
                "active_until": active_until,
                "access_token": new_at,
                "refresh_token": new_rt,
            })
        except Exception as exc:
            st, msg = _classify_probe_error(exc)
            if st == "banned":
                return _result({"ok": True, "status": "banned", "source": "oauth_refresh", "message": msg})
            last_err_status, last_err_msg = st, msg
            _log(f"refresh_token 刷新未通过：{msg}")

    # 4. 默认不自动重登
    if not allow_login:
        if last_err_status in ("need_verify", "error"):
            return _result({"ok": True, "status": last_err_status, "source": "cache", "message": last_err_msg})
        if not has_any_token:
            return _result({"ok": True, "status": "no_token", "source": "cache", "message": "暂无缓存凭证（可勾选重登或先改2FA/回传/导出）"})
        return _result({"ok": True, "status": "token_expired", "source": "cache", "message": last_err_msg or "缓存凭证已过期（可勾选重登复测）"})

    # 5. 用户显式允许重登时才用密码 + 2FA 登录并缓存新 token
    if not email or not password or not totp_secret:
        return _result({"ok": True, "status": "error", "source": "relogin", "message": "缺少密码或 2FA 密钥，无法重登测活"})

    _log("缓存不可用，按设置执行协议重登测活")
    mail_creds, orig_mail_rt = _extract_mail_creds(payload)
    try:
        ps = ProtocolSession(proxy=proxy, timeout=timeout, log=_log)
        lr = login_with_password(
            email=email,
            password=password,
            totp_secret=totp_secret,
            proxy=proxy,
            timeout=timeout,
            log=_log,
            session=ps,
            mail_creds=mail_creds,
        )
        new_at = str((lr.session or {}).get("accessToken") or "").strip()
        new_st = str(lr.session_token or "").strip()
        plan_type, active_until = _probe_with_access(ps, new_at, new_st)
        out = {
            "ok": True,
            "status": "alive",
            "source": "relogin",
            "message": "存活（重登验证并已缓存凭证）",
            "plan_type": plan_type,
            "active_until": active_until,
            "access_token": new_at,
            "session_token": new_st,
        }
        upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
        if upd_rt:
            out["mail_refresh_token"] = upd_rt
        return _result(out)
    except Exception as exc:
        st, msg = _classify_probe_error(exc)
        out = {"ok": True, "status": st, "source": "relogin", "message": msg}
        upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
        if upd_rt:
            out["mail_refresh_token"] = upd_rt
        return _result(out)


def cmd_oauth_codex(payload: dict) -> int:
    from gpt2fa.protocol_login import ProtocolSession
    from gpt2fa.oauth_codex import codex_oauth_login

    email = str(payload.get("email") or "").strip()
    password = str(payload.get("password") or "")
    totp_secret = str(payload.get("totp_secret") or "").strip()
    refresh_token = str(payload.get("refresh_token") or "").strip()
    refresh_only = bool(payload.get("refresh_only", False))
    proxy = str(payload.get("proxy") or "").strip()
    timeout = _timeout(payload.get("timeout", 40))

    if refresh_token:
        try:
            ps = ProtocolSession(proxy=proxy, timeout=timeout, log=_log)
            tk = _refresh_oauth_token_full(ps, refresh_token)
            return _result({
                "ok": True,
                "reused": True,
                "tokens": {
                    "access_token": tk["access_token"],
                    "id_token": tk["id_token"],
                    "refresh_token": tk["refresh_token"],
                    "email": email,
                },
            })
        except Exception as exc:
            code, msg = _map_error(exc, "REFRESH_FAILED")
            if refresh_only:
                return _result({"ok": False, "code": code, "message": msg})
            _log(f"缓存 refresh_token 续期失败，改为重新授权：{msg}")

    if not email or not password or not totp_secret:
        return _result({"ok": False, "code": "INVALID_INPUT", "message": "纯协议 OAuth 导出缺少邮箱、密码或 2FA 密钥"})

    mail_creds, orig_mail_rt = _extract_mail_creds(payload)
    try:
        res = codex_oauth_login(
            email=email,
            password=password,
            totp_secret=totp_secret,
            proxy=proxy,
            timeout=timeout,
            log=_log,
            mail_creds=mail_creds,
        )
        out = {
            "ok": True,
            "reused": False,
            "tokens": {
                "access_token": str(res.get("access_token") or ""),
                "id_token": str(res.get("id_token") or ""),
                "refresh_token": str(res.get("refresh_token") or ""),
                "account_id": str(res.get("account_id") or ""),
                "email": str(res.get("email") or email),
                "plan_type": str(res.get("plan") or ""),
            },
        }
        upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
        if upd_rt:
            out["mail_refresh_token"] = upd_rt
        return _result(out)
    except Exception as exc:
        code, msg = _map_error(exc, "OAUTH_FAILED")
        out = {"ok": False, "code": code, "message": msg}
        upd_rt = _mail_refresh_update(mail_creds, orig_mail_rt)
        if upd_rt:
            out["mail_refresh_token"] = upd_rt
        return _result(out)


COMMANDS = {
    "check": cmd_check,
    "rotate2fa": cmd_rotate2fa,
    "rebind-begin": cmd_rebind_begin,
    "rebind-resend": cmd_rebind_resend,
    "rebind-verify": cmd_rebind_verify,
    "probe-alive": cmd_probe_alive,
    "oauth-codex": cmd_oauth_codex,
}


def main() -> int:
    _configure_stdio()
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw or "{}")
    except Exception as exc:
        return _result({"ok": False, "code": "BAD_STDIN", "message": f"解析输入 JSON 失败: {exc}"})

    cmd = str(payload.get("cmd") or "").strip()
    fn = COMMANDS.get(cmd)
    if not fn:
        return _result({"ok": False, "code": "UNKNOWN_CMD", "message": f"未知命令: {cmd}"})

    try:
        return int(fn(payload) or 0)
    except Exception as exc:
        traceback.print_exc(file=sys.stderr)
        return _result({"ok": False, "code": "UNEXPECTED", "message": f"{type(exc).__name__}: {exc}"})


if __name__ == "__main__":
    raise SystemExit(main())
