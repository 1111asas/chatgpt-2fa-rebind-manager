# -*- coding: utf-8 -*-
"""Codex 官方 OAuth（PKCE）授权：邮箱 + 密码 + 2FA → id_token / access_token / refresh_token。

纯 Python 实现（curl_cffi + gpt2fa.protocol_login），不需要 Node.js。
流程与 Codex CLI 的浏览器登录一致，只是把浏览器换成协议会话：
  1. GET  auth.openai.com/oauth/authorize（带 PKCE challenge / state）
  2. POST authorize/continue（提交邮箱）→ password/verify（提交密码）→ mfa/verify（提交 TOTP）
  3. 跟随重定向直到命中 http://localhost:1455/auth/callback?code=...（不请求本地端口）
  4. POST auth.openai.com/oauth/token 用 code + verifier 换取三件套
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlencode, urlparse

CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"
CODEX_REDIRECT_URI = "http://localhost:1455/auth/callback"
CODEX_AUTHORIZE_URL = "https://auth.openai.com/oauth/authorize"
CODEX_TOKEN_URL = "https://auth.openai.com/oauth/token"


def decode_jwt(token: str) -> dict:
    text = str(token or "").strip()
    if text.count(".") < 2:
        return {}
    try:
        seg = text.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def extract_token_meta(access_token: str, id_token: str = "") -> dict:
    acc = decode_jwt(access_token)
    idp = decode_jwt(id_token)
    auth = acc.get("https://api.openai.com/auth") if isinstance(acc.get("https://api.openai.com/auth"), dict) else {}
    id_auth = idp.get("https://api.openai.com/auth") if isinstance(idp.get("https://api.openai.com/auth"), dict) else {}
    email = str(idp.get("email") or idp.get("preferred_username") or acc.get("email") or "").strip()
    account_id = str(
        auth.get("chatgpt_account_id") or id_auth.get("chatgpt_account_id") or acc.get("account_id") or ""
    ).strip()
    plan = str(auth.get("chatgpt_plan_type") or id_auth.get("chatgpt_plan_type") or "").strip().lower()
    exp = acc.get("exp") or 0
    return {"email": email, "account_id": account_id, "plan": plan, "exp": exp}


def _pkce_pair() -> tuple[str, str, str]:
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(64)).decode("ascii").rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode("ascii").rstrip("=")
    state = base64.urlsafe_b64encode(secrets.token_bytes(24)).decode("ascii").rstrip("=")
    return verifier, challenge, state


def _is_callback(url: str) -> bool:
    low = url.lower()
    return (
        low.startswith("http://localhost:1455/auth/callback")
        or low.startswith("http://127.0.0.1:1455/auth/callback")
        or ("/auth/callback" in low and "code=" in low)
    )


def _follow_to_codex_callback(ps, start_url: str, log) -> str:
    """跟随 auth.openai.com 跳转链直到命中 http://localhost:1455/auth/callback?code=...（不请求本地端口）。"""
    from gpt2fa.protocol_login import AUTH_ORIGIN, ProtocolError, _resolve

    url = _resolve(start_url, AUTH_ORIGIN)
    for _ in range(15):
        if _is_callback(url):
            return url
        resp = ps.get(url, headers=ps.navigate_headers(referer=f"{AUTH_ORIGIN}/", same_origin=True), allow_redirects=False)
        loc = str(resp.headers.get("location") or "").strip()
        if loc:
            next_u = _resolve(loc, url)
            if _is_callback(next_u):
                return next_u
            url = next_u
            continue
        try:
            body = resp.json()
            if isinstance(body, dict):
                cu = body.get("continue_url") or body.get("redirect_url") or body.get("url")
                if isinstance(cu, str) and cu:
                    url = _resolve(cu, AUTH_ORIGIN)
                    continue
        except Exception:
            pass
        hit_path = urlparse(url).path or "/"
        if hit_path.startswith("/email-verification"):
            raise ProtocolError(
                "该账号在 Codex OAuth 授权时要求先完成邮箱验证，协议通道无法自动接收邮箱验证码",
                code="email_verification_required",
                retryable=False,
            )
        if hit_path.startswith("/add-phone") or hit_path.startswith("/add-phone-required"):
            raise ProtocolError(
                "该账号在 Codex OAuth 授权时要求添加/验证手机号，协议通道无法自动完成",
                code="phone_verification_required",
                retryable=False,
            )
        raise ProtocolError(f"未命中 Codex OAuth 回调 (HTTP {resp.status_code}, path={hit_path})", code="callback_missing")
    raise ProtocolError("Codex OAuth 重定向超过最大次数", code="callback_loop")


def login_codex_oauth_with_password(
    *,
    email: str,
    password: str,
    totp_secret: str,
    proxy: str = "",
    timeout: float = 40,
    locale: str = "",
    stage_cb=None,
    log=None,
) -> dict:
    """使用邮箱+密码+2FA 走官方 Codex PKCE OAuth 流程，返回完整令牌。"""
    from curl_cffi import requests as cffi_requests
    from gpt2fa.protocol_login import (
        AUTH_ORIGIN,
        AUTHORIZE_CONTINUE_URL,
        FLOW_AUTHORIZE_CONTINUE,
        FLOW_MFA_VERIFY,
        FLOW_PASSWORD_VERIFY,
        LOGIN_PAGE_URL,
        MFA_ISSUE_CHALLENGE_URL,
        MFA_PAGE_URL,
        MFA_VERIFY_URL,
        PASSWORD_PAGE_URL,
        PASSWORD_VERIFY_URL,
        ProtocolError,
        ProtocolSession,
        _ensure_password_page,
        _follow_authorize,
        _json_of,
        _login_methods,
        _safe_totp_code,
        _select_workspace_if_needed,
        extract_totp_factor_id,
        flow_page_type,
        next_hop_url,
    )

    emit_log = log or (lambda _m: None)

    def stage(name) -> None:
        if stage_cb:
            stage_cb(name)
        emit_log(name)

    ps = ProtocolSession(proxy=proxy, timeout=timeout, locale=locale, log=emit_log)
    verifier, challenge, state = _pkce_pair()

    stage("初始化 Codex OAuth")
    auth_params = urlencode({
        "response_type": "code",
        "client_id": CODEX_CLIENT_ID,
        "redirect_uri": CODEX_REDIRECT_URI,
        "scope": "openid profile email offline_access",
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
        "state": state,
        "prompt": "login",
        "login_hint": email,
        "ext-oai-did": ps.device_id,
        "auth_session_logging_id": ps.auth_session_logging_id,
    })
    authorize_url = f"{CODEX_AUTHORIZE_URL}?{auth_params}"
    landing, _ = _follow_authorize(ps, authorize_url, emit_log)

    stage("提交邮箱")
    resp = ps.post_auth_json(
        AUTHORIZE_CONTINUE_URL,
        {"username": {"kind": "email", "value": email}},
        referer=LOGIN_PAGE_URL,
        flow=FLOW_AUTHORIZE_CONTINUE,
        step="authorize/continue",
    )
    email_payload = _json_of(resp)
    page_type = flow_page_type(email_payload) or flow_page_type({"url": landing})
    if page_type in {"add_phone", "add_phone_required"}:
        raise ProtocolError("该账号要求手机号验证，协议通道无法完成", code="phone_required")
    if page_type == "email_otp_verification" and not _login_methods(email_payload).get("password"):
        raise ProtocolError("该账号未开放密码登录通道（仅邮箱验证码）", code="password_flow_unavailable")

    stage("提交密码")
    if not str(password or "").strip():
        raise ProtocolError("登录密码为空", code="password_missing")
    _ensure_password_page(ps, emit_log)
    resp = ps.post_auth_json(
        PASSWORD_VERIFY_URL,
        {"password": password},
        referer=PASSWORD_PAGE_URL,
        flow=FLOW_PASSWORD_VERIFY,
        step="password/verify",
    )
    password_payload = _json_of(resp)
    password_page = flow_page_type(password_payload)
    if password_page in {"add_phone", "add_phone_required"}:
        raise ProtocolError("该账号要求手机号验证", code="phone_required")

    factor_id = extract_totp_factor_id(password_payload, ps.auth_session_cookie_payload())
    verified_payload = password_payload
    if factor_id:
        stage("提交 2FA")
        code_6 = _safe_totp_code(totp_secret, min_remaining=4)
        if len(code_6) != 6 or not code_6.isdigit():
            raise ProtocolError("TOTP 验证码生成异常", code="totp_invalid")
        try:
            ps.post_auth_json(
                MFA_ISSUE_CHALLENGE_URL,
                {"id": factor_id, "type": "totp", "force_fresh_challenge": False},
                referer=f"{AUTH_ORIGIN}/",
                flow=None,
                step="mfa/issue_challenge",
            )
        except Exception:
            pass
        resp = ps.post_auth_json(
            MFA_VERIFY_URL,
            {"id": factor_id, "type": "totp", "code": code_6},
            referer=MFA_PAGE_URL,
            flow=FLOW_MFA_VERIFY,
            step="mfa/verify",
        )
        verified_payload = _json_of(resp)
    elif password_page in {"mfa_challenge", "mfa_verify", "2fa"}:
        raise ProtocolError("服务端要求 2FA，但未返回 factor_id", code="totp_factor_missing")

    stage("获取授权码")
    verified_payload = _select_workspace_if_needed(ps, verified_payload, log=emit_log)
    hop = next_hop_url(verified_payload, password_payload)
    if not hop:
        raise ProtocolError("登录流程未返回下一步授权地址", code="next_hop_missing")
    callback_url = _follow_to_codex_callback(ps, hop, emit_log)
    qs = parse_qs(urlparse(callback_url).query)
    auth_code = (qs.get("code") or [""])[0].strip()
    if not auth_code:
        raise ProtocolError("回调地址中缺少 OAuth code", code="code_missing")

    stage("换取 Codex Token")
    proxies = {"http": proxy, "https": proxy} if proxy else None
    tok_resp = cffi_requests.post(
        CODEX_TOKEN_URL,
        data={
            "grant_type": "authorization_code",
            "client_id": CODEX_CLIENT_ID,
            "code": auth_code,
            "redirect_uri": CODEX_REDIRECT_URI,
            "code_verifier": verifier,
        },
        headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
        proxies=proxies,
        impersonate="chrome136",
        timeout=timeout,
    )
    if tok_resp.status_code != 200:
        raise ProtocolError(f"oauth/token 换取失败 (HTTP {tok_resp.status_code})", code="token_exchange_failed")
    tok_data = tok_resp.json()
    at = str(tok_data.get("access_token") or "").strip()
    idt = str(tok_data.get("id_token") or "").strip()
    rt = str(tok_data.get("refresh_token") or "").strip()
    if not at or not idt or not rt:
        raise ProtocolError("oauth/token 返回不完整（缺少 id_token 或 refresh_token）", code="token_incomplete")
    meta = extract_token_meta(at, idt)

    stage("授权完成")
    return {
        "access_token": at,
        "id_token": idt,
        "refresh_token": rt,
        "account_id": meta["account_id"],
        "email": meta["email"] or email,
        "plan": meta["plan"],
        "exp": meta["exp"],
    }
