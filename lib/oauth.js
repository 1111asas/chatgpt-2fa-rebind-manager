'use strict';

/**
 * OpenAI / Codex CLI OAuth（与 sub2api 的 openai OAuth 参数保持一致）：
 *   client_id     = app_EMoamEEZ73f0CkXaXp7hrann
 *   redirect_uri  = http://localhost:1455/auth/callback
 *   scope         = openid profile email offline_access
 *   PKCE S256 + state
 * 走完授权拿到的 token 里带 refresh_token —— 这才是 sub2api 里能自动续期、长期保活的账号。
 */

const crypto = require('crypto');

const CLIENT_ID = 'app_EMoamEEZ73f0CkXaXp7hrann';
const AUTHORIZE_URL = 'https://auth.openai.com/oauth/authorize';
const TOKEN_URL = 'https://auth.openai.com/oauth/token';
const REDIRECT_URI = 'http://localhost:1455/auth/callback';
const SCOPE = 'openid profile email offline_access';

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function generatePkce() {
  const verifier = b64url(crypto.randomBytes(32));
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  const state = b64url(crypto.randomBytes(16));
  return { verifier, challenge, state };
}

function buildAuthUrl({ state, challenge }) {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: CLIENT_ID,
    redirect_uri: REDIRECT_URI,
    scope: SCOPE,
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    id_token_add_organizations: 'true',
    codex_cli_simplified_flow: 'true',
  });
  return AUTHORIZE_URL + '?' + params.toString();
}

function extractCodeFromCallback(callbackUrl) {
  try {
    const u = new URL(callbackUrl);
    const err = u.searchParams.get('error');
    if (err) return { error: err, description: u.searchParams.get('error_description') || '' };
    return { code: u.searchParams.get('code') || '', state: u.searchParams.get('state') || '' };
  } catch (e) {
    return { error: 'bad_callback', description: String(e && e.message || e) };
  }
}

/** 用授权码换 token（authorization_code + PKCE）。返回 token JSON（含 refresh_token）。 */
async function exchangeCode({ code, verifier, page } = {}) {
  const formBody = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: CLIENT_ID,
    code,
    redirect_uri: REDIRECT_URI,
    code_verifier: verifier,
  }).toString();

  const parseAndCheck = (status, text, ok) => {
    let json = null;
    try { json = JSON.parse(text); } catch {}
    if (!ok) {
      const err = new Error('换取 token 失败：HTTP ' + status + ' ' + String(text || '').slice(0, 300));
      err.httpStatus = status;
      throw err;
    }
    if (!json || !json.access_token) {
      const err = new Error('token 响应里没有 access_token：' + String(text || '').slice(0, 200));
      err.httpStatus = status;
      throw err;
    }
    return json;
  };

  const pause = (ms) => new Promise((r) => setTimeout(r, ms));
  let lastErr = null;

  // 优先走当前已打开的 Chrome 页面同源 fetch（自动复用系统代理/PAC/TUN，无需硬编码代理端口）
  if (page && typeof page.evaluate === 'function') {
    for (let attempt = 1; attempt <= 3; attempt++) {
      try {
        const curUrl = (() => { try { return String(page.url() || ''); } catch { return ''; } })();
        if (!curUrl.startsWith('https://auth.openai.com')) {
          await page.goto('https://auth.openai.com/robots.txt', { waitUntil: 'domcontentloaded', timeout: 15000 }).catch(() => {});
        }
        const r = await page.evaluate(async ({ tokenUrl, bodyStr }) => {
          try {
            const resp = await fetch(tokenUrl, {
              method: 'POST',
              headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
              body: bodyStr,
            });
            const text = await resp.text();
            return { ok: resp.ok, status: resp.status, text };
          } catch (e) {
            return { networkError: String((e && e.message) || e) };
          }
        }, { tokenUrl: TOKEN_URL, bodyStr: formBody });
        if (r && r.networkError) throw new Error(r.networkError);
        return parseAndCheck(r.status, r.text, r.ok);
      } catch (e) {
        if (e && e.httpStatus >= 400 && e.httpStatus < 500) throw e;
        lastErr = e;
        if (attempt < 3) await pause(1000);
      }
    }
    // 浏览器内网络请求三次仍失败，再兜底尝试一次 Node fetch（--use-env-proxy 会自动读环境变量代理）
  }

  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(TOKEN_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
        body: formBody,
        signal: AbortSignal.timeout(30000),
      });
      const text = await res.text();
      return parseAndCheck(res.status, text, res.ok);
    } catch (e) {
      if (e && e.httpStatus >= 400 && e.httpStatus < 500) throw e;
      lastErr = e;
      if (attempt < 3) await pause(1000);
    }
  }
  throw lastErr || new Error('换取 token 失败');
}

function decodeJwtPayload(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length < 2) return null;
    return JSON.parse(Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
  } catch { return null; }
}

module.exports = { CLIENT_ID, AUTHORIZE_URL, TOKEN_URL, REDIRECT_URI, SCOPE, generatePkce, buildAuthUrl, extractCodeFromCallback, exchangeCode, decodeJwtPayload };
