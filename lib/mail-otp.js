'use strict';

/**
 * 新邮箱自动收码模块（兼容 Outlook / Hotmail OAuth2 凭证）。
 * 支持格式：
 *   - 4 段：邮箱----邮箱密码----clientId----refreshToken
 *   - 3 段：邮箱----clientId----refreshToken
 *   - 1 段：邮箱（手动收码模式）
 *
 * 协议与 chatgpt-account-console/extras/gpt2fa/email_rebind.py 保持一致：
 * 优先调用 mail.leadbee.cn/api/imap，失败后回退 /api/graph。
 */

const DEFAULT_MAIL_SERVER = 'https://mail.leadbee.cn';
const GUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

const CODE_HINT_RE = new RegExp(
  '验证码|校验码|验证代码|动态码|安全码|认证码|确认码|登录码|登录代码|临时代码|访问代码|' +
  '一次性(?:密码|代码)|verification\\s*(?:code|number)|security\\s*(?:code|number)|' +
  'authentication\\s*code|confirmation\\s*code|(?:sign[ -]?in|login)\\s*code|' +
  'one[ -]?time\\s*(?:code|password|passcode)|\\botp\\b|\\bpasscode\\b|\\bpin\\s*code\\b|' +
  '認証コード|确认代码',
  'i'
);

const CODE_HINT_GLOBAL_RE = new RegExp(CODE_HINT_RE.source, 'gi');

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function normalizeMailServer(server) {
  const s = String(server || '').trim().replace(/\/+$/, '');
  return /^https?:\/\//i.test(s) ? s : DEFAULT_MAIL_SERVER;
}

/**
 * 解析新邮箱输入（单邮箱 或 3/4 段自动接码凭证）。
 * 返回 { email, mailPassword, clientId, refreshToken, hasAutoToken } 或 null（格式无效）。
 */
function parseNewMailInput(raw) {
  const text = String(raw || '').trim();
  if (!text) return null;
  let parts = text.split(/\s*(?:-{4,}|\t+|\|)\s*/).map((x) => x.trim());
  if (parts.length === 1 && text.includes(':')) {
    const colonParts = text.split(':').map((x) => x.trim());
    if (colonParts.length === 3 || colonParts.length === 4) {
      parts = colonParts;
    }
  }
  if (parts.length === 1) {
    const email = parts[0].toLowerCase();
    if (!EMAIL_RE.test(email)) return null;
    return { email, mailPassword: '', clientId: '', refreshToken: '', hasAutoToken: false };
  }
  if (parts.length === 3) {
    const [emailRaw, clientId, refreshToken] = parts;
    const email = emailRaw.toLowerCase();
    if (!EMAIL_RE.test(email) || !GUID_RE.test(clientId) || refreshToken.length < 20) return null;
    return { email, mailPassword: '', clientId, refreshToken, hasAutoToken: true };
  }
  if (parts.length === 4) {
    const [emailRaw, mailPassword, clientId, refreshToken] = parts;
    const email = emailRaw.toLowerCase();
    if (!EMAIL_RE.test(email) || !GUID_RE.test(clientId) || refreshToken.length < 20) return null;
    return { email, mailPassword, clientId, refreshToken, hasAutoToken: true };
  }
  return null;
}

function decodeHtmlEntities(s) {
  return String(s || '')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/&#(\d+);/g, (_, n) => {
      const code = parseInt(n, 10);
      return Number.isFinite(code) ? String.fromCharCode(code) : _;
    })
    .replace(/&#x([0-9a-f]+);/gi, (_, h) => {
      const code = parseInt(h, 16);
      return Number.isFinite(code) ? String.fromCharCode(code) : _;
    });
}

function stripHtml(htmlText) {
  if (!htmlText) return '';
  let t = String(htmlText);
  t = t.replace(/<style[\s\S]*?<\/style>/gi, ' ');
  t = t.replace(/<script[\s\S]*?<\/script>/gi, ' ');
  t = t.replace(/<br\s*\/?>/gi, '\n');
  t = t.replace(/<\/(?:p|div|li|tr|h[1-6])>/gi, '\n');
  t = t.replace(/<[^>]+>/g, ' ');
  t = decodeHtmlEntities(t);
  t = t.replace(/[ \t]+\n/g, '\n');
  t = t.replace(/\n{3,}/g, '\n\n');
  return t.trim();
}

function extractCodes(subject, text, htmlText) {
  let content = `${subject || ''}\n${text || ''}\n${stripHtml(htmlText || '')}`;
  content = content.replace(/\ufeff/g, '').replace(/\u00a0/g, ' ').replace(/\r\n/g, '\n');
  content = content.replace(/[０-９]/g, (c) => String(c.charCodeAt(0) - 0xFF10));
  content = content.slice(0, 200000);
  if (!CODE_HINT_RE.test(content)) return [];

  const norm = (s) => s.replace(/[ \t\u00a0\u2010-\u2015-]+/g, '').toUpperCase();
  const hintPositions = [];
  let hm;
  CODE_HINT_GLOBAL_RE.lastIndex = 0;
  while ((hm = CODE_HINT_GLOBAL_RE.exec(content)) !== null) {
    hintPositions.push(hm.index);
  }

  const pat = /(^|[^A-Z0-9])(\d{3}[ \t\u00a0\u2010-\u2015-]+\d{3}|\d{2}(?:[ \t\u00a0\u2010-\u2015-]+\d{2}){2}|[A-Z0-9]{4,10})(?=$|[^A-Z0-9])/gim;
  const best = new Map();
  let m;
  while ((m = pat.exec(content)) !== null) {
    const val = norm(m[2]);
    if (!/\d/.test(val)) continue;
    if (/^\d+$/.test(val)) {
      if (val.length < 4 || val.length > 8) continue;
      if (/^(?:19|20)\d{2}$/.test(val) || /^(?:19|20)\d{6}$/.test(val)) continue;
      if (val.length === 5) {
        const before = content.slice(Math.max(0, m.index - 6), m.index);
        if (/\b[A-Z]{2}\s*$/.test(before)) continue;
        if (!hintPositions.some((hs) => Math.abs(m.index - hs) <= 160)) continue;
      }
    } else if (!(val.length >= 4 && val.length <= 10 && /^[A-Z0-9]+$/.test(val))) {
      continue;
    }
    const endIdx = m.index + m[0].length;
    const after = content.slice(endIdx, endIdx + 1);
    const prevSlice = content.slice(m.index, m.index + m[1].length + 1);
    if (after === '@' || prevSlice.includes('/') || prevSlice.includes('_')) continue;

    let dist = 1e9;
    for (const hs of hintPositions) {
      const d = Math.abs(m.index - hs);
      if (d < dist) dist = d;
    }
    const score = -dist * 0.01;
    if (!best.has(val) || score > best.get(val)) best.set(val, score);
  }
  return Array.from(best.entries())
    .sort((a, b) => b[1] - a[1])
    .map(([v]) => v);
}

/**
 * 从邮件列表里提取验证码；优先 6 位数字。
 * sinceTs 为秒级 epoch；忽略早于 sinceTs - 120s 的旧邮件。
 */
function mailCodeFromMessages(messages, sinceTs = 0, excludeCodes = null) {
  const items = Array.isArray(messages) ? messages.slice() : [];
  const excluded = new Set();
  if (excludeCodes) {
    for (const c of excludeCodes) {
      const s = String(c || '').trim().toUpperCase();
      if (s) excluded.add(s);
    }
  }
  items.sort((a, b) => String((b && b.date) || '').localeCompare(String((a && a.date) || '')));
  for (const m of items) {
    if (!m || typeof m !== 'object') continue;
    const d = String(m.date || '').trim();
    if (sinceTs && d) {
      const iso = d.endsWith('Z') || /[+-]\d{2}:?\d{2}$/.test(d) ? d : d.replace(' ', 'T') + 'Z';
      const tsMs = Date.parse(iso);
      if (Number.isFinite(tsMs) && tsMs / 1000 < sinceTs - 120) continue;
    }
    const codes = extractCodes(m.subject, m.text, m.html).filter((c) => !excluded.has(String(c || '').trim().toUpperCase()));
    for (const c of codes) {
      if (/^\d{6}$/.test(c)) return c;
    }
    if (codes.length) return codes[0];
  }
  return '';
}

async function fetchMailMessages({
  email,
  clientId,
  refreshToken,
  mailServer = DEFAULT_MAIL_SERVER,
  folder = 'inbox',
  limit = 10,
  timeoutMs = 45000,
}) {
  const base = normalizeMailServer(mailServer);
  const payload = JSON.stringify({
    email: String(email || '').trim().toLowerCase(),
    clientId: String(clientId || '').trim(),
    refreshToken: String(refreshToken || '').trim(),
    folder: folder || 'inbox',
    limit: Number(limit || 10),
  });
  const headers = {
    'Content-Type': 'application/json',
    Origin: base,
    Referer: base + '/',
  };
  let lastErr = '';
  for (const ep of ['imap', 'graph']) {
    const url = `${base}/api/${ep}`;
    try {
      const resp = await fetch(url, {
        method: 'POST',
        headers,
        body: payload,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!resp.ok) {
        lastErr = `${ep} HTTP ${resp.status}`;
        if (ep === 'imap' && [413, 415, 429].includes(resp.status)) continue;
        if (ep === 'graph') return { messages: null, refreshToken: null, error: lastErr };
        continue;
      }
      const data = await resp.json();
      if (data && data.success && Array.isArray(data.messages)) {
        return {
          messages: data.messages,
          refreshToken: data.refreshToken || refreshToken,
          error: '',
        };
      }
      lastErr = (data && (data.error || data.message)) ? String(data.error || data.message) : `${ep} 返回失败`;
      if (ep === 'graph') return { messages: null, refreshToken: null, error: lastErr };
    } catch (e) {
      lastErr = `${ep} 请求异常: ${e && e.message || e}`;
      if (ep === 'graph') return { messages: null, refreshToken: null, error: lastErr };
    }
  }
  return { messages: null, refreshToken: null, error: lastErr || '取件失败' };
}

async function waitForMailCode({
  email,
  clientId,
  refreshToken,
  mailServer = DEFAULT_MAIL_SERVER,
  maxWaitSec = 180,
  pollSec = 5,
  sinceTs = 0,
  excludeCodes = null,
  log,
  onAttempt,
  shouldStop,
}) {
  const emit = typeof log === 'function' ? log : () => {};
  const deadline = Date.now() + Math.max(1, Number(maxWaitSec || 180)) * 1000;
  let token = String(refreshToken || '').trim();
  let lastErr = '';
  let attempt = 0;

  while (Date.now() < deadline) {
    if (typeof shouldStop === 'function' && shouldStop()) {
      return { code: '', refreshToken: token, error: '已取消自动取码' };
    }
    attempt += 1;
    if (typeof onAttempt === 'function') onAttempt(attempt);
    const res = await fetchMailMessages({
      email,
      clientId,
      refreshToken: token,
      mailServer,
    });
    if (res.refreshToken && String(res.refreshToken).trim() !== token) {
      token = String(res.refreshToken).trim();
    }
    if (!res.messages) {
      lastErr = res.error || '取件失败（凭证可能失效或接码接口异常）';
      emit(`第 ${attempt} 次自动拉取新邮箱失败：${lastErr}`);
    } else {
      const code = mailCodeFromMessages(res.messages, sinceTs, excludeCodes);
      if (code) {
        emit(`已从新邮箱自动读取到验证码（第 ${attempt} 次轮询）`);
        return { code, refreshToken: token, error: '' };
      }
      lastErr = '';
      emit(`第 ${attempt} 次自动拉取新邮箱：暂未收到新验证码邮件，继续等待…`);
    }
    const waitMs = Math.max(500, Number(pollSec || 5) * 1000);
    const stepMs = 500;
    let waited = 0;
    while (waited < waitMs && Date.now() < deadline) {
      if (typeof shouldStop === 'function' && shouldStop()) {
        return { code: '', refreshToken: token, error: '已取消自动取码' };
      }
      await sleep(Math.min(stepMs, waitMs - waited));
      waited += stepMs;
    }
  }
  return {
    code: '',
    refreshToken: token,
    error: lastErr || `${Math.round(Number(maxWaitSec || 180))} 秒内未在最新邮件里找到验证码，请检查凭证或手动填写`,
  };
}

module.exports = {
  DEFAULT_MAIL_SERVER,
  GUID_RE,
  EMAIL_RE,
  parseNewMailInput,
  stripHtml,
  extractCodes,
  mailCodeFromMessages,
  fetchMailMessages,
  waitForMailCode,
};
