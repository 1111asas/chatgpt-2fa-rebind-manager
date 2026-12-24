'use strict';

/**
 * 本地账号仓库（data/accounts.json）
 * 存：邮箱、密码、当前 TOTP 密钥（Base32）、otpauth 链接、时间。
 * 只在 127.0.0.1 的本地界面里显示，不联网上传。
 */

const fs = require('fs');
const path = require('path');

const DATA_DIR = process.env.CHATGPT_2FA_DATA_DIR
  ? path.resolve(process.env.CHATGPT_2FA_DATA_DIR)
  : path.join(__dirname, '..', 'data');
const FILE = path.join(DATA_DIR, 'accounts.json');
const SETTINGS_FILE = path.join(DATA_DIR, 'settings.json');
const QUEUE_FILE = path.join(DATA_DIR, 'queue.json');
const PENDING_FILE = path.join(DATA_DIR, 'pending-enroll.json');
const REBIND_HISTORY_FILE = path.join(DATA_DIR, 'rebind-history.json');
const TOKENS_FILE = path.join(DATA_DIR, 'tokens.json');
const MAIL_CREDS_FILE = path.join(DATA_DIR, 'mail-creds.json');

function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });
}

function load() {
  try {
    if (!fs.existsSync(FILE)) return { version: 2, accounts: [] };
    const raw = fs.readFileSync(FILE, 'utf8');
    const data = JSON.parse(raw);
    if (!data || !Array.isArray(data.accounts)) return { version: 2, accounts: [] };
    return data;
  } catch {
    return { version: 2, accounts: [] };
  }
}

function save(data) {
  ensureDir();
  fs.writeFileSync(FILE, JSON.stringify(data, null, 2), 'utf8');
}

function find(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  return data.accounts.find((a) => String(a.email || '').toLowerCase() === key) || null;
}

function list() {
  const data = load();
  return data.accounts.slice().sort((a, b) => String(b.updatedAt || '').localeCompare(String(a.updatedAt || '')));
}

/**
 * 新增或更新一条。
 * password / secret 传 undefined 表示「不知道，保留原值」；传 '' 才会清空。
 */
function addOrUpdate(account) {
  const data = load();
  const key = String(account.email || '').trim().toLowerCase();
  const existing = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  const now = new Date().toISOString();
  const record = existing
    ? existing
    : { email: account.email, password: '', secret: '', otpauth: '', createdAt: now, updatedAt: now };

  record.email = account.email;
  record.updatedAt = now;
  if (account.password !== undefined) record.password = String(account.password);
  if (account.secret !== undefined) {
    record.secret = account.secret;
    record.otpauth = account.otpauth || buildOtpauth(account.email, account.secret);
  }
  // 会员信息（导出 sub2api / 登录时顺带获取；不是必填）
  if (account.planType !== undefined) record.planType = String(account.planType || '');
  if (account.planExpiresAt !== undefined) record.planExpiresAt = String(account.planExpiresAt || '');
  if (account.planType !== undefined || account.planExpiresAt !== undefined) record.planUpdatedAt = now;
  // 分类与自定义备注
  if (account.category !== undefined) record.category = String(account.category || '').trim().slice(0, 32);
  if (account.note !== undefined) record.note = String(account.note || '').trim().slice(0, 200);
  if (account.healthStatus !== undefined) record.healthStatus = String(account.healthStatus || '');
  if (account.healthMessage !== undefined) record.healthMessage = String(account.healthMessage || '');
  if (account.healthCheckedAt !== undefined) record.healthCheckedAt = String(account.healthCheckedAt || '');
  if (account.healthSource !== undefined) record.healthSource = String(account.healthSource || '');
  if (!record.otpauth && record.secret) record.otpauth = buildOtpauth(record.email, record.secret);

  if (!existing) data.accounts.push(record);
  save(data);

  // 再存一份好读的文本备份，方便人工查看/导入
  try {
    const safe = String(account.email).replace(/[^a-zA-Z0-9@._-]/g, '_');
    fs.writeFileSync(
      path.join(DATA_DIR, `2fa-${safe}.txt`),
      [
        'ChatGPT 账号（本机保存）',
        '邮箱: ' + record.email,
        '密码: ' + (record.password || ''),
        '2FA 密钥: ' + (record.secret || ''),
        'otpauth: ' + (record.otpauth || ''),
        '保存时间: ' + record.updatedAt,
        '',
      ].join('\n'),
      'utf8'
    );
  } catch {}

  return record;
}

function remove(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const before = data.accounts.length;
  data.accounts = data.accounts.filter((a) => String(a.email || '').toLowerCase() !== key);
  if (data.accounts.length === before) return false;
  save(data);
  clearToken(email);
  clearMailCred(email);
  try {
    const safe = String(email).replace(/[^a-zA-Z0-9@._-]/g, '_');
    const f = path.join(DATA_DIR, `2fa-${safe}.txt`);
    if (fs.existsSync(f)) fs.unlinkSync(f);
  } catch {}
  return true;
}

function buildOtpauth(email, secret) {
  return (
    'otpauth://totp/' +
    encodeURIComponent('OpenAI:' + email) +
    '?secret=' + secret +
    '&issuer=OpenAI'
  );
}

// ---------------- 回传额度 ----------------
// 一个账号完成「改 2FA + 退出所有会话」= 1 个额度；每成功回传一次 Codex 授权链接，消耗 1 个。

function markTwofaChanged(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const rec = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  if (!rec) return false;
  rec.twofaChangedAt = new Date().toISOString();
  rec.quotaUsedAt = '';
  save(data);
  return true;
}

function markQuotaUsed(email) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const rec = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  if (!rec) return false;
  rec.quotaUsedAt = new Date().toISOString();
  save(data);
  return true;
}

function quotaState() {
  const accounts = load().accounts;
  const pick = (a) => ({
    email: a.email, password: a.password || '', secret: a.secret || '',
    twofaChangedAt: a.twofaChangedAt || '', quotaUsedAt: a.quotaUsedAt || '',
  });
  const ready = accounts.filter((a) => a.twofaChangedAt && !a.quotaUsedAt).map(pick)
    .sort((a, b) => String(a.twofaChangedAt).localeCompare(String(b.twofaChangedAt)));
  const used = accounts.filter((a) => a.quotaUsedAt).map(pick)
    .sort((a, b) => String(b.quotaUsedAt).localeCompare(String(a.quotaUsedAt)));
  return { available: ready, used };
}

// ---------------- 长期设置（2FA 网站默认值） ----------------

function loadSettings() {
  try {
    const raw = fs.readFileSync(SETTINGS_FILE, 'utf8');
    const j = JSON.parse(raw) || {};
    return {
      twofaSiteUrl: String(j.twofaSiteUrl || ''),
      siteEmail: String(j.siteEmail || ''),
      sitePassword: String(j.sitePassword || ''),
      queueSlots: clampInt(j.queueSlots, 5, 1, 10),
      exportSlots: clampInt(j.exportSlots, 5, 1, 10),
      keepAliveMinutes: clampInt(j.keepAliveMinutes, 30, 1, 240),
      protocolProxy: String(j.protocolProxy !== undefined ? j.protocolProxy : 'auto').trim() || 'auto',
      protocolProxyPool: String(j.protocolProxyPool || ''),
      protocolSlots: clampInt(j.protocolSlots, 5, 1, 20),
      protocolTimeoutSec: clampInt(j.protocolTimeoutSec, 40, 15, 180),
      protocolPython: String(j.protocolPython || '').trim(),
      autoCheckUpdate: j.autoCheckUpdate !== undefined ? !!j.autoCheckUpdate : true,
      ignoredUpdateSha: String(j.ignoredUpdateSha || '').trim(),
    };
  } catch {
    return {
      twofaSiteUrl: '', siteEmail: '', sitePassword: '',
      queueSlots: 5, exportSlots: 5, keepAliveMinutes: 30,
      protocolProxy: 'auto', protocolProxyPool: '', protocolSlots: 5, protocolTimeoutSec: 40, protocolPython: '',
      autoCheckUpdate: true, ignoredUpdateSha: '',
    };
  }
}

function clampInt(v, dflt, min, max) {
  const n = parseInt(v, 10);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, n));
}

function saveSettings(s) {
  ensureDir();
  const cur = loadSettings();
  if (s.twofaSiteUrl !== undefined) cur.twofaSiteUrl = String(s.twofaSiteUrl || '');
  if (s.siteEmail !== undefined) cur.siteEmail = String(s.siteEmail || '');
  if (s.sitePassword !== undefined) cur.sitePassword = String(s.sitePassword || '');
  if (s.queueSlots !== undefined) cur.queueSlots = clampInt(s.queueSlots, 5, 1, 10);
  if (s.exportSlots !== undefined) cur.exportSlots = clampInt(s.exportSlots, 5, 1, 10);
  if (s.keepAliveMinutes !== undefined) cur.keepAliveMinutes = clampInt(s.keepAliveMinutes, 30, 1, 240);
  if (s.protocolProxy !== undefined) cur.protocolProxy = String(s.protocolProxy || 'auto').trim() || 'auto';
  if (s.protocolProxyPool !== undefined) cur.protocolProxyPool = String(s.protocolProxyPool || '');
  if (s.protocolSlots !== undefined) cur.protocolSlots = clampInt(s.protocolSlots, 5, 1, 20);
  if (s.protocolTimeoutSec !== undefined) cur.protocolTimeoutSec = clampInt(s.protocolTimeoutSec, 40, 15, 180);
  if (s.protocolPython !== undefined) cur.protocolPython = String(s.protocolPython || '').trim();
  if (s.autoCheckUpdate !== undefined) cur.autoCheckUpdate = !!s.autoCheckUpdate;
  if (s.ignoredUpdateSha !== undefined) cur.ignoredUpdateSha = String(s.ignoredUpdateSha || '').trim();
  fs.writeFileSync(SETTINGS_FILE, JSON.stringify(cur, null, 2), 'utf8');
  return cur;
}

// ---------------- 队列（持久化） ----------------

function loadQueue() {
  try {
    const raw = fs.readFileSync(QUEUE_FILE, 'utf8');
    const j = JSON.parse(raw);
    if (j && Array.isArray(j.items)) return j;
  } catch {}
  return { items: [] };
}

function saveQueue(q) {
  ensureDir();
  fs.writeFileSync(QUEUE_FILE, JSON.stringify(q, null, 2), 'utf8');
}

// ---------------- 导出记录（data/exports.json）：每个账号 最近一次导出文件/时间/方式 ----------------

const EXPORTS_FILE = path.join(DATA_DIR, 'exports.json');

function loadExports() {
  try {
    const j = JSON.parse(fs.readFileSync(EXPORTS_FILE, 'utf8'));
    return (j && typeof j === 'object') ? j : {};
  } catch { return {}; }
}

function markExported(email, info) {
  const key = String(email || '').trim().toLowerCase();
  if (!key) return;
  const all = loadExports();
  all[key] = Object.assign({ email, exportedAt: new Date().toISOString() }, info || {});
  try { fs.writeFileSync(EXPORTS_FILE, JSON.stringify(all, null, 2), 'utf8'); } catch {}
}

function exportInfo(email) {
  return loadExports()[String(email || '').trim().toLowerCase()] || null;
}

/**
 * 新 TOTP 已经 mfa/enroll 拿到、但还没 activate 成功时，先把密钥落盘，
 * 防止中途出错丢了新密钥。激活并写入账号仓库后调用 clearPendingEnroll 删除。
 */
function savePendingEnroll(obj) {
  ensureDir();
  fs.writeFileSync(PENDING_FILE, JSON.stringify(obj, null, 2), 'utf8');
}

function loadPendingEnroll() {
  try {
    const raw = fs.readFileSync(PENDING_FILE, 'utf8');
    return JSON.parse(raw);
  } catch { return null; }
}

function clearPendingEnroll() {
  try { if (fs.existsSync(PENDING_FILE)) fs.unlinkSync(PENDING_FILE); } catch {}
}

function safeEmailSlug(email) {
  return String(email || '').replace(/[^a-zA-Z0-9@._-]/g, '_');
}

/**
 * 换绑邮箱后更新本地仓库（accounts.json、2fa-<email>.txt、exports.json）。
 * 保留密码、2FA 密钥、会员信息与修改记录；如存在同新邮箱的旧记录则合并去重。
 */
function renameEmail(oldEmail, newEmail, fallback = {}) {
  const oldTrim = String(oldEmail || '').trim();
  const newTrim = String(newEmail || '').trim().toLowerCase();
  const oldKey = oldTrim.toLowerCase();
  if (!oldKey || !newTrim) throw new Error('renameEmail 缺少邮箱参数');

  const data = load();
  const now = new Date().toISOString();
  const oldIdx = data.accounts.findIndex((a) => String(a.email || '').toLowerCase() === oldKey);
  const newIdx = data.accounts.findIndex((a) => String(a.email || '').toLowerCase() === newTrim);

  let record;
  const seedHist = [];
  if (oldIdx >= 0 && Array.isArray(data.accounts[oldIdx].emailHistory)) {
    seedHist.push(...data.accounts[oldIdx].emailHistory);
  }
  if (newIdx >= 0 && newIdx !== oldIdx && Array.isArray(data.accounts[newIdx].emailHistory)) {
    seedHist.push(...data.accounts[newIdx].emailHistory);
  }
  if (oldIdx >= 0) {
    record = data.accounts[oldIdx];
    if (newIdx >= 0 && newIdx !== oldIdx) {
      data.accounts.splice(newIdx, 1);
    }
  } else if (newIdx >= 0) {
    record = data.accounts[newIdx];
  } else {
    record = { email: newTrim, password: '', secret: '', otpauth: '', createdAt: now, updatedAt: now };
    data.accounts.push(record);
  }

  // 保留此前单跳 previousEmail（兼容老版本数据）
  if (record.previousEmail && String(record.previousEmail).toLowerCase() !== oldKey && !seedHist.length) {
    seedHist.push({
      oldEmail: String(record.previousEmail),
      newEmail: oldTrim,
      at: record.emailReboundAt || record.updatedAt || '',
      engine: '',
    });
  }
  const newHop = { oldEmail: oldTrim, newEmail: newTrim, at: now, engine: String(fallback.engine || '') };
  const merged = [];
  const seen = new Set();
  for (const h of [newHop, ...seedHist]) {
    if (!h || !h.oldEmail || !h.newEmail) continue;
    const k = `${String(h.oldEmail).toLowerCase()}->${String(h.newEmail).toLowerCase()}|${String(h.at || '').slice(0, 19)}`;
    if (seen.has(k)) continue;
    seen.add(k);
    merged.push({
      oldEmail: String(h.oldEmail),
      newEmail: String(h.newEmail),
      at: String(h.at || ''),
      engine: String(h.engine || ''),
    });
    if (merged.length >= 50) break;
  }

  record.email = newTrim;
  record.previousEmail = oldTrim;
  record.emailReboundAt = now;
  record.emailHistory = merged;
  record.updatedAt = now;
  if (!record.password && fallback.password !== undefined && fallback.password !== '') {
    record.password = String(fallback.password);
  }
  if (!record.secret && fallback.secret !== undefined && fallback.secret !== '') {
    record.secret = String(fallback.secret);
  }
  if (record.secret) {
    record.otpauth = buildOtpauth(newTrim, record.secret);
  }
  save(data);

  // 更新文本备份文件
  try {
    const oldSafe = safeEmailSlug(oldTrim);
    const newSafe = safeEmailSlug(newTrim);
    if (oldSafe !== newSafe) {
      const oldTxt = path.join(DATA_DIR, `2fa-${oldSafe}.txt`);
      if (fs.existsSync(oldTxt)) fs.unlinkSync(oldTxt);
    }
    fs.writeFileSync(
      path.join(DATA_DIR, `2fa-${newSafe}.txt`),
      [
        'ChatGPT 账号（本机保存）',
        '邮箱: ' + record.email,
        '原邮箱: ' + oldTrim,
        ...(record.emailHistory && record.emailHistory.length > 1
          ? ['历史换绑: ' + record.emailHistory.map((h) => `${h.oldEmail} -> ${h.newEmail}`).join(' ; ')]
          : []),
        '密码: ' + (record.password || ''),
        '2FA 密钥: ' + (record.secret || ''),
        'otpauth: ' + (record.otpauth || ''),
        '保存时间: ' + record.updatedAt,
        '',
      ].join('\n'),
      'utf8'
    );
  } catch {}

  // 迁移 exports.json 键
  try {
    if (oldKey !== newTrim) {
      const all = loadExports();
      if (all[oldKey]) {
        all[newTrim] = Object.assign({}, all[oldKey], { email: newTrim });
        delete all[oldKey];
        fs.writeFileSync(EXPORTS_FILE, JSON.stringify(all, null, 2), 'utf8');
      }
    }
  } catch {}

  renameToken(oldTrim, newTrim);

  return record;
}

function loadRebindHistory() {
  try {
    if (!fs.existsSync(REBIND_HISTORY_FILE)) return [];
    const j = JSON.parse(fs.readFileSync(REBIND_HISTORY_FILE, 'utf8'));
    return Array.isArray(j) ? j : [];
  } catch {
    return [];
  }
}

function appendRebindHistory(entry) {
  ensureDir();
  const list = loadRebindHistory();
  list.unshift({
    oldEmail: String(entry.oldEmail || ''),
    newEmail: String(entry.newEmail || ''),
    at: entry.at || new Date().toISOString(),
    changed2fa: !!entry.changed2fa,
    newSecretPresent: !!entry.newSecretPresent,
    engine: String(entry.engine || ''),
  });
  if (list.length > 500) list.length = 500;
  fs.writeFileSync(REBIND_HISTORY_FILE, JSON.stringify(list, null, 2), 'utf8');
  return list;
}

/**
 * 汇总某个账号的完整换绑邮箱历史链（最新在前，去重、防环）。
 * 合并 account.emailHistory、兼容旧字段 previousEmail，并沿 historyList 向上回溯。
 */
function buildEmailHistory(account, historyList) {
  if (!account || !account.email) return [];
  const hist = Array.isArray(historyList) ? historyList : [];
  const byKey = new Map();
  const push = (entry) => {
    if (!entry || !entry.oldEmail || !entry.newEmail) return;
    const oldLow = String(entry.oldEmail).trim().toLowerCase();
    const newLow = String(entry.newEmail).trim().toLowerCase();
    if (!oldLow || !newLow || oldLow === newLow) return;
    const at = String(entry.at || '');
    const k = `${oldLow}->${newLow}|${at.slice(0, 19)}`;
    const prev = byKey.get(k);
    if (prev) {
      if (!prev.engine && entry.engine) prev.engine = String(entry.engine);
      if (!prev.changed2fa && entry.changed2fa) prev.changed2fa = true;
      if (!prev.at && at) prev.at = at;
      return;
    }
    byKey.set(k, {
      oldEmail: String(entry.oldEmail).trim(),
      newEmail: String(entry.newEmail).trim(),
      at,
      engine: String(entry.engine || ''),
      changed2fa: !!entry.changed2fa,
    });
  };

  if (Array.isArray(account.emailHistory)) {
    for (const h of account.emailHistory) push(h);
  }
  const curLow = String(account.email).trim().toLowerCase();
  if (account.previousEmail) {
    const prevLow = String(account.previousEmail).trim().toLowerCase();
    const alreadyHas = Array.from(byKey.values()).some(
      (x) => x.oldEmail.toLowerCase() === prevLow && x.newEmail.toLowerCase() === curLow
    );
    if (!alreadyHas) {
      push({
        oldEmail: account.previousEmail,
        newEmail: account.email,
        at: account.emailReboundAt || account.updatedAt || '',
        engine: '',
        changed2fa: false,
      });
    }
  }

  // 从当前邮箱及已收集的旧邮箱继续向上回溯 rebind-history.json
  const queue = [curLow];
  for (const v of byKey.values()) queue.push(v.oldEmail.toLowerCase());
  const visited = new Set();
  while (queue.length) {
    const target = queue.shift();
    if (!target || visited.has(target)) continue;
    visited.add(target);
    for (const h of hist) {
      if (!h || !h.oldEmail || !h.newEmail) continue;
      if (String(h.newEmail).trim().toLowerCase() === target) {
        push(h);
        const oldLow = String(h.oldEmail).trim().toLowerCase();
        if (!visited.has(oldLow)) queue.push(oldLow);
      }
    }
  }

  // 若同一对 (old->new) 既有带 engine/changed2fa 的记录又有空字段记录，合并到时间戳相近的记录后去重
  const out = Array.from(byKey.values());
  out.sort((a, b) => String(b.at || '').localeCompare(String(a.at || '')));
  return out;
}

// ---------------- 分类、备注与测活状态 ----------------

function updateMeta(email, { category, note } = {}) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const rec = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  if (!rec) return null;
  if (category !== undefined) rec.category = String(category || '').trim().slice(0, 32);
  if (note !== undefined) rec.note = String(note || '').trim().slice(0, 200);
  rec.updatedAt = new Date().toISOString();
  save(data);
  return rec;
}

function batchSetCategory(emails, category) {
  const list = Array.isArray(emails) ? emails : [];
  const keys = new Set(list.map((e) => String(e || '').trim().toLowerCase()).filter(Boolean));
  if (!keys.size) return 0;
  const cat = String(category || '').trim().slice(0, 32);
  const data = load();
  let count = 0;
  const now = new Date().toISOString();
  for (const rec of data.accounts) {
    if (keys.has(String(rec.email || '').toLowerCase())) {
      rec.category = cat;
      rec.updatedAt = now;
      count++;
    }
  }
  if (count) save(data);
  return count;
}

function updateHealth(email, info = {}) {
  const data = load();
  const key = String(email || '').trim().toLowerCase();
  const rec = data.accounts.find((a) => String(a.email || '').toLowerCase() === key);
  if (!rec) return false;
  rec.healthStatus = String(info.status || '').slice(0, 32);
  rec.healthMessage = String(info.message || '').slice(0, 200);
  rec.healthSource = String(info.source || '').slice(0, 32);
  rec.healthCheckedAt = info.checkedAt || new Date().toISOString();
  if (info.planType) {
    rec.planType = String(info.planType);
    rec.planUpdatedAt = rec.healthCheckedAt;
  }
  if (info.planExpiresAt) {
    rec.planExpiresAt = String(info.planExpiresAt);
    rec.planUpdatedAt = rec.healthCheckedAt;
  }
  save(data);
  return true;
}

// ---------------- 本地 Token 缓存（data/tokens.json，仅本机使用，不下发前端） ----------------

function jwtExpSec(token) {
  const t = String(token || '').trim();
  const parts = t.split('.');
  if (parts.length < 2) return 0;
  try {
    const payload = JSON.parse(Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    const exp = Number(payload && payload.exp);
    return Number.isFinite(exp) && exp > 0 ? Math.floor(exp) : 0;
  } catch {
    return 0;
  }
}

function loadTokens() {
  try {
    if (!fs.existsSync(TOKENS_FILE)) return {};
    const j = JSON.parse(fs.readFileSync(TOKENS_FILE, 'utf8'));
    return (j && typeof j === 'object' && !Array.isArray(j)) ? j : {};
  } catch {
    return {};
  }
}

function saveTokensMap(map) {
  ensureDir();
  fs.writeFileSync(TOKENS_FILE, JSON.stringify(map, null, 2), 'utf8');
}

function saveToken(email, patch = {}) {
  const em = String(email || '').trim();
  const key = em.toLowerCase();
  if (!key) return null;
  const map = loadTokens();
  const cur = (map[key] && typeof map[key] === 'object') ? { ...map[key] } : { email: em };
  cur.email = em;
  if (patch.accessToken) {
    cur.accessToken = String(patch.accessToken).trim();
    cur.accessExp = jwtExpSec(cur.accessToken);
  }
  if (patch.sessionToken) cur.sessionToken = String(patch.sessionToken).trim();
  if (patch.refreshToken) cur.refreshToken = String(patch.refreshToken).trim();
  if (patch.idToken) cur.idToken = String(patch.idToken).trim();
  if (patch.planType) cur.planType = String(patch.planType).trim();
  if (patch.accountId) cur.accountId = String(patch.accountId).trim();
  if (patch.source) cur.source = String(patch.source).trim();
  cur.updatedAt = new Date().toISOString();
  if (!cur.accessToken && !cur.sessionToken && !cur.refreshToken) return null;
  map[key] = cur;
  saveTokensMap(map);
  return cur;
}

function getToken(email) {
  const key = String(email || '').trim().toLowerCase();
  if (!key) return null;
  const rec = loadTokens()[key];
  return (rec && typeof rec === 'object') ? rec : null;
}

function tokenMeta(email) {
  const rec = getToken(email);
  if (!rec) {
    return { hasCachedToken: false, cachedTokenKind: '', cachedTokenAt: '', accessValid: false };
  }
  const nowSec = Math.floor(Date.now() / 1000);
  const accessValid = !!(rec.accessToken && Number(rec.accessExp || jwtExpSec(rec.accessToken)) > nowSec + 60);
  const kind = rec.refreshToken ? 'oauth' : rec.sessionToken ? 'session' : rec.accessToken ? 'access' : '';
  return {
    hasCachedToken: !!kind,
    cachedTokenKind: kind,
    cachedTokenAt: rec.updatedAt || '',
    accessValid,
  };
}

function clearToken(email) {
  const key = String(email || '').trim().toLowerCase();
  if (!key) return;
  const map = loadTokens();
  if (Object.prototype.hasOwnProperty.call(map, key)) {
    delete map[key];
    try { saveTokensMap(map); } catch {}
  }
}

function renameToken(oldEmail, newEmail) {
  const oldKey = String(oldEmail || '').trim().toLowerCase();
  const newTrim = String(newEmail || '').trim().toLowerCase();
  if (!oldKey || !newTrim || oldKey === newTrim) return;
  const map = loadTokens();
  if (Object.prototype.hasOwnProperty.call(map, oldKey)) {
    map[newTrim] = Object.assign({}, map[oldKey], { email: newTrim });
    delete map[oldKey];
    try { saveTokensMap(map); } catch {}
  }
}

// ---------------- 本地邮箱收件凭证（data/mail-creds.json，仅本机使用，不下发前端） ----------------

function loadMailCreds() {
  try {
    if (!fs.existsSync(MAIL_CREDS_FILE)) return {};
    const j = JSON.parse(fs.readFileSync(MAIL_CREDS_FILE, 'utf8'));
    return (j && typeof j === 'object' && !Array.isArray(j)) ? j : {};
  } catch {
    return {};
  }
}

function saveMailCredsMap(map) {
  ensureDir();
  fs.writeFileSync(MAIL_CREDS_FILE, JSON.stringify(map, null, 2), 'utf8');
}

function saveMailCred(email, cred = {}) {
  const key = String(email || '').trim().toLowerCase();
  if (!key) return null;
  const map = loadMailCreds();
  const cur = (map[key] && typeof map[key] === 'object') ? { ...map[key] } : { email: key };
  cur.email = key;
  if (cred.clientId) cur.clientId = String(cred.clientId).trim();
  if (cred.refreshToken) cur.refreshToken = String(cred.refreshToken).trim();
  if (cred.mailPassword !== undefined) cur.mailPassword = String(cred.mailPassword || '');
  if (cred.mailServer && String(cred.mailServer).trim()) cur.mailServer = String(cred.mailServer).trim();
  if (!cur.clientId || !cur.refreshToken) return null;
  cur.updatedAt = new Date().toISOString();
  map[key] = cur;
  saveMailCredsMap(map);
  return cur;
}

function getMailCred(email) {
  const key = String(email || '').trim().toLowerCase();
  if (!key) return null;
  const rec = loadMailCreds()[key];
  if (!rec || typeof rec !== 'object' || !rec.clientId || !rec.refreshToken) return null;
  return rec;
}

function mailCredMeta(email) {
  const rec = getMailCred(email);
  return {
    hasMailCred: !!rec,
    mailCredAt: (rec && rec.updatedAt) || '',
  };
}

function clearMailCred(email) {
  const key = String(email || '').trim().toLowerCase();
  if (!key) return;
  const map = loadMailCreds();
  if (Object.prototype.hasOwnProperty.call(map, key)) {
    delete map[key];
    try { saveMailCredsMap(map); } catch {}
  }
}

module.exports = { load, save, find, list, addOrUpdate, remove, renameEmail, buildOtpauth, DATA_DIR,
  loadSettings, saveSettings, loadQueue, saveQueue,
  savePendingEnroll, loadPendingEnroll, clearPendingEnroll,
  loadExports, markExported, exportInfo,
  loadRebindHistory, appendRebindHistory, buildEmailHistory,
  updateMeta, batchSetCategory, updateHealth,
  jwtExpSec, saveToken, getToken, tokenMeta, clearToken,
  loadMailCreds, saveMailCred, getMailCred, mailCredMeta, clearMailCred,
  markTwofaChanged, markQuotaUsed, quotaState };
