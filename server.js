/**
 * 豆绘工坊 · 时效卡密验密后端 V1.2（Render 版）
 * 由 Cloudflare Worker 版移植：时效卡密（首次激活计时、时限内不限次）、
 * 设备绑定（默认2台）、冻结/撤销/解绑售后、卡密仅存 SHA-256 哈希。
 * 数据存 Postgres（DATABASE_URL）；无则内存（本地测试）。
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';
const CODE_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const CODE_RE = /^DOU-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}-[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{4}$/;
const DEFAULT_MAX_DEVICES = 2;

let pool = null;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
}
const mem = { keys: new Map(), rates: new Map() };

async function initDb() {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS card_keys_v2 (
      key_hash TEXT PRIMARY KEY,
      rec JSONB NOT NULL
    );
    CREATE TABLE IF NOT EXISTS daily_rates_v2 (
      rate_key TEXT PRIMARY KEY,
      cnt INT NOT NULL DEFAULT 0
    );
  `);
}

async function getRec(hash) {
  if (pool) {
    const r = await pool.query('SELECT rec FROM card_keys_v2 WHERE key_hash=$1', [hash]);
    return r.rows.length ? r.rows[0].rec : null;
  }
  return mem.keys.get(hash) || null;
}
async function putRec(hash, rec) {
  if (pool) {
    await pool.query(
      'INSERT INTO card_keys_v2(key_hash,rec) VALUES($1,$2) ON CONFLICT(key_hash) DO UPDATE SET rec=$2',
      [hash, JSON.stringify(rec)]);
  } else mem.keys.set(hash, rec);
}

const sha256Hex = s => crypto.createHash('sha256').update(s).digest('hex');
function timingSafeEqual(a, b) {
  const ba = Buffer.from(String(a || '')), bb = Buffer.from(String(b || ''));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
function makeCode() {
  const seg = () => Array.from({ length: 4 }, () => CODE_CHARS[crypto.randomInt(CODE_CHARS.length)]).join('');
  return `DOU-${seg()}-${seg()}`;
}
const formatDuration = h => h >= 87600 ? '永久' : (h % 24 === 0 && h >= 24) ? `${h / 24} 天` : `${h} 小时`;
const normalizeCode = raw => String(raw || '').trim().toUpperCase();
function appendHistory(rec, action, reason) {
  const list = Array.isArray(rec.history) ? rec.history : [];
  list.push({ at: Date.now(), action, reason: String(reason || '').trim().slice(0, 120) });
  rec.history = list.slice(-20);
}
function deriveStatus(rec, now) {
  if (rec.revoked) return 'revoked';
  if (rec.frozen) return 'frozen';
  if (!rec.activatedAt) {
    if (rec.shelfExpireAt && now > rec.shelfExpireAt) return 'shelf_expired';
    return 'unused';
  }
  if (rec.expireAt && now >= rec.expireAt) return 'expired';
  return 'active';
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, x-admin-secret',
  'Cache-Control': 'no-store',
};
function sendJson(res, data, status = 200) {
  res.writeHead(status, { 'Content-Type': 'application/json;charset=utf-8', ...CORS });
  res.end(JSON.stringify(data));
}
function readBody(req) {
  return new Promise(resolve => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 4096) req.destroy(); });
    req.on('end', () => { try { resolve(JSON.parse(data)); } catch { resolve(null); } });
    req.on('error', () => resolve(null));
  });
}

async function handleStatus(req, res) {
  const body = await readBody(req);
  if (!body) return sendJson(res, { ok: false, error: '请求格式错误' }, 400);
  const code = normalizeCode(body.code);
  if (!CODE_RE.test(code)) return sendJson(res, { ok: false, error: '卡密无效，请检查是否输入正确' }, 400);
  const rec = await getRec(sha256Hex(code));
  if (!rec) return sendJson(res, { ok: false, error: '卡密无效，请检查是否输入正确' }, 404);
  if (typeof rec.durationHours !== 'number') return sendJson(res, { ok: false, error: '卡密记录异常，请联系客服处理' }, 500);
  const now = Date.now(), status = deriveStatus(rec, now);
  if (status === 'revoked') return sendJson(res, { ok: false, status, error: '该卡密已被撤销（可能已退款或作废）' }, 403);
  if (status === 'frozen') return sendJson(res, { ok: false, status, error: '该卡密当前已被冻结，请联系客服处理' }, 403);
  if (status === 'shelf_expired') return sendJson(res, { ok: false, status, error: '该卡密已超过未激活有效期，请联系客服处理' }, 403);
  const activated = Boolean(rec.activatedAt);
  return sendJson(res, {
    ok: true, status,
    durationHours: rec.durationHours, durationLabel: formatDuration(rec.durationHours),
    activated, activatedAt: rec.activatedAt || null, expireAt: rec.expireAt || null,
    remainingMs: activated ? Math.max(0, (rec.expireAt || 0) - now) : rec.durationHours * 3600 * 1000,
    expired: status === 'expired', exportCount: rec.exportCount || 0,
    boundDeviceCount: (rec.boundDevices || []).length,
    maxDevices: rec.maxDevices || DEFAULT_MAX_DEVICES, serverNow: now,
  });
}

async function handleExport(req, res) {
  const body = await readBody(req);
  if (!body) return sendJson(res, { ok: false, error: '请求格式错误' }, 400);
  const code = normalizeCode(body.code);
  if (!CODE_RE.test(code)) return sendJson(res, { ok: false, error: '卡密无效，请检查是否输入正确' }, 400);
  const rawDeviceId = String(body.deviceId || '').trim();
  if (rawDeviceId.length < 8 || rawDeviceId.length > 128) {
    return sendJson(res, { ok: false, error: '缺少有效设备标识，请刷新页面后重试' }, 400);
  }
  const keyHash = sha256Hex(code);
  const rec = await getRec(keyHash);
  if (!rec) return sendJson(res, { ok: false, error: '卡密无效，请检查是否输入正确' }, 404);
  if (typeof rec.durationHours !== 'number') return sendJson(res, { ok: false, error: '卡密记录异常，请联系客服处理' }, 500);
  const now = Date.now(), pre = deriveStatus(rec, now);
  if (pre === 'revoked') return sendJson(res, { ok: false, status: pre, error: '该卡密已被撤销，无法继续使用' }, 403);
  if (pre === 'frozen') return sendJson(res, { ok: false, status: pre, error: '该卡密已被冻结，请联系客服处理' }, 403);
  if (pre === 'shelf_expired') return sendJson(res, { ok: false, status: pre, error: '该卡密已超过未激活有效期' }, 403);
  if (pre === 'expired') return sendJson(res, {
    ok: false, expired: true, status: pre, expireAt: rec.expireAt,
    error: `该 ${formatDuration(rec.durationHours)} 卡密已过期，如需继续使用请重新获取`,
  }, 403);

  const deviceHash = sha256Hex(`dev:${rawDeviceId}`).slice(0, 24);
  const bound = Array.isArray(rec.boundDevices) ? rec.boundDevices : [];
  const maxDevices = rec.maxDevices || DEFAULT_MAX_DEVICES;
  if (!bound.includes(deviceHash)) {
    if (bound.length >= maxDevices) {
      return sendJson(res, { ok: false, error: `该卡密已绑定 ${maxDevices} 台设备，无法在新设备使用；如更换了手机请联系客服解绑` }, 403);
    }
    bound.push(deviceHash); rec.boundDevices = bound;
  }

  // 单卡每日限频 120 次
  const rateKey = `${keyHash.slice(0, 16)}:${new Date().toISOString().slice(0, 10)}`;
  let dayCount;
  if (pool) {
    const r = await pool.query(
      `INSERT INTO daily_rates_v2(rate_key,cnt) VALUES($1,1)
       ON CONFLICT(rate_key) DO UPDATE SET cnt=daily_rates_v2.cnt+1 RETURNING cnt`, [rateKey]);
    dayCount = r.rows[0].cnt;
  } else {
    dayCount = (mem.rates.get(rateKey) || 0) + 1;
    mem.rates.set(rateKey, dayCount);
  }
  if (dayCount > 120) return sendJson(res, { ok: false, error: '今日请求过于频繁，请明天再试' }, 429);

  let justActivated = false;
  if (!rec.activatedAt) {
    rec.activatedAt = now;
    rec.expireAt = now + rec.durationHours * 3600 * 1000;
    justActivated = true;
    appendHistory(rec, 'activate', '首次解锁激活');
  }
  rec.exportCount = (rec.exportCount || 0) + 1;
  rec.lastUsedAt = now;
  await putRec(keyHash, rec);
  return sendJson(res, {
    ok: true, status: 'active', justActivated,
    durationHours: rec.durationHours, durationLabel: formatDuration(rec.durationHours),
    activatedAt: rec.activatedAt, expireAt: rec.expireAt,
    remainingMs: Math.max(0, rec.expireAt - now), exportCount: rec.exportCount,
    boundDeviceCount: bound.length, maxDevices, serverNow: now,
  });
}

async function handleGenerate(req, res) {
  if (!ADMIN_SECRET || !timingSafeEqual(req.headers['x-admin-secret'] || '', ADMIN_SECRET)) {
    return sendJson(res, { ok: false, error: 'Unauthorized' }, 401);
  }
  const payload = await readBody(req);
  if (!payload) return sendJson(res, { ok: false, error: '请求格式错误' }, 400);
  const count = Number(payload.count ?? 10);
  const hours = Number(payload.durationHours ?? 24);
  const shelf = Number(payload.shelfExpireDays ?? 0);
  const maxDev = Number(payload.maxDevices ?? DEFAULT_MAX_DEVICES);
  if (!Number.isInteger(count) || count < 1 || count > 200) return sendJson(res, { ok: false, error: 'count 必须为 1～200 的整数' }, 400);
  if (!Number.isFinite(hours) || hours < 1 || hours > 876000) return sendJson(res, { ok: false, error: 'durationHours 必须在 1～876000 之间' }, 400);
  if (!Number.isFinite(shelf) || shelf < 0 || shelf > 3650) return sendJson(res, { ok: false, error: 'shelfExpireDays 必须在 0～3650 之间' }, 400);
  if (!Number.isInteger(maxDev) || maxDev < 1 || maxDev > 10) return sendJson(res, { ok: false, error: 'maxDevices 必须为 1～10 的整数' }, 400);
  const note = String(payload.note || '').trim().slice(0, 120);
  const codes = [];
  for (let i = 0; i < count; i++) {
    let code, hash, unique = false;
    for (let a = 0; a < 6; a++) {
      code = makeCode(); hash = sha256Hex(code);
      if (!(await getRec(hash))) { unique = true; break; }
    }
    if (!unique) return sendJson(res, { ok: false, error: '生成卡密发生重复碰撞，请稍后重试' }, 500);
    await putRec(hash, {
      durationHours: hours, activatedAt: null, expireAt: null,
      shelfExpireAt: shelf > 0 ? Date.now() + shelf * 86400 * 1000 : null,
      maxDevices: maxDev, boundDevices: [], frozen: false, revoked: false,
      exportCount: 0, createdAt: Date.now(), note,
      history: [{ at: Date.now(), action: 'generate', reason: note || '批量发卡' }],
    });
    codes.push(code);
  }
  return sendJson(res, { ok: true, count: codes.length, durationHours: hours, durationLabel: formatDuration(hours), maxDevices: maxDev, codes });
}

async function handleManage(req, res) {
  if (!ADMIN_SECRET || !timingSafeEqual(req.headers['x-admin-secret'] || '', ADMIN_SECRET)) {
    return sendJson(res, { ok: false, error: 'Unauthorized' }, 401);
  }
  const payload = await readBody(req);
  if (!payload) return sendJson(res, { ok: false, error: '请求格式错误' }, 400);
  const code = normalizeCode(payload.code);
  const action = String(payload.action || '').trim().toLowerCase();
  const reason = String(payload.reason || '').trim().slice(0, 120);
  if (!CODE_RE.test(code)) return sendJson(res, { ok: false, error: '卡密格式不正确' }, 400);
  if (!['status', 'freeze', 'unfreeze', 'revoke', 'reset_devices'].includes(action)) {
    return sendJson(res, { ok: false, error: '不支持的操作类型' }, 400);
  }
  const hash = sha256Hex(code);
  const rec = await getRec(hash);
  if (!rec) return sendJson(res, { ok: false, error: '卡密不存在' }, 404);
  if (action === 'freeze') { rec.frozen = true; appendHistory(rec, 'freeze', reason || '管理员冻结'); }
  else if (action === 'unfreeze') { rec.frozen = false; appendHistory(rec, 'unfreeze', reason || '管理员解冻'); }
  else if (action === 'revoke') { rec.revoked = true; appendHistory(rec, 'revoke', reason || '退款或作废撤销'); }
  else if (action === 'reset_devices') { rec.boundDevices = []; appendHistory(rec, 'reset_devices', reason || '售后解绑设备'); }
  if (action !== 'status') await putRec(hash, rec);
  return sendJson(res, {
    ok: true, action, status: deriveStatus(rec, Date.now()),
    durationHours: rec.durationHours, durationLabel: formatDuration(rec.durationHours),
    activatedAt: rec.activatedAt || null, expireAt: rec.expireAt || null,
    frozen: Boolean(rec.frozen), revoked: Boolean(rec.revoked),
    exportCount: rec.exportCount || 0,
    boundDeviceCount: (rec.boundDevices || []).length,
    maxDevices: rec.maxDevices || DEFAULT_MAX_DEVICES,
    note: rec.note || '', history: rec.history || [],
  });
}

const indexHtml = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
    if (url.pathname === '/' || url.pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store, must-revalidate' });
      return res.end(indexHtml);
    }
    if (url.pathname === '/health') return sendJson(res, { ok: true, version: '1.2', db: pool ? 'postgres' : 'memory' });
    if (url.pathname === '/api/key/status' && req.method === 'POST') return await handleStatus(req, res);
    if (url.pathname === '/api/export' && req.method === 'POST') return await handleExport(req, res);
    if (url.pathname === '/api/admin/generate' && req.method === 'POST') return await handleGenerate(req, res);
    if (url.pathname === '/api/admin/manage' && req.method === 'POST') return await handleManage(req, res);
    if (url.pathname === '/api/ai-redraw' && req.method === 'POST') {
      return sendJson(res, { ok: false, error: 'AI 重绘接口已预留，接入图像生成模型 API 后即可启用。' }, 501);
    }
    return sendJson(res, { ok: false, error: 'Not Found' }, 404);
  } catch (e) {
    console.error(e);
    return sendJson(res, { ok: false, error: '服务器错误' }, 500);
  }
});

initDb().then(() => {
  server.listen(PORT, () => console.log(`pindou v1.2 listening on ${PORT}, db=${pool ? 'postgres' : 'memory'}`));
}).catch(e => { console.error('DB init failed', e); process.exit(1); });
