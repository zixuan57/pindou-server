/**
 * 豆绘工坊 · 卡密验密后端（Render 版）
 * 由 Cloudflare Worker 版移植：接口与前端完全兼容。
 * 数据存 Postgres（DATABASE_URL），扣次用单条 UPDATE 原子完成。
 * 无 DATABASE_URL 时退化为内存存储（仅本地测试，重启丢失）。
 */
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || '';

let pool = null;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
}

// 内存退化存储
const mem = { keys: new Map(), unlocks: new Map(), rates: new Map() };

async function initDb() {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS card_keys (
      code TEXT PRIMARY KEY,
      total INT NOT NULL,
      used INT NOT NULL DEFAULT 0,
      created_at BIGINT NOT NULL,
      expire_at BIGINT,
      last_used_at BIGINT,
      note TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS unlocks (
      code TEXT NOT NULL,
      pattern_hash TEXT NOT NULL,
      expires_at BIGINT NOT NULL,
      PRIMARY KEY (code, pattern_hash)
    );
    CREATE TABLE IF NOT EXISTS daily_rates (
      code TEXT NOT NULL,
      day TEXT NOT NULL,
      cnt INT NOT NULL DEFAULT 0,
      PRIMARY KEY (code, day)
    );
  `);
}

function makeCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const seg = () => Array.from({ length: 4 }, () => chars[crypto.randomInt(chars.length)]).join('');
  return `DOU-${seg()}-${seg()}`;
}

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, x-admin-secret',
};

function sendJson(res, data, status = 200) {
  const body = JSON.stringify(data);
  res.writeHead(status, { 'Content-Type': 'application/json;charset=utf-8', ...CORS });
  res.end(body);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 1e6) req.destroy(); });
    req.on('end', () => { try { resolve(data ? JSON.parse(data) : {}); } catch { reject(new Error('bad json')); } });
    req.on('error', reject);
  });
}

async function getKey(code) {
  if (pool) {
    const r = await pool.query('SELECT * FROM card_keys WHERE code=$1', [code]);
    if (!r.rows.length) return null;
    const row = r.rows[0];
    return { total: row.total, used: row.used, expireAt: row.expire_at ? Number(row.expire_at) : null };
  }
  return mem.keys.get(code) || null;
}

async function handleStatus(res, url) {
  const code = (url.searchParams.get('code') || '').trim().toUpperCase();
  if (!code) return sendJson(res, { ok: false, error: '缺少卡密' }, 400);
  const rec = await getKey(code);
  if (!rec) return sendJson(res, { ok: false, error: '卡密不存在，请检查是否输入正确' }, 404);
  if (rec.expireAt && Date.now() > rec.expireAt) return sendJson(res, { ok: false, error: '该卡密已过期' }, 403);
  return sendJson(res, { ok: true, code, total: rec.total, used: rec.used, remaining: Math.max(0, rec.total - rec.used) });
}

async function handleExport(req, res) {
  let body;
  try { body = await readBody(req); } catch { return sendJson(res, { ok: false, error: '请求格式错误' }, 400); }
  const code = (body.code || '').trim().toUpperCase();
  const patternHash = (body.patternHash || '').trim();
  if (!code) return sendJson(res, { ok: false, error: '请先输入卡密' }, 400);
  const rec = await getKey(code);
  if (!rec) return sendJson(res, { ok: false, error: '卡密不存在' }, 404);
  if (rec.expireAt && Date.now() > rec.expireAt) return sendJson(res, { ok: false, error: '该卡密已过期' }, 403);

  const now = Date.now();
  const day = new Date().toISOString().slice(0, 10);

  if (pool) {
    // 24h 同图免重扣
    if (patternHash) {
      const u = await pool.query('SELECT 1 FROM unlocks WHERE code=$1 AND pattern_hash=$2 AND expires_at>$3', [code, patternHash, now]);
      if (u.rows.length) return sendJson(res, { ok: true, charged: false, remaining: Math.max(0, rec.total - rec.used) });
    }
    // 单日限频 20 次（原子自增并检查）
    const rate = await pool.query(
      `INSERT INTO daily_rates(code, day, cnt) VALUES($1,$2,1)
       ON CONFLICT(code, day) DO UPDATE SET cnt=daily_rates.cnt+1
       RETURNING cnt`, [code, day]);
    if (rate.rows[0].cnt > 20) {
      await pool.query('UPDATE daily_rates SET cnt=cnt-1 WHERE code=$1 AND day=$2', [code, day]);
      return sendJson(res, { ok: false, error: '今日导出次数已达上限，请明天再试' }, 429);
    }
    // 原子扣次：余额足够才扣
    const upd = await pool.query(
      'UPDATE card_keys SET used=used+1, last_used_at=$2 WHERE code=$1 AND used<total RETURNING total, used',
      [code, now]);
    if (!upd.rows.length) {
      await pool.query('UPDATE daily_rates SET cnt=cnt-1 WHERE code=$1 AND day=$2', [code, day]);
      return sendJson(res, { ok: false, error: '该卡密次数已用完，请在平台重新购买' }, 403);
    }
    if (patternHash) {
      await pool.query(
        `INSERT INTO unlocks(code, pattern_hash, expires_at) VALUES($1,$2,$3)
         ON CONFLICT(code, pattern_hash) DO UPDATE SET expires_at=$3`,
        [code, patternHash, now + 86400 * 1000]);
    }
    const row = upd.rows[0];
    return sendJson(res, { ok: true, charged: true, remaining: Math.max(0, row.total - row.used) });
  }

  // 内存模式（本地测试）
  const cacheKey = patternHash ? `${code}:${patternHash}` : null;
  if (cacheKey && (mem.unlocks.get(cacheKey) || 0) > now) {
    return sendJson(res, { ok: true, charged: false, remaining: Math.max(0, rec.total - rec.used) });
  }
  const dayKey = `${code}:${day}`;
  const dayCount = mem.rates.get(dayKey) || 0;
  if (dayCount >= 20) return sendJson(res, { ok: false, error: '今日导出次数已达上限，请明天再试' }, 429);
  if (rec.used >= rec.total) return sendJson(res, { ok: false, error: '该卡密次数已用完，请在平台重新购买' }, 403);
  rec.used += 1; rec.lastUsedAt = now;
  mem.rates.set(dayKey, dayCount + 1);
  if (cacheKey) mem.unlocks.set(cacheKey, now + 86400 * 1000);
  return sendJson(res, { ok: true, charged: true, remaining: Math.max(0, rec.total - rec.used) });
}

async function handleGenerate(req, res) {
  const secret = req.headers['x-admin-secret'] || '';
  if (!ADMIN_SECRET || secret !== ADMIN_SECRET) return sendJson(res, { ok: false, error: 'Unauthorized' }, 401);
  let body;
  try { body = await readBody(req); } catch { return sendJson(res, { ok: false, error: '请求格式错误' }, 400); }
  const { count = 10, credits = 5, expireDays = 365, note = '' } = body;
  const safeCount = Math.min(200, Math.max(1, parseInt(count, 10) || 10));
  const safeCredits = Math.max(1, parseInt(credits, 10) || 5);
  const expireAt = expireDays > 0 ? Date.now() + expireDays * 86400 * 1000 : null;
  const codes = [];
  for (let i = 0; i < safeCount; i++) {
    const code = makeCode();
    if (pool) {
      await pool.query(
        'INSERT INTO card_keys(code,total,used,created_at,expire_at,note) VALUES($1,$2,0,$3,$4,$5) ON CONFLICT(code) DO NOTHING',
        [code, safeCredits, Date.now(), expireAt, String(note).slice(0, 200)]);
    } else {
      mem.keys.set(code, { total: safeCredits, used: 0, createdAt: Date.now(), expireAt, note });
    }
    codes.push(code);
  }
  return sendJson(res, { ok: true, count: codes.length, credits: safeCredits, codes });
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
    if (url.pathname === '/health') return sendJson(res, { ok: true, db: pool ? 'postgres' : 'memory' });
    if (url.pathname === '/api/key/status' && req.method === 'GET') return await handleStatus(res, url);
    if (url.pathname === '/api/export' && req.method === 'POST') return await handleExport(req, res);
    if (url.pathname === '/api/admin/generate' && req.method === 'POST') return await handleGenerate(req, res);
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
  server.listen(PORT, () => console.log(`pindou server listening on ${PORT}, db=${pool ? 'postgres' : 'memory'}`));
}).catch(e => { console.error('DB init failed', e); process.exit(1); });
