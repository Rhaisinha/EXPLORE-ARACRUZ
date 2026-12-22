'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
loadDotEnv(path.join(ROOT, '.env'));

const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(ROOT, 'data');
const UPLOADS_DIR = path.join(ROOT, 'uploads');
const PUBLIC_DIR = path.join(ROOT, 'public');
const SEED_PATH = path.join(DATA_DIR, 'seed.json');
const STORE_PATH = path.join(DATA_DIR, 'store.json');

const SESSION_COOKIE = 'goinn_admin_session';
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const MAX_BODY_BYTES = 8 * 1024 * 1024; // 8 MB (supports base64 image uploads)

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

// Sessions stored server-side in memory (restart invalidates old sessions)
const sessions = new Map();

function loadDotEnv(filePath) {
  if (!fs.existsSync(filePath)) return;
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq === -1) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!(key in process.env)) {
      process.env[key] = val;
    }
  }
}

function getAuthConfig() {
  const user = (process.env.ADMIN_USER || '').trim();
  const hashSpec = (process.env.ADMIN_PASSWORD_HASH || '').trim();
  const rawPass = process.env.ADMIN_PASSWORD || '';

  if (!user) return { configured: false };

  if (hashSpec.startsWith('scrypt$')) {
    const parts = hashSpec.split('$');
    if (parts.length === 3 && parts[1] && parts[2]) {
      return { configured: true, user, saltHex: parts[1], hashHex: parts[2] };
    }
  }

  if (rawPass.length >= 8) {
    // Derived in memory once at call time using deterministic per-process salt?
    // Better: compare with direct scrypt using env salt or random salt cached in module scope.
    if (!global.__runtimePassSalt) {
      global.__runtimePassSalt = crypto.randomBytes(16).toString('hex');
      global.__runtimePassHash = crypto.scryptSync(rawPass, global.__runtimePassSalt, 64).toString('hex');
    }
    return { configured: true, user, saltHex: global.__runtimePassSalt, hashHex: global.__runtimePassHash };
  }

  return { configured: false };
}

function verifyPassword(inputPassword, authCfg) {
  if (!authCfg.configured || typeof inputPassword !== 'string') return false;
  const derived = crypto.scryptSync(inputPassword, authCfg.saltHex, 64);
  const expected = Buffer.from(authCfg.hashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function safeEqualText(a, b) {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

function ensureStore() {
  if (!fs.existsSync(STORE_PATH)) {
    const seed = JSON.parse(fs.readFileSync(SEED_PATH, 'utf8'));
    const initial = {
      draft: seed,
      published: JSON.parse(JSON.stringify(seed)),
      publishedAt: seed.updatedAt || new Date().toISOString()
    };
    writeStoreAtomic(initial);
  }
}

function readStore() {
  ensureStore();
  return JSON.parse(fs.readFileSync(STORE_PATH, 'utf8'));
}

function writeStoreAtomic(storeObj) {
  const tmp = `${STORE_PATH}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(storeObj, null, 2), 'utf8');
  fs.renameSync(tmp, STORE_PATH);
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    out[k] = decodeURIComponent(v);
  }
  return out;
}

function getSession(req) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const sess = sessions.get(token);
  if (!sess) return null;
  if (Date.now() > sess.expiresAt) {
    sessions.delete(token);
    return null;
  }
  return { token, ...sess };
}

function isHttpsRequest(req) {
  const proto = String(req.headers['x-forwarded-proto'] || '').toLowerCase();
  return proto === 'https' || Boolean(req.socket && req.socket.encrypted);
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin',
    ...extraHeaders
  });
  res.end(body);
}

function sendFile(res, filePath, cacheControl = 'no-cache') {
  if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Not found');
    return;
  }
  const ext = path.extname(filePath).toLowerCase();
  const mime = MIME_TYPES[ext] || 'application/octet-stream';
  res.writeHead(200, {
    'Content-Type': mime,
    'Cache-Control': cacheControl,
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'same-origin'
  });
  fs.createReadStream(filePath).pipe(res);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        req.destroy();
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function isSafeUrlOrEmpty(value) {
  if (value === null || value === undefined || value === '') return true;
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (trimmed.startsWith('/uploads/')) return true;
  try {
    const parsed = new URL(trimmed);
    return ['https:', 'http:', 'tel:', 'mailto:'].includes(parsed.protocol);
  } catch {
    return false;
  }
}

function sanitizeDraft(payload, existing) {
  if (!payload || typeof payload !== 'object') {
    throw Object.assign(new Error('Dados inválidos.'), { status: 400 });
  }
  if (!Array.isArray(payload.places)) {
    throw Object.assign(new Error('A lista de lugares deve ser um array.'), { status: 400 });
  }
  if (!Array.isArray(payload.categories) || payload.categories.length === 0) {
    throw Object.assign(new Error('Informe pelo menos uma categoria.'), { status: 400 });
  }

  const cleanCategories = payload.categories.map((c) => {
    const key = String(c.key || '').trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
    if (!key) throw Object.assign(new Error('Chave de categoria inválida.'), { status: 400 });
    return {
      key,
      pt: String(c.pt || key).trim().slice(0, 80),
      en: String(c.en || c.pt || key).trim().slice(0, 80)
    };
  });

  const validCatKeys = new Set(cleanCategories.map((c) => c.key));

  const cleanPlaces = payload.places.map((p, idx) => {
    const name = String(p.name || '').trim();
    if (!name) throw Object.assign(new Error(`O lugar #${idx + 1} precisa de um nome.`), { status: 400 });
    const category = String(p.category || '').trim();
    if (!validCatKeys.has(category)) {
      throw Object.assign(new Error(`Categoria inválida no lugar "${name}".`), { status: 400 });
    }
    const image = p.image ? String(p.image).trim() : null;
    const contact = p.contact ? String(p.contact).trim() : null;
    const website = p.website ? String(p.website).trim() : null;
    if (!isSafeUrlOrEmpty(image) || !isSafeUrlOrEmpty(contact) || !isSafeUrlOrEmpty(website)) {
      throw Object.assign(new Error(`URL inválida no lugar "${name}".`), { status: 400 });
    }
    return {
      id: String(p.id || `place-${crypto.randomBytes(4).toString('hex')}`).trim().replace(/[^a-zA-Z0-9_-]/g, ''),
      category,
      name: name.slice(0, 140),
      image,
      credit: p.credit ? String(p.credit).trim().slice(0, 120) : null,
      imagePosition: p.imagePosition ? String(p.imagePosition).trim().slice(0, 40) : null,
      address: String(p.address || '').trim().slice(0, 220),
      mapsDest: String(p.mapsDest || p.address || name).trim().slice(0, 260),
      descPt: String(p.descPt || '').trim().slice(0, 600),
      descEn: String(p.descEn || p.descPt || '').trim().slice(0, 600),
      hoursPt: String(p.hoursPt || '').trim().slice(0, 240),
      hoursEn: String(p.hoursEn || p.hoursPt || '').trim().slice(0, 240),
      contact,
      website
    };
  });

  const cleanSources = Array.isArray(payload.sources)
    ? payload.sources
        .filter((s) => s && s.label && s.url && isSafeUrlOrEmpty(s.url))
        .map((s) => ({ label: String(s.label).trim().slice(0, 120), url: String(s.url).trim() }))
    : existing.sources;

  const s = payload.site || existing.site;
  return {
    version: (existing.version || 1) + 1,
    updatedAt: new Date().toISOString(),
    site: {
      brandName: String(s.brandName || existing.site.brandName).trim().slice(0, 80),
      logoUrl: isSafeUrlOrEmpty(s.logoUrl) && s.logoUrl ? s.logoUrl.trim() : existing.site.logoUrl,
      heroImageUrl: isSafeUrlOrEmpty(s.heroImageUrl) && s.heroImageUrl ? s.heroImageUrl.trim() : existing.site.heroImageUrl,
      heroImageCredit: String(s.heroImageCredit || '').trim().slice(0, 120),
      hotelImageUrl: isSafeUrlOrEmpty(s.hotelImageUrl) && s.hotelImageUrl ? s.hotelImageUrl.trim() : existing.site.hotelImageUrl,
      hotelAddress: String(s.hotelAddress || existing.site.hotelAddress).trim().slice(0, 220),
      hotelMapsOrigin: String(s.hotelMapsOrigin || existing.site.hotelMapsOrigin).trim().slice(0, 240),
      hotelMapsUrl: isSafeUrlOrEmpty(s.hotelMapsUrl) && s.hotelMapsUrl ? s.hotelMapsUrl.trim() : existing.site.hotelMapsUrl,
      hotelPhone: String(s.hotelPhone || existing.site.hotelPhone).trim().slice(0, 60),
      hotelPhoneHref: isSafeUrlOrEmpty(s.hotelPhoneHref) && s.hotelPhoneHref ? s.hotelPhoneHref.trim() : existing.site.hotelPhoneHref,
      pt: { ...existing.site.pt, ...(s.pt || {}) },
      en: { ...existing.site.en, ...(s.en || {}) }
    },
    categories: cleanCategories,
    sources: cleanSources,
    places: cleanPlaces
  };
}

function handleUpload(dataUrl) {
  if (typeof dataUrl !== 'string') {
    throw Object.assign(new Error('Arquivo inválido.'), { status: 400 });
  }
  const match = dataUrl.match(/^data:(image\/(jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
  if (!match) {
    throw Object.assign(new Error('Envie uma imagem JPEG, PNG ou WEBP válida.'), { status: 400 });
  }
  const extMap = { 'image/jpeg': '.jpg', 'image/jpg': '.jpg', 'image/png': '.png', 'image/webp': '.webp' };
  const ext = extMap[match[1]];
  const buf = Buffer.from(match[3], 'base64');
  if (buf.length > 5 * 1024 * 1024) {
    throw Object.assign(new Error('Imagem excede o limite de 5 MB.'), { status: 413 });
  }
  const fileName = `${Date.now()}-${crypto.randomBytes(6).toString('hex')}${ext}`;
  fs.writeFileSync(path.join(UPLOADS_DIR, fileName), buf);
  return `/uploads/${fileName}`;
}

const server = http.createServer(async (req, res) => {
  try {
    const reqUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = reqUrl.pathname;

    // Health check
    if (req.method === 'GET' && pathname === '/api/health') {
      const store = readStore();
      return sendJson(res, 200, {
        ok: true,
        placesCount: store.published.places.length,
        publishedAt: store.publishedAt
      });
    }

    // Public published content
    if (req.method === 'GET' && pathname === '/api/content') {
      const store = readStore();
      return sendJson(res, 200, store.published);
    }

    // Auth endpoints
    if (req.method === 'POST' && pathname === '/api/auth/login') {
      const authCfg = getAuthConfig();
      if (!authCfg.configured) {
        return sendJson(res, 503, {
          error: 'Autenticação administrativa não configurada no servidor. Defina ADMIN_USER e ADMIN_PASSWORD_HASH (ou ADMIN_PASSWORD) no ambiente.'
        });
      }
      const body = await readJsonBody(req);
      const okUser = safeEqualText(String(body.username || '').trim(), authCfg.user);
      const okPass = verifyPassword(String(body.password || ''), authCfg);
      if (!okUser || !okPass) {
        return sendJson(res, 401, { error: 'Usuário ou senha inválidos.' });
      }
      const token = crypto.randomBytes(32).toString('hex');
      sessions.set(token, { user: authCfg.user, expiresAt: Date.now() + SESSION_TTL_MS });
      const cookieAttrs = [
        `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
        'HttpOnly',
        'SameSite=Lax',
        'Path=/',
        `Max-Age=${Math.floor(SESSION_TTL_MS / 1000)}`
      ];
      if (isHttpsRequest(req)) cookieAttrs.push('Secure');
      return sendJson(res, 200, { ok: true, user: authCfg.user }, { 'Set-Cookie': cookieAttrs.join('; ') });
    }

    if (req.method === 'POST' && pathname === '/api/auth/logout') {
      const sess = getSession(req);
      if (sess) sessions.delete(sess.token);
      return sendJson(
        res,
        200,
        { ok: true },
        { 'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0` }
      );
    }

    if (req.method === 'GET' && pathname === '/api/auth/me') {
      const sess = getSession(req);
      if (!sess) return sendJson(res, 401, { authenticated: false });
      return sendJson(res, 200, { authenticated: true, user: sess.user });
    }

    // Protected Admin APIs
    if (pathname.startsWith('/api/admin/')) {
      const sess = getSession(req);
      if (!sess) return sendJson(res, 401, { error: 'Sessão expirada ou não autenticada.' });

      if (req.method === 'GET' && pathname === '/api/admin/draft') {
        const store = readStore();
        return sendJson(res, 200, {
          draft: store.draft,
          publishedAt: store.publishedAt,
          publishedCount: store.published.places.length
        });
      }

      if (req.method === 'PUT' && pathname === '/api/admin/draft') {
        const body = await readJsonBody(req);
        const store = readStore();
        store.draft = sanitizeDraft(body, store.draft);
        writeStoreAtomic(store);
        return sendJson(res, 200, { ok: true, draft: store.draft, message: 'Rascunho salvo com sucesso.' });
      }

      if (req.method === 'POST' && pathname === '/api/admin/publish') {
        const store = readStore();
        store.published = JSON.parse(JSON.stringify(store.draft));
        store.publishedAt = new Date().toISOString();
        writeStoreAtomic(store);
        return sendJson(res, 200, {
          ok: true,
          publishedAt: store.publishedAt,
          placesCount: store.published.places.length,
          message: 'Alterações publicadas para todos os visitantes!'
        });
      }

      if (req.method === 'POST' && pathname === '/api/admin/upload') {
        const body = await readJsonBody(req);
        const url = handleUpload(body.dataUrl);
        return sendJson(res, 201, { ok: true, url });
      }

      return sendJson(res, 404, { error: 'Rota administrativa não encontrada.' });
    }

    // Built-in static photos (safe path check)
    if (req.method === 'GET' && pathname.startsWith('/photos/')) {
      const photosDir = path.join(PUBLIC_DIR, 'photos');
      const fileName = path.basename(pathname);
      const target = path.join(photosDir, fileName);
      if (!target.startsWith(photosDir)) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
      }
      return sendFile(res, target, 'public, max-age=31536000, immutable');
    }

    // Uploaded files (safe path check)
    if (req.method === 'GET' && pathname.startsWith('/uploads/')) {
      const fileName = path.basename(pathname);
      const target = path.join(UPLOADS_DIR, fileName);
      if (!target.startsWith(UPLOADS_DIR)) {
        res.writeHead(403);
        res.end('Forbidden');
        return;
      }
      return sendFile(res, target, 'public, max-age=31536000, immutable');
    }

    // Public and Admin pages
    if (req.method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
      return sendFile(res, path.join(PUBLIC_DIR, 'index.html'));
    }

    if (req.method === 'GET' && (pathname === '/admin' || pathname === '/admin/')) {
      return sendFile(res, path.join(PUBLIC_DIR, 'admin.html'));
    }

    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end('Página não encontrada');
  } catch (err) {
    const status = err.status || 500;
    console.error('[server error]', err);
    sendJson(res, status, { error: status < 500 ? err.message : 'Erro interno do servidor.' });
  }
});

ensureStore();
server.listen(PORT, '0.0.0.0', () => {
  console.log(`Explore Aracruz Go Inn running on http://localhost:${PORT}`);
  console.log(`Admin panel: http://localhost:${PORT}/admin`);
});
