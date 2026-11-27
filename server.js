// Servidor de sincronização e contas do Pin&Try — Render, Web Service (Node).
// Build Command: npm install   |   Start Command: node server.js
// Variáveis de ambiente:
//   GOOGLE_CLIENT_ID  -> Client ID do Google (login com Google, opcional)
//   ALLOWED_ORIGIN    -> endereço exato do site, ex.: https://pintry.onrender.com
//   ADMIN_TOKEN       -> para as rotas /admin (mínimo de 32 caracteres aleatórios)
//   DATA_DIR          -> pasta dos dados (use um Disk do Render, ex.: /var/data)
const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { OAuth2Client } = require('google-auth-library');

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const ORIGIN = process.env.ALLOWED_ORIGIN || '';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const MAX_BYTES = 1024 * 1024; // 1 MB por envio
const LIMITS = { subjects: 300, notes: 3000, sessions: 50000, exams: 2000, cards: 5000 };
const SESSION_DAYS = 30;
const TERMS_VERSION = '2026.11'; // igual ao TERMS_VER do index.html

if (!ORIGIN) console.warn('Atenção: defina ALLOWED_ORIGIN com o endereço do site.');
fs.mkdirSync(DATA_DIR, { recursive: true });

const f = name => path.join(DATA_DIR, name);
const readJson = (file, fallback = null) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; } };
const writeJson = (file, v) => { const t = file + '.tmp'; fs.writeFileSync(t, JSON.stringify(v)); fs.renameSync(t, file); }; // escrita atômica
let accounts = readJson(f('accounts.json'), {});   // e-mail -> { uid, name, salt, hash }
let sessions = readJson(f('sessions.json'), {});   // sha256(token) -> { uid, email, name, exp }
let bans = readJson(f('banned.json'), {});         // identidade -> { reason, at }
let seen = readJson(f('users.json'), {});          // identidade -> { email, name, last }
let lastSeenSave = 0;

const oauth = new OAuth2Client(CLIENT_ID);
const sha = t => crypto.createHash('sha256').update(t).digest('hex');
const scryptHash = (pw, salt) => new Promise((res, rej) =>
  crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => (e ? rej(e) : res(k))));
const emailOk = e => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1); // o Render fica na frente: usa o IP real do cliente

// ---------- Cabeçalhos de segurança e CORS restrito ao seu site ----------
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    'Cache-Control': 'no-store',
  });
  if (ORIGIN && req.headers.origin === ORIGIN) {
    res.set({
      'Access-Control-Allow-Origin': ORIGIN,
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
      'Vary': 'Origin',
    });
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

app.use(express.text({ type: 'text/plain', limit: MAX_BYTES }));
app.use(express.json({ limit: MAX_BYTES }));

// Limite de tentativas por chave (IP, e-mail ou usuário), em janela deslizante.
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now);
  hits.set(key, arr);
  if (hits.size > 20000) hits.clear();
  return arr.length > max;
}

const parseBody = req => {
  if (typeof req.body === 'string') { try { return JSON.parse(req.body); } catch { return null; } }
  return req.body && typeof req.body === 'object' ? req.body : null;
};
const bad = (res, msg = 'Pedido inválido.') => res.status(400).json({ error: msg });

// ---------- Sessões de conta própria ----------
function openSession(uid, email, name) {
  const t = 'pt_' + crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  for (const k of Object.keys(sessions)) if (sessions[k].exp < now) delete sessions[k];
  sessions[sha(t)] = { uid, email, name, exp: now + SESSION_DAYS * 864e5 };
  writeJson(f('sessions.json'), sessions);
  return t;
}

// ---------- Login com Google (opcional) ----------
async function googleUser(token) {
  if (!CLIENT_ID) return null;
  try {
    const ticket = await oauth.verifyIdToken({ idToken: token, audience: CLIENT_ID });
    const p = ticket.getPayload();
    return p && p.sub && p.email_verified ? p : null;
  } catch { return null; }
}

// Descobre quem está chamando: sessão própria (pt_...) ou token do Google.
async function identityFrom(token) {
  if (typeof token !== 'string' || token.length > 4096) return null;
  if (token.startsWith('pt_')) {
    const s = sessions[sha(token)];
    if (!s || s.exp < Date.now()) return null;
    return { id: 'site:' + s.uid, email: s.email, name: s.name };
  }
  const p = await googleUser(token);
  return p ? { id: 'google:' + p.sub, email: p.email || '', name: p.name || '' } : null;
}

// Nome do arquivo derivado da identidade (não expõe o e-mail no disco).
const fileFor = id => f(sha(id) + '.json');

function validData(d) {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
  if (typeof d.updatedAt !== 'number' || !Array.isArray(d.subjects)) return false;
  return Object.entries(LIMITS).every(([k, max]) => d[k] === undefined || (Array.isArray(d[k]) && d[k].length <= max));
}

function recordUser(me) {
  seen[me.id] = { email: me.email, name: me.name, last: Date.now() };
  if (Date.now() - lastSeenSave > 60e3) { writeJson(f('users.json'), seen); lastSeenSave = Date.now(); }
}

// ---------- Rotas de conta ----------
app.post('/auth/register', async (req, res) => {
  if (limited('reg-ip:' + req.ip, 10, 15 * 60e3)) return res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
  const b = parseBody(req);
  if (!b) return bad(res);
  const email = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
  const pass = typeof b.password === 'string' ? b.password : '';
  if (!emailOk(email)) return bad(res, 'Digite um e-mail válido.');
  if (pass.length < 8 || pass.length > 200) return bad(res, 'A senha precisa ter entre 8 e 200 caracteres.');
  if (b.terms !== true) return bad(res, 'Aceite os termos para criar sua conta.');
  if (accounts[email]) return res.status(409).json({ error: 'Não foi possível criar a conta com este e-mail. Tente entrar.' });
  const name = String(b.name || '').trim().slice(0, 80);
  const salt = crypto.randomBytes(16).toString('hex');
  const uid = crypto.randomBytes(12).toString('hex');
  accounts[email] = { uid, name, salt, hash: (await scryptHash(pass, salt)).toString('hex'), termsVersion: TERMS_VERSION, termsAt: Date.now() };
  writeJson(f('accounts.json'), accounts);
  res.json({ token: openSession(uid, email, name), email, name });
});

app.post('/auth/login', async (req, res) => {
  const b = parseBody(req);
  if (!b) return bad(res);
  const email = typeof b.email === 'string' ? b.email.trim().toLowerCase() : '';
  const pass = typeof b.password === 'string' ? b.password : '';
  if (limited('login-ip:' + req.ip, 20, 15 * 60e3) || (email && limited('login:' + email, 5, 15 * 60e3)))
    return res.status(429).json({ error: 'Muitas tentativas. Aguarde 15 minutos.' });
  const acc = accounts[email];
  if (!pass) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
  // Sempre calcula o hash, para não revelar se o e-mail existe pelo tempo de resposta.
  const salt = acc ? acc.salt : crypto.randomBytes(16).toString('hex');
  const k = await scryptHash(pass, salt);
  const ok = !!acc && crypto.timingSafeEqual(k, Buffer.from(acc.hash, 'hex'));
  if (!ok) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
  res.json({ token: openSession(acc.uid, email, acc.name), email, name: acc.name });
});

app.post('/auth/logout', (req, res) => {
  const b = parseBody(req);
  if (b && typeof b.token === 'string') { delete sessions[sha(b.token)]; writeJson(f('sessions.json'), sessions); }
  res.json({ ok: true });
});

// ---------- Sincronização ----------
app.get('/', (req, res) => res.type('text').send('Pin&Try sync OK'));
app.get('/health', (req, res) => res.json({ ok: true }));

// POST /sync  { action: "pull" | "push" | "delete", idToken, data? }
app.post('/sync', async (req, res) => {
  if (limited('ip:' + req.ip, 120, 60e3)) return res.status(429).json({ error: 'Muitas requisições. Aguarde um pouco.' });
  const b = parseBody(req);
  if (!b) return bad(res);
  const me = await identityFrom(b.idToken);
  if (!me) return res.status(401).json({ error: 'Sessão expirada. Entre novamente.' });
  if (bans[me.id]) return res.status(403).json({ error: 'Conta suspensa.' });
  if (limited('user:' + me.id, 30, 60e3)) return res.status(429).json({ error: 'Muitas sincronizações. Aguarde um minuto.' });
  recordUser(me);

  const file = fileFor(me.id);
  if (b.action === 'pull') return res.json({ data: readJson(file) });
  if (b.action === 'push') {
    if (!validData(b.data)) return bad(res, 'Dados inválidos.');
    const cur = readJson(file);
    // Só grava se for mais novo que o salvo (não sobrescreve outro aparelho).
    if (!cur || b.data.updatedAt >= (cur.updatedAt || 0)) writeJson(file, b.data);
    return res.json({ ok: true, data: readJson(file) });
  }
  if (b.action === 'delete') { // exclusão de dados pelo próprio usuário (LGPD)
    try { fs.unlinkSync(file); } catch {}
    return res.json({ ok: true });
  }
  bad(res, 'Ação desconhecida.');
});

// ---------- Administração (protegida por ADMIN_TOKEN) ----------
function isAdmin(req) {
  if (ADMIN_TOKEN.length < 32) return false;
  const given = Buffer.from((req.get('Authorization') || '').replace(/^Bearer /, ''));
  const real = Buffer.from(ADMIN_TOKEN);
  return given.length === real.length && crypto.timingSafeEqual(given, real);
}
// Rotas admin respondem 404 sem o token, para não revelar que existem.
app.use('/admin', (req, res, next) => (isAdmin(req) ? next() : res.status(404).end()));

app.get('/admin/users', (req, res) =>
  res.json(Object.entries(seen).map(([id, u]) => ({ id, ...u, banned: !!bans[id] }))));
app.post('/admin/ban', (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.id !== 'string' || !b.id) return bad(res, 'Informe o id do usuário.');
  bans[b.id] = { reason: String(b.reason || '').slice(0, 200), at: Date.now() };
  writeJson(f('banned.json'), bans);
  res.json({ ok: true });
});
app.post('/admin/unban', (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.id !== 'string') return bad(res, 'Informe o id do usuário.');
  delete bans[b.id];
  writeJson(f('banned.json'), bans);
  res.json({ ok: true });
});

// Erros: nunca mostram detalhes internos.
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Arquivo muito grande.' });
  res.status(400).json({ error: 'Pedido inválido.' });
});
app.use((req, res) => res.status(404).end());

app.listen(PORT, () => console.log('Pin&Try sync na porta ' + PORT));
