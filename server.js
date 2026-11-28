// Pin&Try — servidor (Render, Web Service). Node + Express + Postgres (Neon) + Gmail SMTP.
// Variáveis de ambiente (configure no painel do Render, nunca no código):
//   DATABASE_URL        -> string de conexão do Neon
//   GOOGLE_CLIENT_ID    -> Client ID do Google OAuth
//   ALLOWED_ORIGIN      -> origens permitidas, separadas por vírgula
//   GMAIL_USER          -> remetente (padrão: pindrystudy@gmail.com)
//   GMAIL_APP_PASSWORD  -> senha de app do Gmail (16 caracteres)
//   ADMIN_TOKEN         -> token longo para as rotas /admin
const express = require('express');
const crypto = require('crypto');
const { Pool } = require('pg');
const nodemailer = require('nodemailer');
const { OAuth2Client } = require('google-auth-library');

const PORT = process.env.PORT || 3000;
const DB_URL = process.env.DATABASE_URL || '';
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const ORIGINS = (process.env.ALLOWED_ORIGIN || '').split(',').map(o => o.trim()).filter(Boolean);
const GMAIL_USER = process.env.GMAIL_USER || 'pindrystudy@gmail.com';
const GMAIL_PASS = (process.env.GMAIL_APP_PASSWORD || '').replace(/\s+/g, '');
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || '';
const MAX_BYTES = 1024 * 1024;
const LIMITS = { subjects: 300, notes: 3000, sessions: 50000, exams: 2000, cards: 5000, events: 5000 };
const SESSION_DAYS = 30;
const CODE_MINUTES = 15;
const TERMS_VERSION = '2026.11';

if (!DB_URL) console.warn('Atenção: DATABASE_URL não definida.');
if (!ORIGINS.length) console.warn('Atenção: ALLOWED_ORIGIN não definida.');

// ---------- Banco de dados (Neon) ----------
const local = /localhost|127\.0\.0\.1/.test(DB_URL);
const pool = new Pool({ connectionString: DB_URL, ssl: local ? false : { rejectUnauthorized: false }, max: 5 });
const q = (text, params = []) => pool.query(text, params);

async function initDb() {
  await q(`CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL, name TEXT NOT NULL DEFAULT '', nick TEXT NOT NULL DEFAULT '',
    photo TEXT NOT NULL DEFAULT '', google_sub TEXT UNIQUE, password_salt TEXT, password_hash TEXT,
    terms_version TEXT, terms_at BIGINT, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    email TEXT NOT NULL, name TEXT NOT NULL, exp BIGINT NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS user_data (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, data JSONB NOT NULL, updated_at BIGINT NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS seen_users (
    user_id TEXT PRIMARY KEY, email TEXT, name TEXT, last_seen BIGINT NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS banned_users (
    user_id TEXT PRIMARY KEY, reason TEXT, banned_at BIGINT NOT NULL)`);
  await q(`CREATE TABLE IF NOT EXISTS password_resets (
    id SERIAL PRIMARY KEY, email TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at BIGINT NOT NULL,
    attempts INT NOT NULL DEFAULT 0, used BOOLEAN NOT NULL DEFAULT FALSE)`);
}

// ---------- Utilidades ----------
const sha = t => crypto.createHash('sha256').update(String(t)).digest('hex');
const scryptHash = (pw, salt) => new Promise((res, rej) =>
  crypto.scrypt(pw, salt, 64, { N: 16384, r: 8, p: 1 }, (e, k) => (e ? rej(e) : res(k.toString('hex')))));
const emailOk = e => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const normEmail = e => (typeof e === 'string' ? e.trim().toLowerCase() : '');
const eqHex = (a, b) => { const x = Buffer.from(a, 'hex'), y = Buffer.from(b, 'hex'); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const parseBody = req => {
  if (typeof req.body === 'string') { try { return JSON.parse(req.body); } catch { return null; } }
  return req.body && typeof req.body === 'object' ? req.body : null;
};
const bad = (res, msg = 'Pedido inválido.') => res.status(400).json({ error: msg });
const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

// Limite de tentativas em janela deslizante (chave: IP, e-mail ou usuário).
const hits = new Map();
function limited(key, max, windowMs) {
  const now = Date.now();
  const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
  arr.push(now); hits.set(key, arr);
  if (hits.size > 20000) hits.clear();
  return arr.length > max;
}

// ---------- E-mail (Gmail SMTP) ----------
// Transporte Gmail. As credenciais vêm das variáveis do Render, nunca do código.
const mailer = GMAIL_PASS
  ? nodemailer.createTransport({ service: 'gmail', auth: { user: GMAIL_USER, pass: GMAIL_PASS } })
  : null;
if (!mailer) console.warn('Atenção: GMAIL_APP_PASSWORD ausente. E-mails de recuperação não serão enviados.');
// Envia o código de recuperação de 6 dígitos.
async function sendCode(emailDestino, code) {
  if (!mailer) return false;
  await mailer.sendMail({
    from: `"Pin&Try" <${GMAIL_USER}>`,
    to: emailDestino,
    subject: 'Recuperação de senha - Pin&Try',
    html: `
      <p>Olá!</p>
      <p>Você solicitou a redefinição da sua senha no Pin&amp;Try.</p>
      <p>Digite este código no app para criar uma nova senha:</p>
      <p style="font-size:28px;font-weight:bold;letter-spacing:6px">${code}</p>
      <p>O código é válido por ${CODE_MINUTES} minutos.</p>
      <p>Se não foi você, ignore este e-mail. Sua senha continua a mesma.</p>
    `,
  });
  return true;
}

// ---------- Sessões e identidade ----------
async function openSession(user) {
  const t = 'pt_' + crypto.randomBytes(32).toString('base64url');
  await q('DELETE FROM sessions WHERE exp < $1', [Date.now()]);
  await q('INSERT INTO sessions (token_hash, user_id, email, name, exp) VALUES ($1,$2,$3,$4,$5)',
    [sha(t), user.id, user.email, user.name || '', Date.now() + SESSION_DAYS * 864e5]);
  return t;
}
const oauth = new OAuth2Client(CLIENT_ID);
async function verifyGoogle(idToken) {
  if (!CLIENT_ID || typeof idToken !== 'string' || idToken.length > 4096) return null;
  try {
    const p = (await oauth.verifyIdToken({ idToken, audience: CLIENT_ID })).getPayload();
    return p && p.sub && p.email && p.email_verified === true ? p : null;
  } catch { return null; }
}
// Vincula ou cria a conta Google. Se o e-mail já existe, junta as duas formas de entrar no mesmo usuário.
async function resolveGoogle(p) {
  const email = normEmail(p.email);
  let u = (await q('SELECT * FROM users WHERE google_sub = $1', [p.sub])).rows[0];
  if (!u) u = (await q('SELECT * FROM users WHERE email = $1', [email])).rows[0];
  if (u) {
    await q(`UPDATE users SET google_sub = $2,
      name = CASE WHEN name = '' THEN $3 ELSE name END,
      photo = CASE WHEN photo = '' THEN $4 ELSE photo END, updated_at = $5 WHERE id = $1`,
      [u.id, p.sub, p.name || '', p.picture || '', Date.now()]);
    return (await q('SELECT * FROM users WHERE id = $1', [u.id])).rows[0];
  }
  const id = 'u_' + crypto.randomBytes(12).toString('hex');
  await q(`INSERT INTO users (id, email, name, photo, google_sub, created_at, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$6)`,
    [id, email, p.name || '', p.picture || '', p.sub, Date.now()]);
  return (await q('SELECT * FROM users WHERE id = $1', [id])).rows[0];
}
const publicUser = (u, token) => ({ token, email: u.email, name: u.name, photo: u.photo, hasPassword: !!u.password_hash });

// Aceita sessão própria (pt_...) ou token do Google diretamente.
async function identityFrom(token) {
  if (typeof token !== 'string' || token.length > 4096) return null;
  if (token.startsWith('pt_')) {
    const r = await q(`SELECT u.id, u.email, u.name FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = $1 AND s.exp > $2`, [sha(token), Date.now()]);
    return r.rows[0] || null;
  }
  const p = await verifyGoogle(token);
  return p ? resolveGoogle(p) : null;
}

// ---------- App ----------
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'", 'Cache-Control': 'no-store',
  });
  if (ORIGINS.includes(req.headers.origin)) {
    res.set({ 'Access-Control-Allow-Origin': req.headers.origin, 'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'POST, GET, OPTIONS', 'Vary': 'Origin' });
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});
app.use(express.text({ type: 'text/plain', limit: MAX_BYTES }));
app.use(express.json({ limit: MAX_BYTES }));

app.get('/', (req, res) => res.type('text').send('Pin&Try sync OK'));
app.get('/health', wrap(async (req, res) => { await q('SELECT 1'); res.json({ ok: true }); }));

// ---------- Contas ----------
app.post('/auth/google', wrap(async (req, res) => {
  if (limited('gg-ip:' + req.ip, 30, 15 * 60e3)) return res.status(429).json({ error: 'Muitas tentativas. Aguarde um pouco.' });
  const b = parseBody(req); if (!b) return bad(res);
  const p = await verifyGoogle(b.idToken || b.credential);
  if (!p) return res.status(401).json({ error: 'Não foi possível confirmar sua conta Google.' });
  const u = await resolveGoogle(p);
  if (!u) return res.status(500).json({ error: 'Não foi possível entrar agora.' });
  if ((await q('SELECT 1 FROM banned_users WHERE user_id = $1', [u.id])).rowCount) return res.status(403).json({ error: 'Conta suspensa.' });
  res.json(publicUser(u, await openSession(u)));
}));

app.post('/auth/register', wrap(async (req, res) => {
  if (limited('reg-ip:' + req.ip, 10, 15 * 60e3)) return res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
  const b = parseBody(req); if (!b) return bad(res);
  const email = normEmail(b.email), pass = typeof b.password === 'string' ? b.password : '';
  if (!emailOk(email)) return bad(res, 'Digite um e-mail válido.');
  if (pass.length < 8 || pass.length > 200) return bad(res, 'A senha precisa ter entre 8 e 200 caracteres.');
  if (b.terms !== true) return bad(res, 'Aceite os termos para criar sua conta.');
  const salt = crypto.randomBytes(16).toString('hex'), hash = await scryptHash(pass, salt);
  let u = (await q('SELECT * FROM users WHERE email = $1', [email])).rows[0];
  if (u && u.password_hash) return res.status(409).json({ error: 'Não foi possível criar a conta com este e-mail. Tente entrar.' });
  if (u) {
    // Conta criada pelo Google: junta a senha ao mesmo usuário, sem perder os dados.
    await q('UPDATE users SET password_salt = $2, password_hash = $3, terms_version = $4, terms_at = $5, updated_at = $5 WHERE id = $1',
      [u.id, salt, hash, TERMS_VERSION, Date.now()]);
  } else {
    const id = 'u_' + crypto.randomBytes(12).toString('hex');
    await q(`INSERT INTO users (id, email, name, password_salt, password_hash, terms_version, terms_at, created_at, updated_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$7,$7)`, [id, email, String(b.name || '').trim().slice(0, 80), salt, hash, TERMS_VERSION, Date.now()]);
  }
  u = (await q('SELECT * FROM users WHERE email = $1', [email])).rows[0];
  res.json(publicUser(u, await openSession(u)));
}));

app.post('/auth/login', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const email = normEmail(b.email), pass = typeof b.password === 'string' ? b.password : '';
  if (limited('login-ip:' + req.ip, 20, 15 * 60e3) || (email && limited('login:' + email, 5, 15 * 60e3)))
    return res.status(429).json({ error: 'Muitas tentativas. Aguarde 15 minutos.' });
  const u = (await q('SELECT * FROM users WHERE email = $1', [email])).rows[0];
  if (u && !u.password_hash) return res.status(400).json({ error: 'Esta conta usa o login com Google. Entre com Google ou use "Esqueci minha senha" para criar uma senha.' });
  // Sempre calcula o hash para não revelar se o e-mail existe pelo tempo de resposta.
  const salt = u ? u.password_salt : crypto.randomBytes(16).toString('hex');
  const k = await scryptHash(pass || ' ', salt);
  if (!u || !pass || !eqHex(k, u.password_hash)) return res.status(401).json({ error: 'E-mail ou senha incorretos.' });
  if ((await q('SELECT 1 FROM banned_users WHERE user_id = $1', [u.id])).rowCount) return res.status(403).json({ error: 'Conta suspensa.' });
  res.json(publicUser(u, await openSession(u)));
}));

app.post('/auth/logout', wrap(async (req, res) => {
  const b = parseBody(req);
  if (b && typeof b.token === 'string') await q('DELETE FROM sessions WHERE token_hash = $1', [sha(b.token)]);
  res.json({ ok: true });
}));

// ---------- Recuperação de senha por código de 6 dígitos ----------
app.post('/auth/forgot-password', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const email = normEmail(b.email);
  if (limited('fp-ip:' + req.ip, 10, 15 * 60e3) || (email && limited('fp:' + email, 3, 15 * 60e3)))
    return res.status(429).json({ error: 'Muitas tentativas. Aguarde alguns minutos.' });
  if (emailOk(email) && (await q('SELECT 1 FROM users WHERE email = $1', [email])).rowCount) {
    await q('UPDATE password_resets SET used = TRUE WHERE email = $1 AND used = FALSE', [email]);
    const code = String(crypto.randomInt(100000, 1000000));
    await q('INSERT INTO password_resets (email, code_hash, expires_at) VALUES ($1,$2,$3)',
      [email, sha(code), Date.now() + CODE_MINUTES * 60e3]);
    await sendCode(email, code).catch(e => console.error('Falha ao enviar e-mail:', e.code || e.message));
  }
  res.json({ ok: true });   // resposta igual existindo ou não a conta
}));

async function activeReset(email) {
  return (await q(`SELECT * FROM password_resets WHERE email = $1 AND used = FALSE AND expires_at > $2
    ORDER BY id DESC LIMIT 1`, [email, Date.now()])).rows[0] || null;
}
async function checkCode(email, code) {
  const r = await activeReset(email);
  if (!r || r.attempts >= 5) return { ok: false, msg: 'Código inválido ou expirado.' };
  if (!/^\d{6}$/.test(String(code || '').trim())) return { ok: false, msg: 'Digite o código de 6 dígitos.' };
  if (eqHex(sha(String(code).trim()), r.code_hash)) return { ok: true, row: r };
  await q('UPDATE password_resets SET attempts = attempts + 1 WHERE id = $1', [r.id]);
  return { ok: false, msg: 'Código incorreto.' };
}

app.post('/auth/verify-reset-code', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const email = normEmail(b.email);
  if (limited('vc-ip:' + req.ip, 20, 15 * 60e3)) return res.status(429).json({ error: 'Muitas tentativas. Aguarde.' });
  const r = await checkCode(email, b.code);
  if (!r.ok) return res.status(400).json({ error: r.msg });
  res.json({ ok: true });
}));

app.post('/auth/reset-password', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const email = normEmail(b.email), pass = typeof b.password === 'string' ? b.password : '';
  if (pass.length < 8 || pass.length > 200) return bad(res, 'A senha precisa ter entre 8 e 200 caracteres.');
  const r = await checkCode(email, b.code);
  if (!r.ok) return res.status(400).json({ error: r.msg });
  const u = (await q('SELECT * FROM users WHERE email = $1', [email])).rows[0];
  if (!u) return res.status(400).json({ error: 'Código inválido ou expirado.' });
  const salt = crypto.randomBytes(16).toString('hex');
  await q('UPDATE users SET password_salt = $2, password_hash = $3, updated_at = $4 WHERE id = $1',
    [u.id, salt, await scryptHash(pass, salt), Date.now()]);
  await q('UPDATE password_resets SET used = TRUE WHERE id = $1', [r.row.id]);
  await q('DELETE FROM sessions WHERE user_id = $1', [u.id]);   // encerra sessões antigas
  res.json({ ok: true });
}));

// ---------- Sincronização ----------
const validData = d => {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
  if (typeof d.updatedAt !== 'number' || !Array.isArray(d.subjects)) return false;
  return Object.entries(LIMITS).every(([k, max]) => d[k] === undefined || (Array.isArray(d[k]) && d[k].length <= max));
};
app.post('/sync', wrap(async (req, res) => {
  if (limited('ip:' + req.ip, 120, 60e3)) return res.status(429).json({ error: 'Muitas requisições. Aguarde um pouco.' });
  const b = parseBody(req); if (!b) return bad(res);
  const me = await identityFrom(b.idToken);
  if (!me) return res.status(401).json({ error: 'Sessão expirada. Entre novamente.' });
  if ((await q('SELECT 1 FROM banned_users WHERE user_id = $1', [me.id])).rowCount) return res.status(403).json({ error: 'Conta suspensa.' });
  if (limited('user:' + me.id, 30, 60e3)) return res.status(429).json({ error: 'Muitas sincronizações. Aguarde um minuto.' });
  await q(`INSERT INTO seen_users (user_id, email, name, last_seen) VALUES ($1,$2,$3,$4)
    ON CONFLICT (user_id) DO UPDATE SET email = EXCLUDED.email, name = EXCLUDED.name, last_seen = EXCLUDED.last_seen`,
    [me.id, me.email, me.name || '', Date.now()]);
  const current = async () => (await q('SELECT data FROM user_data WHERE user_id = $1', [me.id])).rows[0]?.data || null;
  if (b.action === 'pull') return res.json({ data: await current() });
  if (b.action === 'push') {
    if (!validData(b.data)) return bad(res, 'Dados inválidos.');
    const cur = await current();
    if (!cur || b.data.updatedAt >= (cur.updatedAt || 0)) {
      await q(`INSERT INTO user_data (user_id, data, updated_at) VALUES ($1,$2,$3)
        ON CONFLICT (user_id) DO UPDATE SET data = EXCLUDED.data, updated_at = EXCLUDED.updated_at`,
        [me.id, JSON.stringify(b.data), b.data.updatedAt]);
    }
    return res.json({ ok: true, data: await current() });
  }
  if (b.action === 'delete') {   // exclusão dos dados pelo próprio usuário (LGPD)
    await q('DELETE FROM user_data WHERE user_id = $1', [me.id]);
    return res.json({ ok: true });
  }
  bad(res, 'Ação desconhecida.');
}));

// ---------- Administração (ADMIN_TOKEN) ----------
const isAdmin = req => {
  if (ADMIN_TOKEN.length < 32) return false;
  const g = Buffer.from((req.get('Authorization') || '').replace(/^Bearer /, '')), r = Buffer.from(ADMIN_TOKEN);
  return g.length === r.length && crypto.timingSafeEqual(g, r);
};
app.use('/admin', (req, res, next) => (isAdmin(req) ? next() : res.status(404).end()));
app.get('/admin/users', wrap(async (req, res) => {
  const r = await q(`SELECT u.id, u.email, u.name, s.last_seen, (b.user_id IS NOT NULL) AS banned
    FROM users u LEFT JOIN seen_users s ON s.user_id = u.id LEFT JOIN banned_users b ON b.user_id = u.id
    ORDER BY s.last_seen DESC NULLS LAST`);
  res.json(r.rows);
}));
app.post('/admin/ban', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.id !== 'string' || !b.id) return bad(res, 'Informe o id do usuário.');
  await q(`INSERT INTO banned_users (user_id, reason, banned_at) VALUES ($1,$2,$3)
    ON CONFLICT (user_id) DO UPDATE SET reason = EXCLUDED.reason, banned_at = EXCLUDED.banned_at`,
    [b.id, String(b.reason || '').slice(0, 200), Date.now()]);
  await q('DELETE FROM sessions WHERE user_id = $1', [b.id]);
  res.json({ ok: true });
}));
app.post('/admin/unban', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.id !== 'string') return bad(res, 'Informe o id do usuário.');
  await q('DELETE FROM banned_users WHERE user_id = $1', [b.id]);
  res.json({ ok: true });
}));

// Erros: nunca mostram detalhes internos.
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Arquivo muito grande.' });
  console.error(err.message);
  res.status(err.status === 400 ? 400 : 500).json({ error: 'Pedido inválido.' });
});
app.use((req, res) => res.status(404).end());

initDb()
  .then(() => app.listen(PORT, () => console.log('Pin&Try na porta ' + PORT)))
  .catch(e => { console.error('Falha ao preparar o banco:', e.message); process.exit(1); });
