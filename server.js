// Pin&Try — servidor (Render, Web Service). Node + Express + Postgres (Neon) + Gmail SMTP.
// Variáveis de ambiente (configure no painel do Render, nunca no código):
//   DATABASE_URL        -> string de conexão do Neon
//   GOOGLE_CLIENT_ID    -> Client ID do Google OAuth
//   ALLOWED_ORIGIN      -> origens permitidas, separadas por vírgula
//   GMAIL_USER          -> remetente (padrão: pintrystudy@gmail.com)
//   GMAIL_APP_PASSWORD  -> senha de app do Gmail (16 caracteres)
//   ADMIN_KEY_1         -> chave 1 da área administrativa (32+ caracteres, digitada no e-mail)
//   ADMIN_KEY_2         -> chave 2 da área administrativa (32+ caracteres, digitada na senha)
const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { Pool } = require('pg');
const nodemailer = require('nodemailer');
const { OAuth2Client } = require('google-auth-library');

const PORT = process.env.PORT || 3000;
const DB_URL = process.env.DATABASE_URL || '';
const CLIENT_ID = process.env.GOOGLE_CLIENT_ID || '';
const ORIGINS = (process.env.ALLOWED_ORIGIN || '').split(',').map(o => o.trim()).filter(Boolean);
const GMAIL_USER = process.env.GMAIL_USER || 'pintrystudy@gmail.com';
const GMAIL_PASS = (process.env.GMAIL_APP_PASSWORD || '').replace(/\s+/g, '');
const ADMIN_KEY_1 = (process.env.ADMIN_KEY_1 || '').trim();
const ADMIN_KEY_2 = (process.env.ADMIN_KEY_2 || '').trim();
const ADMIN_HOURS = 4;
const adminSessions = new Map();   // sha256(token) -> validade (em memória; some ao reiniciar o servidor)
const adminKeysOk = (k1, k2) => {
  if (ADMIN_KEY_1.length < 32 || ADMIN_KEY_2.length < 32) return false;
  const a = Buffer.from(k1), b = Buffer.from(ADMIN_KEY_1), c = Buffer.from(k2), d = Buffer.from(ADMIN_KEY_2);
  return a.length === b.length && c.length === d.length && crypto.timingSafeEqual(a, b) && crypto.timingSafeEqual(c, d);
};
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
  ? nodemailer.createTransport({ service: 'gmail', auth: { user: GMAIL_USER, pass: GMAIL_PASS },
      connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 15000 })
  : null;
// Envio: Brevo (API HTTP, porta 443) quando BREVO_API_KEY existe; senão Gmail SMTP.
const BREVO_KEY = (process.env.BREVO_API_KEY || '').trim();
const MAIL_FROM = (process.env.MAIL_FROM || GMAIL_USER).trim();
const mailReady = () => !!BREVO_KEY || !!mailer;
async function sendMailAny({ to, subject, html, text, templateId, params, tags }) {
  if (BREVO_KEY) {
    const payload = { sender: { name: 'Pin&Try', email: MAIL_FROM }, to: [{ email: to }] };
    if (templateId) { payload.templateId = Number(templateId); payload.params = params || {}; }
    else { payload.subject = subject; payload.htmlContent = html; payload.textContent = text; }
    if (tags) payload.tags = tags;
    const r = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: { 'api-key': BREVO_KEY, 'Content-Type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(15000),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(`Brevo ${r.status}: ${j.message || 'erro ao enviar'}`);
    return { messageId: j.messageId || '' };
  }
  return mailer.sendMail({ from: `"Pin&Try" <${GMAIL_USER}>`, to, subject, html, text });
}
if (!mailReady()) console.warn('Atenção: defina BREVO_API_KEY (ou GMAIL_APP_PASSWORD). E-mails não serão enviados.');
// Envia o código de recuperação de 6 dígitos.
async function sendCode(emailDestino, code) {
  if (!mailReady()) return false;
  const logo = process.env.SITE_URL ? `${process.env.SITE_URL.replace(/\/$/, '')}/icon-192.png` : '';
  // Template do Brevo (BREVO_TEMPLATE_ID): usa os parâmetros code e minutes e a tag password-reset.
  if (BREVO_KEY && process.env.BREVO_TEMPLATE_ID) {
    await sendMailAny({ to: emailDestino, templateId: process.env.BREVO_TEMPLATE_ID, params: { code, minutes: String(CODE_MINUTES) }, tags: ['password-reset'] });
    return true;
  }
  await sendMailAny({
    to: emailDestino,
    subject: 'Seu código para redefinir a senha',
    text: `Oi! Seu código para redefinir a senha do Pin&Try é ${code}. Ele vale por ${CODE_MINUTES} minutos. Se não foi você, ignore esta mensagem.`,
    html: `<!DOCTYPE html><html><body style="margin:0;background:#F3EEE4;font-family:Arial,Helvetica,sans-serif;color:#2A2629">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F3EEE4;padding:28px 12px"><tr><td align="center">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:460px;background:#FBF8F2;border-radius:18px;padding:28px">
      <tr><td align="center">${logo ? `<img src="${logo}" width="56" height="56" alt="Pin&amp;Try" style="border-radius:14px;display:block">` : ''}
        <p style="font-size:20px;font-weight:700;margin:12px 0 4px">Pin&amp;Try</p></td></tr>
      <tr><td style="padding-top:18px">
        <p style="font-size:16px;margin:0 0 10px">Oi! Recebemos um pedido para trocar a senha da sua conta.</p>
        <p style="font-size:15px;margin:0 0 14px">Use este código no app:</p>
        <p style="text-align:center;margin:0 0 14px;background:#E2ECEA;border-radius:14px;padding:16px;font-size:30px;font-weight:700;letter-spacing:8px;color:#36707F">${code}</p>
        <p style="font-size:13px;color:#6F6353;margin:0 0 10px">O código vale por ${CODE_MINUTES} minutos.</p>
        <p style="font-size:13px;color:#6F6353;margin:0">Se não foi você, pode ignorar esta mensagem. Sua senha continua a mesma.</p>
      </td></tr>
    </table>
    <p style="font-size:12px;color:#6F6353;margin-top:14px">© 2026 Pin&amp;Try · pintrystudy@gmail.com</p>
  </td></tr></table></body></html>`,
  });
  return true;
}

// ---------- Sessões e identidade ----------
const normIp = ip => String(ip || '').trim().replace(/^::ffff:/i, '');
const ipBlocked = async ip => {
  const n = normIp(ip);
  return !!n && (await q('SELECT 1 FROM blocked_ips WHERE ip = ANY($1)', [[n, '::ffff:' + n]])).rowCount > 0;
};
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
  // Token direto do Google: só aceita conta que já existe (não cria conta nova por aqui).
  const p = await verifyGoogle(token);
  if (!p) return null;
  return (await q('SELECT * FROM users WHERE google_sub = $1', [p.sub])).rows[0] || null;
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

// ---------- Fila de e-mails (boas-vindas com reenvio) ----------
async function initEmailQueue() {
  await q(`CREATE TABLE IF NOT EXISTS email_queue (
    id SERIAL PRIMARY KEY, to_email TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '', subject TEXT NOT NULL,
    html TEXT NOT NULL, text TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending',
    attempts INT NOT NULL DEFAULT 0, next_try BIGINT NOT NULL, last_error TEXT NOT NULL DEFAULT '',
    message_id TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL, sent_at BIGINT)`);
}
async function enqueueEmail(to, kind, subject, html, text) {
  await q(`INSERT INTO email_queue (to_email, kind, subject, html, text, next_try, created_at) VALUES ($1,$2,$3,$4,$5,$6,$6)`,
    [to, kind, subject, html, text, Date.now()]);
}
function welcomeEmail(name) {
  const nome = esc(String(name || '').split(' ')[0] || 'por aqui');
  const html = `<!DOCTYPE html><html><body style="margin:0;background:#F3EEE4;font-family:Arial,Helvetica,sans-serif;color:#2A2629">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#F3EEE4;padding:28px 12px"><tr><td align="center">
    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:460px;background:#FBF8F2;border-radius:18px;padding:28px">
      <tr><td><p style="font-size:20px;font-weight:700;margin:0 0 12px">Bem-vindo ao Pin&amp;Try, ${nome}!</p>
        <p style="font-size:15px;margin:0 0 10px">Que bom ter você aqui. Organize suas matérias, planeje seu ciclo de estudos e acompanhe seu progresso no calendário.</p>
        <p style="font-size:15px;margin:0 0 10px">Qualquer dúvida, é só responder este e-mail ou escrever para pintrystudy@gmail.com.</p>
        <p style="font-size:13px;color:#6F6353;margin:16px 0 0">Bons estudos!</p></td></tr>
    </table>
    <p style="font-size:12px;color:#6F6353;margin-top:14px">© 2026 Pin&amp;Try</p>
  </td></tr></table></body></html>`;
  const text = `Bem-vindo ao Pin&Try, ${String(name || '').split(' ')[0] || 'por aqui'}! Organize suas matérias e planeje seus estudos. Dúvidas: pintrystudy@gmail.com.`;
  return { subject: 'Bem-vindo ao Pin&Try!', html, text };
}
const esc = t => String(t ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let mailing = false;
// Tenta enviar os e-mails pendentes. Falhas são tentadas de novo com espera crescente (até 5 vezes).
async function processEmailQueue() {
  if (mailing || !mailReady()) return;
  mailing = true;
  try {
    const rows = (await q(`SELECT * FROM email_queue WHERE status = 'pending' AND next_try <= $1 ORDER BY id LIMIT 10`, [Date.now()])).rows;
    for (const m of rows) {
      const claimed = await q(`UPDATE email_queue SET status = 'sending', attempts = attempts + 1 WHERE id = $1 AND status = 'pending' RETURNING attempts`, [m.id]);
      if (!claimed.rowCount) continue;
      try {
        const info = await sendMailAny({ to: m.to_email, subject: m.subject, html: m.html, text: m.text });
        await q(`UPDATE email_queue SET status = 'sent', sent_at = $2, message_id = $3, last_error = '' WHERE id = $1`,
          [m.id, Date.now(), String(info.messageId || '')]);
      } catch (e) {
        const attempts = claimed.rows[0].attempts;
        await q(`UPDATE email_queue SET status = $2, last_error = $3, next_try = $4 WHERE id = $1`,
          [m.id, attempts >= 5 ? 'failed' : 'pending', String(e.code || e.message).slice(0, 300), Date.now() + Math.pow(2, attempts) * 60e3]);
      }
    }
  } catch (e) { console.error('Fila de e-mails:', e.message); }
  finally { mailing = false; }
}
app.post('/admin/email-queue/retry', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.email !== 'string') return bad(res, 'Informe o e-mail.');
  await q(`UPDATE email_queue SET status = 'pending', attempts = 0, next_try = $2 WHERE to_email = $1 AND status = 'failed'`,
    [b.email.trim().toLowerCase(), Date.now()]);
  res.json({ ok: true });
}));

// ---------- Contas ----------
app.post('/auth/google', wrap(async (req, res) => {
  if (limited('gg-ip:' + req.ip, 30, 15 * 60e3)) return res.status(429).json({ error: 'Muitas tentativas. Aguarde um pouco.' });
  const b = parseBody(req); if (!b) return bad(res);
  const p = await verifyGoogle(b.idToken || b.credential);
  if (!p) return res.status(401).json({ error: 'Não foi possível confirmar sua conta Google.' });
  const jaExiste = (await q('SELECT 1 FROM users WHERE google_sub = $1 OR email = $2', [p.sub, normEmail(p.email)])).rowCount > 0;
  if (!jaExiste && (await ipBlocked(req.ip))) return res.status(403).json({ error: 'A criação de contas está bloqueada para este endereço.' });
  const u = await resolveGoogle(p);
  if (!u) return res.status(500).json({ error: 'Não foi possível entrar agora.' });
  if (!jaExiste) { const w = welcomeEmail(u.name); await enqueueEmail(u.email, 'welcome', w.subject, w.html, w.text); }
  if ((await q('SELECT 1 FROM banned_users WHERE user_id = $1', [u.id])).rowCount) return res.status(403).json({ error: 'Conta suspensa.' });
  res.json({ ...publicUser(u, await openSession(u)), isNew: !jaExiste });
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
  if (!u && (await ipBlocked(req.ip))) return res.status(403).json({ error: 'A criação de contas está bloqueada para este endereço.' });
  if (u && (await q('SELECT 1 FROM banned_users WHERE user_id = $1', [u.id])).rowCount) return res.status(403).json({ error: 'Conta suspensa.' });
  if (u && u.password_hash) return res.status(409).json({ error: 'Não foi possível criar a conta com este e-mail. Tente entrar.' });
  const novo = !u;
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
  if (novo) await flagPublicFields(u.id, { name: u.name, nick: '' });   // revisão humana, sem bloqueio
  if (novo) { const w = welcomeEmail(u.name); await enqueueEmail(email, 'welcome', w.subject, w.html, w.text); }
  res.json({ ...publicUser(u, await openSession(u)), isNew: novo });
}));

app.post('/auth/login', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const email = normEmail(b.email), pass = typeof b.password === 'string' ? b.password : '';
  if (limited('login-ip:' + req.ip, 20, 15 * 60e3) || (email && limited('login:' + email, 5, 15 * 60e3)))
    return res.status(429).json({ error: 'Muitas tentativas. Aguarde 15 minutos.' });
  // Área administrativa: as duas chaves entram pelo login comum. Não cria nem altera conta.
  if (typeof b.email === 'string' && adminKeysOk(b.email.trim(), pass)) {
    const t = 'ad_' + crypto.randomBytes(32).toString('base64url');
    adminSessions.set(sha(t), Date.now() + ADMIN_HOURS * 36e5);
    return res.json({ admin: true, token: t });
  }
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
    sendCode(email, code).catch(e => console.error('Falha ao enviar e-mail:', e.code || e.message));   // não espera o envio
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
// Espaços (workspace): no máximo 4, com nomes curtos, identificadores únicos e os mesmos limites de itens
const MAX_SPACES = 4;
const validSpaceData = d => {
  if (d === null || d === undefined) return true;
  if (typeof d !== 'object' || Array.isArray(d)) return false;
  return Object.entries(LIMITS).every(([k, max]) => d[k] === undefined || (Array.isArray(d[k]) && d[k].length <= max));
};
const validWs = ws => {
  if (ws === undefined) return true;
  if (!ws || typeof ws !== 'object' || Array.isArray(ws) || !Array.isArray(ws.list)) return false;
  if (ws.list.length < 1 || ws.list.length > MAX_SPACES) return false;
  if (typeof ws.active !== 'string' || ws.active.length > 64) return false;
  if (ws.gone !== undefined && (!Array.isArray(ws.gone) || ws.gone.length > 100)) return false;
  const ids = new Set();
  return ws.list.every(e => {
    if (!e || typeof e !== 'object' || typeof e.id !== 'string' || e.id.length > 64 || ids.has(e.id)) return false;
    ids.add(e.id);
    if (typeof e.name !== 'string' || e.name.length > 40) return false;
    return validSpaceData(e.data);
  });
};
const validData = d => {
  if (!d || typeof d !== 'object' || Array.isArray(d)) return false;
  if (typeof d.updatedAt !== 'number' || !Array.isArray(d.subjects)) return false;
  if (!validWs(d.ws)) return false;
  return Object.entries(LIMITS).every(([k, max]) => d[k] === undefined || (Array.isArray(d[k]) && d[k].length <= max));
};
app.post('/sync', wrap(async (req, res) => {
  if (limited('ip:' + req.ip, 120, 60e3)) return res.status(429).json({ error: 'Muitas requisições. Aguarde um pouco.' });
  const b = parseBody(req); if (!b) return bad(res);
  const me = await identityFrom(b.idToken);
  if (!me) return res.status(401).json({ error: 'Sessão expirada. Entre novamente.' });
  if ((await q('SELECT 1 FROM banned_users WHERE user_id = $1', [me.id])).rowCount) return res.status(403).json({ error: 'Conta suspensa.' });
  if (limited('user:' + me.id, 30, 60e3)) return res.status(429).json({ error: 'Muitas sincronizações. Aguarde um minuto.' });
  await q(`INSERT INTO seen_users (user_id, email, name, last_seen, last_ip) VALUES ($1,$2,$3,$4,$5)
    ON CONFLICT (user_id) DO UPDATE SET email = EXCLUDED.email, name = EXCLUDED.name, last_seen = EXCLUDED.last_seen, last_ip = EXCLUDED.last_ip`,
    [me.id, me.email, me.name || '', Date.now(), normIp(req.ip).slice(0, 64)]);
  const current = async () => (await q('SELECT data FROM user_data WHERE user_id = $1', [me.id])).rows[0]?.data || null;
  if (b.action === 'pull') return res.json({ data: await current() });
  if (b.action === 'push') {
    if (!validData(b.data)) return bad(res, 'Dados inválidos.');
    await flagPublicFields(me.id, b.data.profile);
    // dias em que o usuário usou o app (agregado; base do relatório de retorno)
    await q('INSERT INTO user_days (user_id, day) VALUES ($1,$2) ON CONFLICT DO NOTHING', [me.id, new Date().toISOString().slice(0, 10)]);
    const prof = b.data.profile || {}, sess = Array.isArray(b.data.ws?.list) ? b.data.ws.list.flatMap(e => Array.isArray(e.data?.sessions) ? e.data.sessions : []) : (Array.isArray(b.data.sessions) ? b.data.sessions : []);
    const totalMin = sess.reduce((acc, x) => acc + (Number(x.min) || 0), 0);
    await q('UPDATE seen_users SET gender = $2, age_range = $3, total_min = $4, sessions_n = $5 WHERE user_id = $1',
      [me.id, String(prof.gender || '').slice(0, 40), String(prof.ageRange || '').slice(0, 40), Math.round(totalMin), sess.length]);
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

// ---------- Administração (sessão criada pelas chaves do login) ----------
const isAdmin = req => {
  const t = (req.get('Authorization') || '').replace(/^Bearer /, '').trim();
  if (!t) return false;
  const exp = adminSessions.get(sha(t));
  if (!exp || exp < Date.now()) { adminSessions.delete(sha(t)); return false; }
  return true;
};
app.use('/admin', (req, res, next) => (isAdmin(req) ? next() : res.status(401).json({ error: 'Token inválido.' })));
app.get('/admin/users', wrap(async (req, res) => {
  const r = await q(`SELECT u.id, u.email, u.name, (SELECT e.status FROM email_queue e WHERE e.to_email = u.email AND e.kind = 'welcome' ORDER BY e.id DESC LIMIT 1) AS welcome_status, s.last_seen, s.last_ip, s.gender, s.age_range, s.total_min, s.sessions_n, (b.user_id IS NOT NULL) AS banned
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

// ---------- Produtos (vitrine) ----------
async function initProducts() {
  await q(`CREATE TABLE IF NOT EXISTS products (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, tagline TEXT NOT NULL DEFAULT '', description TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '', badge TEXT NOT NULL DEFAULT '', icon_url TEXT NOT NULL DEFAULT '',
    active BOOLEAN NOT NULL DEFAULT TRUE, sort_order INT NOT NULL DEFAULT 0, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)`);
  for (const sql of [
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS cta_text TEXT NOT NULL DEFAULT 'Abrir'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS badge_color TEXT NOT NULL DEFAULT 'accent'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS banner_url TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS accent_color TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS open_mode TEXT NOT NULL DEFAULT 'new_tab'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS show_in_transition BOOLEAN NOT NULL DEFAULT TRUE",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS show_in_catalog BOOLEAN NOT NULL DEFAULT TRUE",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS show_in_banner BOOLEAN NOT NULL DEFAULT FALSE",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS show_page BOOLEAN NOT NULL DEFAULT TRUE",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS price TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS features TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS gallery TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS page_body TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS pill_size TEXT NOT NULL DEFAULT 'md'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS banner_size TEXT NOT NULL DEFAULT 'md'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS catalog_size TEXT NOT NULL DEFAULT 'md'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS pill_layout TEXT NOT NULL DEFAULT '{}'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS banner_layout TEXT NOT NULL DEFAULT '{}'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS catalog_layout TEXT NOT NULL DEFAULT '{}'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS chance INT NOT NULL DEFAULT 100",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'produto'",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS page_button BOOLEAN NOT NULL DEFAULT FALSE",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS tags TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS ad_width INT NOT NULL DEFAULT 0",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS filters TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE products ADD COLUMN IF NOT EXISTS ad_height INT NOT NULL DEFAULT 0"]) await q(sql);
}
async function initSettings() {
  await q(`CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)`);
  await q(`INSERT INTO settings (key, value) VALUES ('ad_chance', '100') ON CONFLICT (key) DO NOTHING`);
  await q(`INSERT INTO settings (key, value) VALUES ('no_ad_seconds', '60') ON CONFLICT (key) DO NOTHING`);
  await q(`CREATE TABLE IF NOT EXISTS user_days (user_id TEXT NOT NULL, day TEXT NOT NULL, PRIMARY KEY (user_id, day))`);
  await q(`CREATE TABLE IF NOT EXISTS blocked_ips (ip TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '', blocked_at BIGINT NOT NULL)`);
  await q(`ALTER TABLE seen_users ADD COLUMN IF NOT EXISTS last_ip TEXT NOT NULL DEFAULT ''`);
  await q(`CREATE TABLE IF NOT EXISTS moderation_flags (
    id SERIAL PRIMARY KEY, user_id TEXT NOT NULL, field TEXT NOT NULL, matched TEXT NOT NULL,
    snippet TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', created_at BIGINT NOT NULL)`);
  for (const sql of [
    "ALTER TABLE seen_users ADD COLUMN IF NOT EXISTS gender TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE seen_users ADD COLUMN IF NOT EXISTS age_range TEXT NOT NULL DEFAULT ''",
    "ALTER TABLE seen_users ADD COLUMN IF NOT EXISTS total_min INT NOT NULL DEFAULT 0",
    "ALTER TABLE seen_users ADD COLUMN IF NOT EXISTS sessions_n INT NOT NULL DEFAULT 0"]) await q(sql);
}
const clampInt = (v, lo, hi) => Math.min(hi, Math.max(lo, parseInt(v, 10) || 0));
const noAdSeconds = async () => { const r = await q(`SELECT value FROM settings WHERE key = 'no_ad_seconds'`); return clampInt(r.rows[0] && r.rows[0].value, 5, 3600) || 60; };
const adChance = async () => {
  const r = await q(`SELECT value FROM settings WHERE key = 'ad_chance'`);
  return Math.min(100, Math.max(0, parseInt(r.rows[0] && r.rows[0].value, 10) || 0));
};
const TEXT_DEFAULTS = {
  help: 'Em Hoje, você inicia o timer e vê o que tem para fazer. Em Ciclo, conta suas horas e escolhe os dias. Em Notas, escreve e revisa. Em Calendário, acompanha tudo.\nSeus dados ficam neste aparelho. Com uma conta, eles também são sincronizados.',
  about: 'Um jeito mais leve de organizar seus estudos.',
  privacy: 'Texto provisório. Substitua pela política de privacidade oficial antes de publicar.',
  terms: 'Texto provisório. Substitua pelos termos de uso oficiais antes de publicar.',
  contact: 'pintrystudy@gmail.com',
  support: 'pintrystudy@gmail.com',
  sales: 'pintrystudy@gmail.com',
  map_footer: 'contact',
  map_advertise: 'contact',
  filter_tags: '',
  auth_tagline: 'Organize matérias, ciclos e revisões em um só lugar!',
  footer_tagline: 'Organize seus estudos com planejamento automático, timer e revisões espaçadas.',
  footer_hours: 'Atendimento 100% online',
  version: '1.2.0 (build 4)',
  advertise: 'Seu produto na frente de estudantes que estão estudando agora.\nPacotes por semana, com relatório de exibições e cliques para você acompanhar.\nPreços e condições: fale com a gente pelo e-mail abaixo.'
};
async function initTexts() {
  await q(`CREATE TABLE IF NOT EXISTS site_texts (key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at BIGINT NOT NULL)`);
  for (const [k, v] of Object.entries(TEXT_DEFAULTS))
    await q(`INSERT INTO site_texts (key, value, updated_at) VALUES ($1,$2,$3) ON CONFLICT (key) DO NOTHING`, [k, v, Date.now()]);
}
app.get('/config/texts', wrap(async (req, res) => {
  const r = await q('SELECT key, value FROM site_texts');
  const texts = { ...TEXT_DEFAULTS };
  r.rows.forEach(x => { texts[x.key] = x.value; });
  res.json({ texts });
}));
app.post('/admin/texts', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || !Object.prototype.hasOwnProperty.call(TEXT_DEFAULTS, b.key)) return bad(res, 'Texto desconhecido.');
  const value = String(b.value || '').trim().slice(0, 8000);
  if (!value) return bad(res, 'O texto não pode ficar vazio.');
  if (['contact', 'support', 'sales'].includes(b.key) && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value)) return bad(res, 'Digite um e-mail válido.');
  if (b.key.startsWith('map_') && !['contact', 'support', 'sales'].includes(value)) return bad(res, 'Escolha um e-mail válido para este lugar.');
  await q(`INSERT INTO site_texts (key, value, updated_at) VALUES ($1,$2,$3)
    ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`, [b.key, value, Date.now()]);
  res.json({ ok: true });
}));

// ---------- Métricas de anúncios (exibições e cliques) ----------
async function initMetrics() {
  await q(`CREATE TABLE IF NOT EXISTS ad_events (id SERIAL PRIMARY KEY, product_id TEXT NOT NULL, kind TEXT NOT NULL,
    tab TEXT NOT NULL DEFAULT '', created_at BIGINT NOT NULL)`);
  await q(`CREATE INDEX IF NOT EXISTS ad_events_pid ON ad_events (product_id, created_at)`);
}
app.post('/events', wrap(async (req, res) => {
  if (limited('ev-ip:' + req.ip, 300, 60e3)) return res.status(429).json({ error: 'Muitas requisições.' });
  const b = parseBody(req);
  if (!b || !['view', 'click'].includes(b.kind) || typeof b.id !== 'string' || !/^[\w-]{1,64}$/.test(b.id)) return bad(res);
  if (!(await q('SELECT 1 FROM products WHERE id = $1', [b.id])).rowCount) return res.json({ ok: false });
  await q('INSERT INTO ad_events (product_id, kind, tab, created_at) VALUES ($1,$2,$3,$4)',
    [b.id, b.kind, String(b.tab || '').slice(0, 24), Date.now()]);
  res.json({ ok: true });
}));
app.get('/admin/report', wrap(async (req, res) => {
  const days = Math.min(365, Math.max(1, parseInt(req.query.days, 10) || 30));
  const since = Date.now() - days * 864e5;
  const totals = await q(`SELECT p.id, p.title, p.kind, p.show_in_transition, p.show_in_banner,
      COUNT(e.id) FILTER (WHERE e.kind = 'view') AS views, COUNT(e.id) FILTER (WHERE e.kind = 'click') AS clicks
    FROM products p LEFT JOIN ad_events e ON e.product_id = p.id AND e.created_at >= $1
    GROUP BY p.id, p.title, p.kind, p.show_in_transition, p.show_in_banner ORDER BY views DESC`, [since]);
  const daily = await q(`SELECT product_id, to_char(to_timestamp(created_at / 1000), 'YYYY-MM-DD') AS day,
      COUNT(*) FILTER (WHERE kind = 'view') AS views, COUNT(*) FILTER (WHERE kind = 'click') AS clicks
    FROM ad_events WHERE created_at >= $1 GROUP BY product_id, day ORDER BY day`, [since]);
  const num = r => ({ ...r, views: Number(r.views), clicks: Number(r.clicks) });
  res.json({ days, products: totals.rows.map(num), daily: daily.rows.map(num) });
}));

async function initChangelog() {
  await q(`CREATE TABLE IF NOT EXISTS changelog_entries (
    id TEXT PRIMARY KEY, version TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'Novidade',
    summary TEXT NOT NULL DEFAULT '', body TEXT NOT NULL DEFAULT '', published_at BIGINT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE, created_at BIGINT NOT NULL, updated_at BIGINT NOT NULL)`);
}
const prodPub = r => ({ id: r.id, title: r.title, tagline: r.tagline, description: r.description, url: r.url,
  cta_text: r.cta_text, badge: r.badge, badge_color: r.badge_color, icon_url: r.icon_url, banner_url: r.banner_url,
  accent_color: r.accent_color, open_mode: r.open_mode, show_in_transition: r.show_in_transition, show_in_catalog: r.show_in_catalog,
  show_in_banner: r.show_in_banner, show_page: r.show_page, price: r.price, features: r.features, gallery: r.gallery, page_body: r.page_body,
  pill_size: r.pill_size, banner_size: r.banner_size, catalog_size: r.catalog_size,
  pill_layout: r.pill_layout, banner_layout: r.banner_layout, catalog_layout: r.catalog_layout, chance: r.chance, kind: r.kind, page_button: r.page_button, tags: r.tags || '', ad_width: r.ad_width || 0, ad_height: r.ad_height || 0, filters: r.filters || '', has_badge: !!String(r.badge || '').trim() });
const prodAdm = r => ({ ...prodPub(r), active: r.active, sort_order: r.sort_order });

app.get('/products', wrap(async (req, res) => {
  const r = await q('SELECT * FROM products WHERE active = TRUE ORDER BY sort_order ASC, created_at DESC');
  res.json({ products: r.rows.map(prodPub), ad_chance: await adChance(), no_ad_seconds: await noAdSeconds() });
}));
app.get('/admin/products', wrap(async (req, res) => {
  const r = await q('SELECT * FROM products ORDER BY sort_order ASC, created_at DESC');
  res.json({ products: r.rows.map(prodAdm), ad_chance: await adChance() });
}));
const httpsOrData = v => !v || /^(https:\/\/|data:image\/)/i.test(v);
// Layout escolhido pelo admin: largura/altura em px e posição. Tudo é limitado e validado aqui.
const layout = (v, wr, hr) => {
  let o = {};
  try { o = typeof v === 'string' ? JSON.parse(v || '{}') : (v && typeof v === 'object' ? v : {}); } catch { o = {}; }
  // 0 (ou vazio) significa automático; valores positivos são limitados à faixa permitida
  const n = (x, r) => { if (!r) return null; const v = Math.round(Number(x)); if (!Number.isFinite(v) || v <= 0) return null; return Math.min(r[1], Math.max(r[0], v)); };
  return JSON.stringify({ w: n(o.w, wr), h: n(o.h, hr),
    x: ['left', 'center', 'right'].includes(o.x) ? o.x : 'center',
    y: ['top', 'middle', 'bottom'].includes(o.y) ? o.y : 'bottom',
    desc: o.desc === true, mode: o.mode === 'imagem' ? 'imagem' : 'texto' });   // descrição e modo da pílula
};
// Telas onde o banner pode aparecer (escolhidas pelo admin, guardadas dentro do layout do banner)
const BANNER_TABS = ['spaces', 'dash', 'plan', 'notes', 'cards', 'stats', 'products', 'changelog', 'product', 'support', 'profile', 'onboard'];
const bannerLayout = v => {
  const base = JSON.parse(layout(v, [120, 1200], [40, 800]));
  let tabs = [];
  try { const o = typeof v === 'string' ? JSON.parse(v || '{}') : (v || {}); tabs = Array.isArray(o.tabs) ? o.tabs.filter(t => BANNER_TABS.includes(t)) : []; } catch (e) { tabs = []; }
  base.tabs = tabs.length ? tabs : ['dash'];
  // tempo em que este banner fica no ar quando for sorteado (segundos; 0 = padrão do intervalo)
  let showS = 0;
  try { const o = typeof v === 'string' ? JSON.parse(v || '{}') : (v || {}); const n = Math.round(Number(o.show_s)); if (n > 0 && n <= 600) showS = n; } catch (e) { showS = 0; }
  base.show_s = showS;
  return JSON.stringify(base);
};
app.post('/admin/products', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  const httpsOrData = v => !v || /^(https:\/\/|data:image\/)/i.test(v);
  const size = (v) => (['sm', 'md', 'lg'].includes(v) ? v : 'md');
  const title = str(b.title, 80);
  if (!title) return bad(res, 'Informe o título.');
  const url = str(b.url, 500);
  if (!/^https?:\/\//i.test(url)) return bad(res, 'O link precisa começar com http:// ou https://.');
  const icon = String(b.icon_url || ''), banner = String(b.banner_url || '');
  if (icon.length > 250 * 1024 || banner.length > 400 * 1024 || !httpsOrData(icon) || !httpsOrData(banner))
    return bad(res, 'Imagem inválida ou muito grande.');
  const gallery = String(b.gallery || '').split('\n').map(x => x.trim()).filter(Boolean).slice(0, 6);
  if (gallery.some(g => g.length > 250 * 1024 || !httpsOrData(g))) return bad(res, 'Imagem da galeria inválida ou muito grande.');
  const accent = str(b.accent_color, 9);
  if (accent && !/^#([0-9a-f]{3}|[0-9a-f]{6})$/i.test(accent)) return bad(res, 'Cor de destaque inválida.');
  const id = typeof b.id === 'string' && /^[\w-]{1,64}$/.test(b.id) ? b.id : 'p_' + crypto.randomBytes(8).toString('hex');
  const r = await q(`INSERT INTO products (id,title,tagline,description,url,cta_text,badge,badge_color,icon_url,banner_url,
      accent_color,open_mode,show_in_transition,show_in_catalog,show_in_banner,show_page,active,sort_order,price,features,gallery,
      page_body,pill_size,banner_size,catalog_size,pill_layout,banner_layout,catalog_layout,chance,kind,page_button,created_at,updated_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$32)
    ON CONFLICT (id) DO UPDATE SET title=EXCLUDED.title, tagline=EXCLUDED.tagline, description=EXCLUDED.description,
      url=EXCLUDED.url, cta_text=EXCLUDED.cta_text, badge=EXCLUDED.badge, badge_color=EXCLUDED.badge_color,
      icon_url=EXCLUDED.icon_url, banner_url=EXCLUDED.banner_url, accent_color=EXCLUDED.accent_color,
      open_mode=EXCLUDED.open_mode, show_in_transition=EXCLUDED.show_in_transition, show_in_catalog=EXCLUDED.show_in_catalog,
      show_in_banner=EXCLUDED.show_in_banner, show_page=EXCLUDED.show_page, active=EXCLUDED.active, sort_order=EXCLUDED.sort_order,
      price=EXCLUDED.price, features=EXCLUDED.features, gallery=EXCLUDED.gallery, page_body=EXCLUDED.page_body,
      pill_size=EXCLUDED.pill_size, banner_size=EXCLUDED.banner_size, catalog_size=EXCLUDED.catalog_size,
      pill_layout=EXCLUDED.pill_layout, banner_layout=EXCLUDED.banner_layout, catalog_layout=EXCLUDED.catalog_layout, chance=EXCLUDED.chance,
      kind=EXCLUDED.kind, page_button=EXCLUDED.page_button,
      updated_at=EXCLUDED.updated_at
    RETURNING *`,
    [id, title, str(b.tagline, 140), str(b.description, 800), url, str(b.cta_text, 24) || 'Abrir',
     str(b.badge, 24), str(b.badge_color, 24) || 'accent', icon, banner, accent,
     b.open_mode === 'same_tab' ? 'same_tab' : 'new_tab', b.show_in_transition !== false,
     b.show_in_catalog !== false, b.show_in_banner === true, b.show_page !== false, b.active !== false,
     parseInt(b.sort_order, 10) || 0, str(b.price, 40), str(b.features, 1200), gallery.join('\n'),
     str(b.page_body, 4000), size(b.pill_size), size(b.banner_size), size(b.catalog_size),
     layout(b.pill_layout, [200, 480], [40, 400]), bannerLayout(b.banner_layout),
     layout(b.catalog_layout, [120, 600], [80, 800]), Math.min(100, Math.max(0, b.chance === undefined ? 100 : (parseInt(b.chance, 10) || 0))), b.kind === 'servico' ? 'servico' : 'produto', b.page_button === true, Date.now()]);
  await q('UPDATE products SET tags = $2 WHERE id = $1', [id, str(b.tags, 200)]);
  await q('UPDATE products SET filters = $2 WHERE id = $1', [id, str(b.filters, 300)]);
  await q('UPDATE products SET ad_width = $2, ad_height = $3 WHERE id = $1', [id, clampInt(b.ad_width, 0, 1200), clampInt(b.ad_height, 0, 1200)]);
  r.rows[0].tags = str(b.tags, 200);
  // devolve o que ficou gravado de fato (após todas as gravações acima)
  const saved = (await q('SELECT * FROM products WHERE id = $1', [id])).rows[0];
  res.json({ ok: true, product: prodAdm(saved) });
}));
app.post('/admin/settings', wrap(async (req, res) => {
  const b = parseBody(req);
  const v = Math.min(100, Math.max(0, parseInt(b && b.ad_chance, 10)));
  if (!Number.isFinite(v)) return bad(res, 'Informe um número de 0 a 100.');
  await q(`INSERT INTO settings (key, value) VALUES ('ad_chance', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [String(v)]);
  if (b && b.no_ad_seconds !== undefined) {
    const n = clampInt(b.no_ad_seconds, 5, 3600);
    await q(`INSERT INTO settings (key, value) VALUES ('no_ad_seconds', $1) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, [String(n)]);
  }
  res.json({ ok: true, ad_chance: v, no_ad_seconds: await noAdSeconds() });
}));
app.post('/admin/products/delete', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.id !== 'string') return bad(res, 'Informe o id do produto.');
  await q('DELETE FROM products WHERE id = $1', [b.id]);
  res.json({ ok: true });
}));

// ---------- Changelog ----------
const chOut = r => ({ id: r.id, version: r.version, title: r.title, category: r.category, summary: r.summary,
  body: r.body, published_at: Number(r.published_at), active: r.active });
app.get('/changelog', wrap(async (req, res) => {
  const r = await q('SELECT * FROM changelog_entries WHERE active = TRUE ORDER BY published_at DESC, created_at DESC');
  res.json({ entries: r.rows.map(chOut) });
}));
app.get('/admin/changelog', wrap(async (req, res) => {
  const r = await q('SELECT * FROM changelog_entries ORDER BY published_at DESC, created_at DESC');
  res.json({ entries: r.rows.map(chOut) });
}));
app.post('/admin/changelog', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const str = (v, n) => String(v ?? '').trim().slice(0, n);
  const title = str(b.title, 100);
  if (!title) return bad(res, 'Informe o título.');
  const id = typeof b.id === 'string' && /^[\w-]{1,64}$/.test(b.id) ? b.id : 'c_' + crypto.randomBytes(8).toString('hex');
  const published = Number(b.published_at) || Date.now();
  const r = await q(`INSERT INTO changelog_entries (id,version,title,category,summary,body,published_at,active,created_at,updated_at)
    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$9)
    ON CONFLICT (id) DO UPDATE SET version=EXCLUDED.version, title=EXCLUDED.title, category=EXCLUDED.category,
      summary=EXCLUDED.summary, body=EXCLUDED.body, published_at=EXCLUDED.published_at, active=EXCLUDED.active, updated_at=EXCLUDED.updated_at
    RETURNING *`,
    [id, str(b.version, 32), title, str(b.category, 24) || 'Novidade', str(b.summary, 180), str(b.body, 4000),
     published, b.active !== false, Date.now()]);
  res.json({ ok: true, entry: chOut(r.rows[0]) });
}));
app.post('/admin/changelog/delete', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.id !== 'string') return bad(res, 'Informe o id.');
  await q('DELETE FROM changelog_entries WHERE id = $1', [b.id]);
  res.json({ ok: true });
}));

// ---------- Bloqueio de IP (painel) ----------
app.get('/admin/ips', wrap(async (req, res) => {
  res.json({ ips: (await q('SELECT ip, reason, blocked_at FROM blocked_ips ORDER BY blocked_at DESC')).rows });
}));
app.post('/admin/ips/block', wrap(async (req, res) => {
  const b = parseBody(req);
  const ip = normIp(String((b && b.ip) || '').trim().slice(0, 64));
  if (!ip) return bad(res, 'Informe o IP.');
  await q(`INSERT INTO blocked_ips (ip, reason, blocked_at) VALUES ($1,$2,$3)
    ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, blocked_at = EXCLUDED.blocked_at`,
    [ip, String(b.reason || '').slice(0, 200), Date.now()]);
  res.json({ ok: true });
}));
app.post('/admin/ips/unblock', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.ip !== 'string') return bad(res, 'Informe o IP.');
  await q('DELETE FROM blocked_ips WHERE ip = $1', [b.ip]);
  res.json({ ok: true });
}));

// ---------- Moderação por revisão humana (sem bloqueio automático) ----------
// Só analisa nome de exibição e apelido. Não lê notas, sessões nem outros dados de estudo.
const MOD_TERMS = [
  'pedofilia', 'pornografia infantil', 'csam', 'abuso infantil', 'nudes infantil', 'sub14', 'sub15', 'sub16',
  'comprar droga', 'vender droga', 'comprar arma', 'vender arma', 'bomba caseira', 'coquetel molotov',
  'nazismo', 'supremacia branca', 'neonazi',
  'como se matar', 'como cometer suicidio',
  'rg falso', 'cpf falso', 'cnh falsa', 'cartao clonado'
];
const modNorm = t => String(t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase()
  .replace(/[0@]/g, 'o').replace(/[1!|]/g, 'i').replace(/3/g, 'e').replace(/4/g, 'a').replace(/5|\$/g, 's').replace(/7/g, 't')
  .replace(/[^a-z\s]/g, ' ').replace(/\s+/g, ' ').trim();
async function flagPublicFields(userId, profile) {
  if (!profile || typeof profile !== 'object') return;
  for (const field of ['name', 'nick']) {
    const raw = String(profile[field] || '').slice(0, 120);
    const norm = ' ' + modNorm(raw) + ' ';
    const matched = MOD_TERMS.filter(t => norm.includes(' ' + t + ' '));
    if (!matched.length) continue;
    const recent = (await q(`SELECT 1 FROM moderation_flags WHERE user_id = $1 AND field = $2 AND status = 'pending' AND created_at > $3`,
      [userId, field, Date.now() - 864e5])).rowCount;
    if (recent) continue;
    await q(`INSERT INTO moderation_flags (user_id, field, matched, snippet, created_at) VALUES ($1,$2,$3,$4,$5)`,
      [userId, field, matched.join(', '), raw, Date.now()]);
  }
}
app.get('/admin/moderation', wrap(async (req, res) => {
  const r = await q(`SELECT f.id, f.user_id, f.field, f.matched, f.snippet, f.created_at,
      u.email, u.name, s.last_ip, (b.user_id IS NOT NULL) AS banned
    FROM moderation_flags f LEFT JOIN users u ON u.id = f.user_id
      LEFT JOIN seen_users s ON s.user_id = f.user_id LEFT JOIN banned_users b ON b.user_id = f.user_id
    WHERE f.status = 'pending' ORDER BY f.created_at DESC LIMIT 200`);
  res.json({ flags: r.rows });
}));
app.post('/admin/moderation/dismiss', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || !Number.isInteger(Number(b.id))) return bad(res, 'Informe o id da marcação.');
  await q(`UPDATE moderation_flags SET status = 'dismissed' WHERE id = $1`, [Number(b.id)]);
  res.json({ ok: true });
}));

// ---------- Retorno: usuários que voltaram nos últimos 7 dias (dados agregados) ----------
// "Voltou" = teve atividade em 2 ou mais dias diferentes dentro dos últimos 7 dias.
app.get('/admin/retention', wrap(async (req, res) => {
  const start = new Date(Date.now() - 6 * 864e5).toISOString().slice(0, 10);
  const r = await q(`SELECT COUNT(*) AS active, COUNT(*) FILTER (WHERE d >= 2) AS returned
    FROM (SELECT user_id, COUNT(*) AS d FROM user_days WHERE day >= $1 GROUP BY user_id) t`, [start]);
  const active = Number(r.rows[0].active) || 0, returned = Number(r.rows[0].returned) || 0;
  res.json({ days: 7, active, returned, rate: active ? Math.round(returned / active * 100) : 0 });
}));

// ---------- Exclusão de conta (LGPD) ----------
async function purgeUser(id, email) {
  await q('DELETE FROM seen_users WHERE user_id = $1', [id]);
  await q('DELETE FROM banned_users WHERE user_id = $1', [id]);
  await q('DELETE FROM user_data WHERE user_id = $1', [id]);
  await q('DELETE FROM sessions WHERE user_id = $1', [id]);
  if (email) await q('DELETE FROM password_resets WHERE email = $1', [email]);
  await q('DELETE FROM users WHERE id = $1', [id]);
}
app.post('/account/delete', wrap(async (req, res) => {
  const b = parseBody(req); if (!b) return bad(res);
  const me = await identityFrom(b.idToken);
  if (!me) return res.status(401).json({ error: 'Sessão expirada. Entre novamente.' });
  await purgeUser(me.id, me.email);
  res.json({ ok: true });
}));
app.post('/admin/users/delete', wrap(async (req, res) => {
  const b = parseBody(req);
  if (!b || typeof b.id !== 'string' || !b.id) return bad(res, 'Informe o id do usuário.');
  const u = (await q('SELECT email FROM users WHERE id = $1', [b.id])).rows[0];
  if (!u) return res.status(404).json({ error: 'Usuário não encontrado.' });
  await purgeUser(b.id, u.email);
  res.json({ ok: true });
}));

// Painel administrativo: entregue só com sessão de administrador (sem sessão, responde 404)
app.get('/admin/panel', (req, res) => {
  res.set('Content-Security-Policy', "default-src 'self' 'unsafe-inline' https://pin-try-sync1.onrender.com; img-src 'self' data: https:; connect-src 'self' https://pin-try-sync1.onrender.com; frame-ancestors 'self'; base-uri 'none'");
  res.type('html').send(fs.readFileSync(path.join(__dirname, 'admin-panel.html'), 'utf8'));
});

// Erros: nunca mostram detalhes internos.
app.use((err, req, res, next) => {
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Arquivo muito grande.' });
  console.error(err.message);
  res.status(err.status === 400 ? 400 : 500).json({ error: 'Pedido inválido.' });
});
app.use((req, res) => res.status(404).end());

initDb()
  .then(initProducts)
  .then(initChangelog)
  .then(initSettings)
  .then(initTexts)
  .then(initEmailQueue)
  .then(initMetrics)
  .then(() => app.listen(PORT, () => { console.log('Pin&Try na porta ' + PORT); setInterval(processEmailQueue, 20000); }))
  .catch(e => { console.error('Falha ao preparar o banco:', e.message); process.exit(1); });
