// Zeviora - Phase 1: email OTP login
// Routes: POST /api/auth/request-otp, POST /api/auth/verify-otp, GET /api/me, POST /api/logout

const OTP_TTL = 10 * 60; // code valid for 10 minutes
const MAX_ATTEMPTS = 5; // wrong tries per code
const RESEND_GAP = 60; // seconds between codes
const HOURLY_LIMIT = 5; // codes per email per hour
const SESSION_TTL = 30 * 24 * 60 * 60; // 30 days
const COOKIE = 'zv_session';

const enc = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    },
  });
}

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function randomHex(bytes) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function randomCode() {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return String(a[0] % 1000000).padStart(6, '0');
}

function cleanEmail(value) {
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  if (email.length > 254) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  return email;
}

async function readBody(request) {
  const type = request.headers.get('content-type') || '';
  if (!type.includes('application/json')) return null;
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function getCookie(request, name) {
  const raw = request.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return null;
}

function sessionCookie(token, maxAge) {
  return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}

function configured(env) {
  return Boolean(env.DB && env.BREVO_API_KEY && env.OTP_SECRET && env.MAIL_FROM);
}

async function sendOtpEmail(env, email, code) {
  const html =
    '<div style="font-family:Arial,sans-serif;max-width:420px;margin:auto;padding:24px">' +
    '<h2 style="margin:0 0 12px">Zeviora</h2>' +
    '<p style="margin:0 0 16px">Your login code is:</p>' +
    `<p style="font-size:34px;font-weight:700;letter-spacing:8px;margin:0 0 16px">${code}</p>` +
    '<p style="color:#666;margin:0">This code expires in 10 minutes. If you did not ask for it, ignore this email.</p>' +
    '</div>';
  try {
    const res = await fetch('https://api.brevo.com/v3/smtp/email', {
      method: 'POST',
      headers: {
        'api-key': env.BREVO_API_KEY,
        'content-type': 'application/json',
        accept: 'application/json',
      },
      body: JSON.stringify({
        sender: { name: env.MAIL_NAME || 'Zeviora', email: env.MAIL_FROM },
        to: [{ email }],
        subject: `Your Zeviora code: ${code}`,
        htmlContent: html,
      }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function requestOtp(request, env) {
  const body = await readBody(request);
  const email = cleanEmail(body && body.email);
  if (!email) return json({ error: 'Enter a valid email address.' }, 400);

  const t = now();
  await env.DB.prepare('DELETE FROM otps WHERE created_at < ?').bind(t - 86400).run();

  const recent = await env.DB
    .prepare('SELECT COUNT(*) AS n, MAX(created_at) AS last FROM otps WHERE email = ? AND created_at > ?')
    .bind(email, t - 3600)
    .first();

  if (recent && recent.n >= HOURLY_LIMIT) {
    return json({ error: 'Too many codes requested. Try again in an hour.' }, 429);
  }
  if (recent && recent.last && t - recent.last < RESEND_GAP) {
    const wait = RESEND_GAP - (t - recent.last);
    return json({ error: `Wait ${wait} seconds before asking again.`, retryAfter: wait }, 429);
  }

  const code = randomCode();
  const hash = await sha256(`${env.OTP_SECRET}:${email}:${code}`);
  const ins = await env.DB
    .prepare('INSERT INTO otps (email, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .bind(email, hash, t + OTP_TTL, t)
    .run();
  const otpId = ins.meta.last_row_id;

  const sent = await sendOtpEmail(env, email, code);
  if (!sent) {
    await env.DB.prepare('DELETE FROM otps WHERE id = ?').bind(otpId).run();
    return json({ error: 'Could not send the email. Try again shortly.' }, 502);
  }
  return json({ ok: true, resendIn: RESEND_GAP, expiresIn: OTP_TTL });
}

async function verifyOtp(request, env) {
  const body = await readBody(request);
  const email = cleanEmail(body && body.email);
  const code = body && typeof body.code === 'string' ? body.code.trim() : '';
  if (!email || !/^\d{6}$/.test(code)) {
    return json({ error: 'Enter the 6-digit code.' }, 400);
  }

  const t = now();
  const row = await env.DB
    .prepare('SELECT id, code_hash, attempts FROM otps WHERE email = ? AND expires_at > ? ORDER BY id DESC LIMIT 1')
    .bind(email, t)
    .first();
  if (!row) return json({ error: 'Code expired. Ask for a new one.' }, 400);
  if (row.attempts >= MAX_ATTEMPTS) {
    return json({ error: 'Too many wrong tries. Ask for a new code.' }, 429);
  }

  await env.DB.prepare('UPDATE otps SET attempts = attempts + 1 WHERE id = ?').bind(row.id).run();

  const hash = await sha256(`${env.OTP_SECRET}:${email}:${code}`);
  if (hash !== row.code_hash) return json({ error: 'Wrong code.' }, 400);

  await env.DB.prepare('DELETE FROM otps WHERE email = ?').bind(email).run();

  const ins = await env.DB
    .prepare('INSERT OR IGNORE INTO users (email, created_at) VALUES (?, ?)')
    .bind(email, t)
    .run();
  const isNew = ins.meta.changes > 0;
  const user = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();

  const token = randomHex(32);
  const tokenHash = await sha256(token);
  await env.DB
    .prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .bind(tokenHash, user.id, t + SESSION_TTL, t)
    .run();

  return json({ ok: true, isNew }, 200, { 'set-cookie': sessionCookie(token, SESSION_TTL) });
}

async function currentUser(request, env) {
  const token = getCookie(request, COOKIE);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  const tokenHash = await sha256(token);
  return env.DB
    .prepare(
      'SELECT users.id AS id, users.email AS email FROM sessions JOIN users ON users.id = sessions.user_id WHERE sessions.token_hash = ? AND sessions.expires_at > ?'
    )
    .bind(tokenHash, now())
    .first();
}

async function logout(request, env) {
  const token = getCookie(request, COOKIE);
  if (token && /^[0-9a-f]{64}$/.test(token)) {
    const tokenHash = await sha256(token);
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
  }
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (!path.startsWith('/api/')) {
      return env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not found', { status: 404 });
    }

    if (!configured(env)) {
      return json({ error: 'Server is not configured yet.' }, 500);
    }

    try {
      const route = `${request.method} ${path}`;
      if (route === 'POST /api/auth/request-otp') return await requestOtp(request, env);
      if (route === 'POST /api/auth/verify-otp') return await verifyOtp(request, env);
      if (route === 'POST /api/logout') return await logout(request, env);
      if (route === 'GET /api/me') {
        const user = await currentUser(request, env);
        if (!user) return json({ error: 'Not signed in.' }, 401);
        return json({ user });
      }
      return json({ error: 'Not found.' }, 404);
    } catch (err) {
      console.error('zeviora error', err && err.message);
      return json({ error: 'Something went wrong.' }, 500);
    }
  },
};
