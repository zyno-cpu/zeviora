// Zeviora - Phase 2: email OTP verification, usernames, passwords, profile
//
// Sign up:  request-otp (purpose signup) -> verify-otp -> signup
// Log in:   login (email or @username + password)
// Reset:    request-otp (purpose reset) -> verify-otp -> reset-password
// Social:   GET /api/users/<u>, /followers, /following, POST /api/follow, /api/unfollow,
//           GET /api/search, POST /api/avatar, GET /api/avatar/<u>, POST /api/account/delete
// Chat:     POST /api/chats/open, GET /api/chats, GET|POST /api/chats/<id>/messages,
//           POST /api/chats/<id>/read, POST /api/chats/<id>/typing, GET /api/unread, GET /api/ws
// Other:    GET /api/me, POST /api/profile, POST /api/logout, POST /api/logout-all,
//           POST /api/auth/change-password, GET /api/username/check

const OTP_TTL = 10 * 60; // code valid for 10 minutes
const MAX_ATTEMPTS = 5; // wrong tries per code
const RESEND_GAP = 60; // seconds between codes
const HOURLY_LIMIT = 5; // codes per email per hour
const TICKET_TTL = 15 * 60; // time to finish sign up / reset after the code
const SESSION_TTL = 30 * 24 * 60 * 60; // 30 days ("keep me logged in")
const SHORT_SESSION_TTL = 24 * 60 * 60; // 1 day (not kept)
const MIN_AGE = 13;
const USERNAME_CHANGE_DAYS = 14;
const MAX_AVATAR_B64 = 200000; // about 150 KB
const MSG_MAX = 2000; // characters per message
const MSG_PER_MIN = 40; // messages a user can send per minute
const LOGIN_FAIL_LIMIT = 8; // wrong passwords per identifier ...
const LOGIN_FAIL_WINDOW = 15 * 60; // ... in this many seconds
const PBKDF2_ITER = 100000; // highest value Cloudflare Workers allows
const COOKIE = 'zv_session';

const USERNAME_RE = /^[a-z][a-z0-9_]{2,23}$/;
const RESERVED = new Set([
  'admin', 'administrator', 'support', 'help', 'zeviora', 'root', 'system', 'official',
  'staff', 'mod', 'moderator', 'api', 'login', 'signup', 'settings', 'about', 'security',
  'info', 'contact', 'null', 'undefined', 'me', 'home', 'explore', 'chat', 'chats',
]);

const enc = new TextEncoder();
const now = () => Math.floor(Date.now() / 1000);

// ---------- small helpers ----------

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

function toHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

async function sha256(text) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return toHex(new Uint8Array(buf));
}

function randomHex(bytes) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return toHex(a);
}

function randomCode() {
  const a = new Uint32Array(1);
  crypto.getRandomValues(a);
  return String(a[0] % 1000000).padStart(6, '0');
}

async function pbkdf2(password, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, key, 256);
  return new Uint8Array(bits);
}

async function hashPassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);
  const bits = await pbkdf2(password, salt, PBKDF2_ITER);
  return `pbkdf2$${PBKDF2_ITER}$${toHex(salt)}$${toHex(bits)}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false;
  const iterations = parseInt(parts[1], 10);
  if (!iterations || iterations > 100000) return false;
  const bits = await pbkdf2(password, fromHex(parts[2]), iterations);
  return timingSafeEqual(toHex(bits), parts[3]);
}

function cleanEmail(value) {
  if (typeof value !== 'string') return null;
  const email = value.trim().toLowerCase();
  if (email.length > 254) return null;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return null;
  return email;
}

function cleanName(value) {
  if (typeof value !== 'string') return null;
  const name = value.replace(/\s+/g, ' ').trim();
  if (name.length < 1 || name.length > 50) return null;
  if (/[\u0000-\u001f\u007f<>]/.test(name)) return null;
  return name;
}

function cleanBio(value) {
  if (value == null || value === '') return '';
  if (typeof value !== 'string') return null;
  const bio = value.replace(/\r/g, '').trim();
  if (bio.length > 150) return null;
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f<>]/.test(bio)) return null;
  return bio;
}

function checkUsername(value) {
  if (typeof value !== 'string') return { ok: false, error: 'Enter a username.' };
  const username = value.trim().replace(/^@/, '').toLowerCase();
  if (!USERNAME_RE.test(username)) {
    return {
      ok: false,
      error: 'Use 3-24 characters: letters, numbers and underscore. Start with a letter.',
    };
  }
  if (RESERVED.has(username)) return { ok: false, error: 'That username is not available.' };
  return { ok: true, username };
}

function checkPassword(value) {
  if (typeof value !== 'string') return 'Enter a password.';
  if (value.length < 8) return 'Password must be at least 8 characters.';
  if (value.length > 128) return 'Password is too long.';
  return null;
}

function shapeUser(row) {
  return {
    id: row.id,
    email: row.email,
    name: row.name,
    username: row.username,
    bio: row.bio || '',
    website: row.website || '',
    hasAvatar: Boolean(row.has_avatar),
  };
}

function cleanWebsite(value) {
  if (value == null || value === '') return '';
  if (typeof value !== 'string') return null;
  let text = value.trim();
  if (text.length > 100) return null;
  if (!/^https?:\/\//i.test(text)) text = `https://${text}`;
  try {
    const u = new URL(text);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    if (!u.hostname.includes('.')) return null;
    return u.href;
  } catch {
    return null;
  }
}

function checkBirthdate(value) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return 'Enter your birthday.';
  const [y, m, d] = value.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1 || dt.getUTCDate() !== d) {
    return 'Enter a valid birthday.';
  }
  const today = new Date();
  if (dt > today) return 'Enter a valid birthday.';
  let age = today.getUTCFullYear() - y;
  if ((today.getUTCMonth() + 1) * 100 + today.getUTCDate() < m * 100 + d) age -= 1;
  if (age > 120) return 'Enter a valid birthday.';
  if (age < MIN_AGE) return `You must be ${MIN_AGE} or older to use Zeviora.`;
  return null;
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
  const age = maxAge == null ? '' : `; Max-Age=${maxAge}`;
  return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax${age}`;
}

function configured(env) {
  return Boolean(env.DB && env.BREVO_API_KEY && env.OTP_SECRET && env.MAIL_FROM);
}

// ---------- email ----------

async function sendOtpEmail(env, email, code, purpose) {
  const line =
    purpose === 'reset'
      ? 'Use this code to reset your Zeviora password:'
      : 'Use this code to finish creating your Zeviora account:';
  const html =
    '<div style="font-family:Arial,sans-serif;max-width:420px;margin:auto;padding:24px">' +
    '<h2 style="margin:0 0 12px">Zeviora</h2>' +
    `<p style="margin:0 0 16px">${line}</p>` +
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

// ---------- sessions ----------

async function startSession(env, userId, remember = true) {
  const t = now();
  const token = randomHex(32);
  const tokenHash = await sha256(token);
  const ttl = remember ? SESSION_TTL : SHORT_SESSION_TTL;
  await env.DB
    .prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .bind(tokenHash, userId, t + ttl, t)
    .run();
  // Not remembered: a browser session cookie (no Max-Age) that also expires on the server after a day.
  return { 'set-cookie': sessionCookie(token, remember ? SESSION_TTL : null) };
}

async function currentUser(request, env) {
  const token = getCookie(request, COOKIE);
  if (!token || !/^[0-9a-f]{64}$/.test(token)) return null;
  const tokenHash = await sha256(token);
  const user = await env.DB
    .prepare(
      'SELECT users.id AS id, users.email AS email, users.name AS name, users.username AS username, users.bio AS bio, ' +
        'users.website AS website, users.username_changed_at AS username_changed_at, (users.avatar IS NOT NULL) AS has_avatar ' +
        'FROM sessions JOIN users ON users.id = sessions.user_id ' +
        'WHERE sessions.token_hash = ? AND sessions.expires_at > ?'
    )
    .bind(tokenHash, now())
    .first();
  // An account that never finished sign up (no username) counts as signed out.
  if (!user || !user.username) return null;
  return user;
}

async function ticketEmail(env, ticket, purpose) {
  if (typeof ticket !== 'string' || !/^[0-9a-f]{64}$/.test(ticket)) return null;
  const tokenHash = await sha256(ticket);
  const row = await env.DB
    .prepare('SELECT email FROM tickets WHERE token_hash = ? AND purpose = ? AND expires_at > ?')
    .bind(tokenHash, purpose, now())
    .first();
  return row ? row.email : null;
}

async function dropTicket(env, ticket) {
  const tokenHash = await sha256(ticket);
  await env.DB.prepare('DELETE FROM tickets WHERE token_hash = ?').bind(tokenHash).run();
}

// ---------- routes: one-time code ----------

async function requestOtp(request, env) {
  const body = await readBody(request);
  const email = cleanEmail(body && body.email);
  if (!email) return json({ error: 'Enter a valid email address.' }, 400);
  const purpose = body.purpose === 'reset' ? 'reset' : 'signup';

  const user = await env.DB
    .prepare('SELECT id, password_hash FROM users WHERE email = ?')
    .bind(email)
    .first();

  if (purpose === 'signup' && user && user.password_hash) {
    return json({ error: 'This email already has an account. Log in instead.' }, 409);
  }
  if (purpose === 'reset' && !(user && user.password_hash)) {
    // Do not reveal whether the account exists. Pretend it worked, send nothing.
    return json({ ok: true, resendIn: RESEND_GAP, expiresIn: OTP_TTL });
  }

  const t = now();
  await env.DB.prepare('DELETE FROM otps WHERE created_at < ?').bind(t - 86400).run();
  await env.DB.prepare('DELETE FROM tickets WHERE expires_at < ?').bind(t).run();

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
  const hash = await sha256(`${env.OTP_SECRET}:${purpose}:${email}:${code}`);
  const ins = await env.DB
    .prepare('INSERT INTO otps (email, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .bind(email, hash, t + OTP_TTL, t)
    .run();
  const otpId = ins.meta.last_row_id;

  const sent = await sendOtpEmail(env, email, code, purpose);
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
  const purpose = body && body.purpose === 'reset' ? 'reset' : 'signup';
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

  const hash = await sha256(`${env.OTP_SECRET}:${purpose}:${email}:${code}`);
  if (!timingSafeEqual(hash, row.code_hash)) return json({ error: 'Wrong code.' }, 400);

  await env.DB.prepare('DELETE FROM otps WHERE email = ?').bind(email).run();

  // The ticket proves this email was verified. It is needed for the next step.
  const ticket = randomHex(32);
  const ticketHash = await sha256(ticket);
  await env.DB
    .prepare('INSERT INTO tickets (token_hash, email, purpose, expires_at, created_at) VALUES (?, ?, ?, ?, ?)')
    .bind(ticketHash, email, purpose, t + TICKET_TTL, t)
    .run();

  return json({ ok: true, ticket });
}

// ---------- routes: account ----------

async function suggestUsernames(env, base) {
  const stem = base.slice(0, 20);
  const digits = (n) => String(Math.floor(Math.random() * 10 ** n)).padStart(n, '0');
  const pool = new Set();
  for (let i = 0; i < 9; i++) {
    pool.add([`${stem}_${digits(2)}`, `${stem}${digits(3)}`, `${stem}_${digits(3)}`][i % 3]);
  }
  const list = [...pool].filter((c) => USERNAME_RE.test(c) && !RESERVED.has(c));
  if (!list.length) return [];
  const marks = list.map(() => '?').join(',');
  const rows = await env.DB.prepare(`SELECT username FROM users WHERE username IN (${marks})`).bind(...list).all();
  const used = new Set(((rows && rows.results) || []).map((r) => r.username));
  return list.filter((c) => !used.has(c)).slice(0, 3);
}

async function usernameCheck(url, env) {
  const res = checkUsername(url.searchParams.get('u') || '');
  if (!res.ok) return json({ available: false, error: res.error });
  const row = await env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(res.username).first();
  if (row) {
    const suggestions = await suggestUsernames(env, res.username);
    return json({ available: false, error: 'That username is taken.', suggestions });
  }
  return json({ available: true });
}

async function signup(request, env) {
  const body = await readBody(request);
  if (!body) return json({ error: 'Bad request.' }, 400);

  const name = cleanName(body.name);
  if (!name) return json({ error: 'Enter your name (up to 50 characters).' }, 400);
  const u = checkUsername(body.username);
  if (!u.ok) return json({ error: u.error }, 400);
  const pwError = checkPassword(body.password);
  if (pwError) return json({ error: pwError }, 400);
  // Birthday is only used to check the minimum age. It is not stored.
  const ageError = checkBirthdate(body.birthdate);
  if (ageError) return json({ error: ageError }, 400);

  const email = await ticketEmail(env, body.ticket, 'signup');
  if (!email) return json({ error: 'Your email check expired. Start again.' }, 400);

  const existing = await env.DB
    .prepare('SELECT id, password_hash FROM users WHERE email = ?')
    .bind(email)
    .first();
  if (existing && existing.password_hash) {
    return json({ error: 'This email already has an account. Log in instead.' }, 409);
  }

  const taken = await env.DB
    .prepare('SELECT id FROM users WHERE username = ? AND email <> ?')
    .bind(u.username, email)
    .first();
  if (taken) return json({ error: 'That username is taken.' }, 409);

  const passwordHash = await hashPassword(body.password);
  const t = now();

  try {
    if (existing) {
      await env.DB
        .prepare('UPDATE users SET name = ?, username = ?, password_hash = ? WHERE id = ?')
        .bind(name, u.username, passwordHash, existing.id)
        .run();
    } else {
      await env.DB
        .prepare('INSERT INTO users (email, name, username, password_hash, created_at) VALUES (?, ?, ?, ?, ?)')
        .bind(email, name, u.username, passwordHash, t)
        .run();
    }
  } catch (err) {
    if (String(err && err.message).includes('UNIQUE')) {
      return json({ error: 'That username is taken.' }, 409);
    }
    throw err;
  }

  const user = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
  await dropTicket(env, body.ticket);
  const headers = await startSession(env, user.id);
  return json({ ok: true }, 200, headers);
}

async function login(request, env) {
  const body = await readBody(request);
  const identifier =
    body && typeof body.identifier === 'string' ? body.identifier.trim().toLowerCase().replace(/^@/, '') : '';
  const password = body && typeof body.password === 'string' ? body.password : '';
  if (!identifier || !password || identifier.length > 254 || password.length > 128) {
    return json({ error: 'Enter your email or username and your password.' }, 400);
  }

  const t = now();
  await env.DB.prepare('DELETE FROM login_fails WHERE created_at < ?').bind(t - 3600).run();

  const fails = await env.DB
    .prepare('SELECT COUNT(*) AS n FROM login_fails WHERE identifier = ? AND created_at > ?')
    .bind(identifier, t - LOGIN_FAIL_WINDOW)
    .first();
  if (fails && fails.n >= LOGIN_FAIL_LIMIT) {
    return json({ error: 'Too many tries. Wait a few minutes, or reset your password.' }, 429);
  }

  const user = identifier.includes('@')
    ? await env.DB.prepare('SELECT id, password_hash, username FROM users WHERE email = ?').bind(identifier).first()
    : await env.DB.prepare('SELECT id, password_hash, username FROM users WHERE username = ?').bind(identifier).first();

  let ok = false;
  if (user && user.password_hash && user.username) {
    ok = await verifyPassword(password, user.password_hash);
  } else {
    // Same amount of work whether or not the account exists.
    await pbkdf2(password, new Uint8Array(16), PBKDF2_ITER);
  }

  if (!ok) {
    await env.DB.prepare('INSERT INTO login_fails (identifier, created_at) VALUES (?, ?)').bind(identifier, t).run();
    return json({ error: 'Wrong username or password.' }, 401);
  }

  await env.DB.prepare('DELETE FROM login_fails WHERE identifier = ?').bind(identifier).run();
  const headers = await startSession(env, user.id, body.remember !== false);
  return json({ ok: true }, 200, headers);
}

async function resetPassword(request, env) {
  const body = await readBody(request);
  if (!body) return json({ error: 'Bad request.' }, 400);

  const pwError = checkPassword(body.password);
  if (pwError) return json({ error: pwError }, 400);

  const email = await ticketEmail(env, body.ticket, 'reset');
  if (!email) return json({ error: 'Your email check expired. Start again.' }, 400);

  const user = await env.DB
    .prepare('SELECT id, username FROM users WHERE email = ?')
    .bind(email)
    .first();
  if (!user || !user.username) return json({ error: 'No account found for this email.' }, 400);

  const passwordHash = await hashPassword(body.password);
  await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(passwordHash, user.id).run();
  // Sign out every other device.
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id).run();
  await dropTicket(env, body.ticket);

  const headers = await startSession(env, user.id);
  return json({ ok: true }, 200, headers);
}

async function updateProfile(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Not signed in.' }, 401);

  const body = await readBody(request);
  if (!body) return json({ error: 'Bad request.' }, 400);

  const name = cleanName(body.name);
  if (!name) return json({ error: 'Enter your name (up to 50 characters).' }, 400);
  const bio = cleanBio(body.bio);
  if (bio === null) return json({ error: 'Bio can be up to 150 characters.' }, 400);
  const website = cleanWebsite(body.website);
  if (website === null) return json({ error: 'Enter a valid website link.' }, 400);

  let username = user.username;
  let changedAt = user.username_changed_at || null;
  if (typeof body.username === 'string' && body.username.trim() !== '') {
    const u = checkUsername(body.username);
    if (!u.ok) return json({ error: u.error }, 400);
    if (u.username !== user.username) {
      const t = now();
      if (changedAt && t - changedAt < USERNAME_CHANGE_DAYS * 86400) {
        const days = Math.ceil((USERNAME_CHANGE_DAYS * 86400 - (t - changedAt)) / 86400);
        return json({ error: `You can change your username again in ${days} day${days === 1 ? '' : 's'}.` }, 429);
      }
      const taken = await env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(u.username).first();
      if (taken) return json({ error: 'That username is taken.' }, 409);
      username = u.username;
      changedAt = t;
    }
  }

  try {
    await env.DB
      .prepare('UPDATE users SET name = ?, bio = ?, website = ?, username = ?, username_changed_at = ? WHERE id = ?')
      .bind(name, bio, website, username, changedAt, user.id)
      .run();
  } catch (err) {
    if (String(err && err.message).includes('UNIQUE')) return json({ error: 'That username is taken.' }, 409);
    throw err;
  }
  return json({
    ok: true,
    user: { id: user.id, email: user.email, name, username, bio, website, hasAvatar: Boolean(user.has_avatar) },
  });
}

async function changePassword(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Not signed in.' }, 401);

  const body = await readBody(request);
  const current = body && typeof body.current === 'string' ? body.current : '';
  if (!current || current.length > 128) return json({ error: 'Enter your current password.' }, 400);
  const pwError = checkPassword(body.next);
  if (pwError) return json({ error: pwError }, 400);

  const t = now();
  const key = `cp:${user.id}`;
  const fails = await env.DB
    .prepare('SELECT COUNT(*) AS n FROM login_fails WHERE identifier = ? AND created_at > ?')
    .bind(key, t - LOGIN_FAIL_WINDOW)
    .first();
  if (fails && fails.n >= 5) return json({ error: 'Too many tries. Wait a few minutes.' }, 429);

  const row = await env.DB.prepare('SELECT password_hash FROM users WHERE id = ?').bind(user.id).first();
  const good = row && (await verifyPassword(current, row.password_hash));
  if (!good) {
    await env.DB.prepare('INSERT INTO login_fails (identifier, created_at) VALUES (?, ?)').bind(key, t).run();
    return json({ error: 'Current password is wrong.' }, 401);
  }

  const passwordHash = await hashPassword(body.next);
  await env.DB.prepare('UPDATE users SET password_hash = ? WHERE id = ?').bind(passwordHash, user.id).run();
  // Keep this device logged in, sign out every other device.
  const mine = await sha256(getCookie(request, COOKIE));
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?').bind(user.id, mine).run();
  await env.DB.prepare('DELETE FROM login_fails WHERE identifier = ?').bind(key).run();
  return json({ ok: true });
}

async function logoutAll(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Not signed in.' }, 401);
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id).run();
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
}

// ---------- profile photo ----------

async function setAvatar(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Not signed in.' }, 401);
  const body = await readBody(request);
  const m = body && typeof body.image === 'string' ? /^data:image\/jpeg;base64,([A-Za-z0-9+/=]+)$/.exec(body.image) : null;
  if (!m || m[1].length > MAX_AVATAR_B64) {
    return json({ error: 'Use a JPEG photo under 150 KB.' }, 400);
  }
  let head = '';
  try {
    head = atob(m[1].slice(0, 8));
  } catch {
    return json({ error: 'That photo could not be read.' }, 400);
  }
  if (head.charCodeAt(0) !== 0xff || head.charCodeAt(1) !== 0xd8 || head.charCodeAt(2) !== 0xff) {
    return json({ error: 'That photo could not be read.' }, 400);
  }
  await env.DB.prepare('UPDATE users SET avatar = ? WHERE id = ?').bind(m[1], user.id).run();
  return json({ ok: true });
}

async function removeAvatar(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Not signed in.' }, 401);
  await env.DB.prepare('UPDATE users SET avatar = NULL WHERE id = ?').bind(user.id).run();
  return json({ ok: true });
}

async function getAvatar(request, env, username) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const row = await env.DB.prepare('SELECT avatar FROM users WHERE username = ?').bind(username).first();
  if (!row || !row.avatar) return new Response('Not found', { status: 404 });
  const bin = atob(row.avatar);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new Response(bytes, {
    headers: { 'content-type': 'image/jpeg', 'cache-control': 'private, max-age=60' },
  });
}

// ---------- people: profile, follow, search ----------

async function countsFor(env, userId) {
  const a = await env.DB.prepare('SELECT COUNT(*) AS n FROM follows WHERE followee_id = ?').bind(userId).first();
  const b = await env.DB.prepare('SELECT COUNT(*) AS n FROM follows WHERE follower_id = ?').bind(userId).first();
  return { followers: a ? a.n : 0, following: b ? b.n : 0 };
}

async function getProfile(request, env, username) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const row = await env.DB
    .prepare('SELECT id, username, name, bio, website, (avatar IS NOT NULL) AS has_avatar FROM users WHERE username = ?')
    .bind(username)
    .first();
  if (!row) return json({ error: 'Account not found.' }, 404);
  const counts = await countsFor(env, row.id);
  const rel = await env.DB
    .prepare('SELECT 1 AS yes FROM follows WHERE follower_id = ? AND followee_id = ?')
    .bind(viewer.id, row.id)
    .first();
  return json({
    user: {
      username: row.username,
      name: row.name,
      bio: row.bio || '',
      website: row.website || '',
      hasAvatar: Boolean(row.has_avatar),
      posts: 0,
      followers: counts.followers,
      following: counts.following,
      isMe: row.id === viewer.id,
      isFollowing: Boolean(rel),
    },
  });
}

function shapePerson(row, viewerId) {
  return {
    username: row.username,
    name: row.name,
    hasAvatar: Boolean(row.has_avatar),
    isFollowing: Boolean(row.is_following),
    isMe: row.id === viewerId,
  };
}

async function listFollows(request, env, username, kind) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const target = await env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(username).first();
  if (!target) return json({ error: 'Account not found.' }, 404);

  const joinOn = kind === 'followers' ? 'f.follower_id' : 'f.followee_id';
  const whereOn = kind === 'followers' ? 'f.followee_id' : 'f.follower_id';
  const rows = await env.DB
    .prepare(
      'SELECT u.id AS id, u.username AS username, u.name AS name, (u.avatar IS NOT NULL) AS has_avatar, ' +
        'EXISTS(SELECT 1 FROM follows x WHERE x.follower_id = ? AND x.followee_id = u.id) AS is_following ' +
        `FROM follows f JOIN users u ON u.id = ${joinOn} WHERE ${whereOn} = ? ORDER BY f.created_at DESC, u.id DESC LIMIT 100`
    )
    .bind(viewer.id, target.id)
    .all();
  return json({ users: ((rows && rows.results) || []).map((r) => shapePerson(r, viewer.id)) });
}

async function setFollow(request, env, on) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const body = await readBody(request);
  const u = checkUsername(body && body.username);
  if (!u.ok) return json({ error: 'Account not found.' }, 404);
  const target = await env.DB.prepare('SELECT id FROM users WHERE username = ?').bind(u.username).first();
  if (!target) return json({ error: 'Account not found.' }, 404);
  if (target.id === viewer.id) return json({ error: 'You cannot follow yourself.' }, 400);

  if (on) {
    await env.DB
      .prepare('INSERT OR IGNORE INTO follows (follower_id, followee_id, created_at) VALUES (?, ?, ?)')
      .bind(viewer.id, target.id, now())
      .run();
  } else {
    await env.DB.prepare('DELETE FROM follows WHERE follower_id = ? AND followee_id = ?').bind(viewer.id, target.id).run();
  }
  const counts = await countsFor(env, target.id);
  return json({ ok: true, isFollowing: on, followers: counts.followers });
}

async function searchPeople(url, request, env) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const q = (url.searchParams.get('q') || '').trim().replace(/^@/, '').toLowerCase().slice(0, 30);
  if (!q) return json({ users: [] });
  const esc = q.replace(/[\\%_]/g, '\\$&');
  const rows = await env.DB
    .prepare(
      'SELECT id, username, name, (avatar IS NOT NULL) AS has_avatar, ' +
        'EXISTS(SELECT 1 FROM follows x WHERE x.follower_id = ? AND x.followee_id = users.id) AS is_following ' +
        "FROM users WHERE username IS NOT NULL AND (username LIKE ? ESCAPE '\\' OR LOWER(name) LIKE ? ESCAPE '\\') " +
        'ORDER BY (username = ?) DESC, username LIMIT 20'
    )
    .bind(viewer.id, `${esc}%`, `%${esc}%`, q)
    .all();
  return json({ users: ((rows && rows.results) || []).map((r) => shapePerson(r, viewer.id)) });
}

async function deleteAccount(request, env) {
  const user = await currentUser(request, env);
  if (!user) return json({ error: 'Not signed in.' }, 401);
  const body = await readBody(request);
  const password = body && typeof body.password === 'string' ? body.password : '';
  if (!password || password.length > 128) return json({ error: 'Enter your password.' }, 400);

  const t = now();
  const key = `del:${user.id}`;
  const fails = await env.DB
    .prepare('SELECT COUNT(*) AS n FROM login_fails WHERE identifier = ? AND created_at > ?')
    .bind(key, t - LOGIN_FAIL_WINDOW)
    .first();
  if (fails && fails.n >= 5) return json({ error: 'Too many tries. Wait a few minutes.' }, 429);

  const row = await env.DB.prepare('SELECT password_hash FROM users WHERE id = ?').bind(user.id).first();
  const good = row && (await verifyPassword(password, row.password_hash));
  if (!good) {
    await env.DB.prepare('INSERT INTO login_fails (identifier, created_at) VALUES (?, ?)').bind(key, t).run();
    return json({ error: 'Wrong password.' }, 401);
  }

  await env.DB.prepare('DELETE FROM follows WHERE follower_id = ? OR followee_id = ?').bind(user.id, user.id).run();
  await env.DB
    .prepare('DELETE FROM messages WHERE chat_id IN (SELECT id FROM chats WHERE user_a = ?1 OR user_b = ?1)')
    .bind(user.id)
    .run();
  await env.DB.prepare('DELETE FROM chats WHERE user_a = ?1 OR user_b = ?1').bind(user.id).run();
  await env.DB.prepare('DELETE FROM sessions WHERE user_id = ?').bind(user.id).run();
  await env.DB.prepare('DELETE FROM otps WHERE email = ?').bind(user.email).run();
  await env.DB.prepare('DELETE FROM tickets WHERE email = ?').bind(user.email).run();
  await env.DB.prepare('DELETE FROM login_fails WHERE identifier = ?').bind(key).run();
  await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(user.id).run();
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
}

// ---------- chat ----------

function cleanMessage(value) {
  if (typeof value !== 'string') return null;
  const text = value
    .replace(/\r\n?/g, '\n')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g, '')
    .trim();
  if (!text || text.length > MSG_MAX) return null;
  return text;
}

// Tell a user's open browser tabs about something. Best effort: chat still works without it.
async function push(env, ctx, userId, event) {
  if (!env.HUB) return;
  const job = (async () => {
    try {
      const stub = env.HUB.get(env.HUB.idFromName(String(userId)));
      await stub.fetch('https://hub/push', { method: 'POST', body: JSON.stringify(event) });
    } catch (err) {
      console.error('push failed', err && err.message);
    }
  })();
  if (ctx && typeof ctx.waitUntil === 'function') ctx.waitUntil(job);
  else await job;
}

async function getChat(env, chatId, userId) {
  const c = await env.DB.prepare('SELECT * FROM chats WHERE id = ?').bind(chatId).first();
  if (!c || (c.user_a !== userId && c.user_b !== userId)) return null;
  return c;
}

const peerOf = (c, uid) => (c.user_a === uid ? c.user_b : c.user_a);
const readOf = (c, uid) => (c.user_a === uid ? c.a_read : c.b_read);
const readCol = (c, uid) => (c.user_a === uid ? 'a_read' : 'b_read');

function shapeMessage(row, chatId) {
  return { id: row.id, chatId, senderId: row.sender_id, body: row.body, createdAt: row.created_at };
}

async function peerInfo(env, userId) {
  const u = await env.DB
    .prepare('SELECT username, name, (avatar IS NOT NULL) AS has_avatar FROM users WHERE id = ?')
    .bind(userId)
    .first();
  if (!u) return { username: 'deleted', name: 'Deleted account', hasAvatar: false };
  return { username: u.username, name: u.name, hasAvatar: Boolean(u.has_avatar) };
}

async function openChat(request, env) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const body = await readBody(request);
  const u = checkUsername(body && body.username);
  if (!u.ok) return json({ error: 'Account not found.' }, 404);
  const target = await env.DB
    .prepare('SELECT id, username, name, (avatar IS NOT NULL) AS has_avatar FROM users WHERE username = ?')
    .bind(u.username)
    .first();
  if (!target) return json({ error: 'Account not found.' }, 404);
  if (target.id === viewer.id) return json({ error: 'You cannot message yourself.' }, 400);

  const a = Math.min(viewer.id, target.id);
  const b = Math.max(viewer.id, target.id);
  await env.DB
    .prepare('INSERT OR IGNORE INTO chats (user_a, user_b, created_at) VALUES (?, ?, ?)')
    .bind(a, b, now())
    .run();
  const chat = await env.DB.prepare('SELECT id FROM chats WHERE user_a = ? AND user_b = ?').bind(a, b).first();
  return json({
    chatId: chat.id,
    user: { username: target.username, name: target.name, hasAvatar: Boolean(target.has_avatar) },
  });
}

async function listChats(request, env) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const rows = await env.DB
    .prepare(
      'SELECT c.id AS id, c.last_message_at AS last_at, u.username AS username, u.name AS name, ' +
        '(u.avatar IS NOT NULL) AS has_avatar, m.body AS last_body, m.sender_id AS last_sender, ' +
        '(SELECT COUNT(*) FROM messages mm WHERE mm.chat_id = c.id AND mm.sender_id <> ?1 ' +
        'AND mm.id > (CASE WHEN c.user_a = ?1 THEN c.a_read ELSE c.b_read END)) AS unread ' +
        'FROM chats c ' +
        'JOIN users u ON u.id = (CASE WHEN c.user_a = ?1 THEN c.user_b ELSE c.user_a END) ' +
        'LEFT JOIN messages m ON m.id = c.last_message_id ' +
        'WHERE (c.user_a = ?1 OR c.user_b = ?1) AND c.last_message_id > 0 ' +
        'ORDER BY c.last_message_at DESC, c.id DESC LIMIT 100'
    )
    .bind(viewer.id)
    .all();
  const chats = ((rows && rows.results) || []).map((r) => ({
    id: r.id,
    user: { username: r.username, name: r.name, hasAvatar: Boolean(r.has_avatar) },
    lastMessage: { body: r.last_body || '', mine: r.last_sender === viewer.id, createdAt: r.last_at },
    unread: r.unread,
  }));
  return json({ chats });
}

async function unreadCount(request, env) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const row = await env.DB
    .prepare(
      'SELECT COUNT(*) AS n FROM messages m JOIN chats c ON c.id = m.chat_id ' +
        'WHERE m.sender_id <> ?1 AND ((c.user_a = ?1 AND m.id > c.a_read) OR (c.user_b = ?1 AND m.id > c.b_read))'
    )
    .bind(viewer.id)
    .first();
  return json({ count: row ? row.n : 0 });
}

async function getMessages(request, env, url, chatId) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const chat = await getChat(env, chatId, viewer.id);
  if (!chat) return json({ error: 'Chat not found.' }, 404);

  const after = parseInt(url.searchParams.get('after') || '0', 10) || 0;
  const before = parseInt(url.searchParams.get('before') || '0', 10) || 0;
  let rows;
  let hasMore = false;
  if (after > 0) {
    const res = await env.DB
      .prepare('SELECT id, sender_id, body, created_at FROM messages WHERE chat_id = ? AND id > ? ORDER BY id ASC LIMIT 100')
      .bind(chatId, after)
      .all();
    rows = (res && res.results) || [];
  } else {
    const res = before > 0
      ? await env.DB
          .prepare('SELECT id, sender_id, body, created_at FROM messages WHERE chat_id = ? AND id < ? ORDER BY id DESC LIMIT 51')
          .bind(chatId, before)
          .all()
      : await env.DB
          .prepare('SELECT id, sender_id, body, created_at FROM messages WHERE chat_id = ? ORDER BY id DESC LIMIT 51')
          .bind(chatId)
          .all();
    rows = (res && res.results) || [];
    hasMore = rows.length > 50;
    rows = rows.slice(0, 50).reverse();
  }

  const peerId = peerOf(chat, viewer.id);
  return json({
    chat: { id: chat.id, user: await peerInfo(env, peerId) },
    messages: rows.map((r) => shapeMessage(r, chatId)),
    hasMore,
    peerRead: readOf(chat, peerId),
  });
}

async function sendMessage(request, env, ctx, chatId) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const chat = await getChat(env, chatId, viewer.id);
  if (!chat) return json({ error: 'Chat not found.' }, 404);

  const body = await readBody(request);
  const text = cleanMessage(body && body.body);
  if (!text) return json({ error: `Write a message (up to ${MSG_MAX} characters).` }, 400);

  const t = now();
  const recent = await env.DB
    .prepare('SELECT COUNT(*) AS n FROM messages WHERE sender_id = ? AND created_at > ?')
    .bind(viewer.id, t - 60)
    .first();
  if (recent && recent.n >= MSG_PER_MIN) {
    return json({ error: 'You are sending messages too fast. Wait a moment.' }, 429);
  }

  const ins = await env.DB
    .prepare('INSERT INTO messages (chat_id, sender_id, body, created_at) VALUES (?, ?, ?, ?)')
    .bind(chatId, viewer.id, text, t)
    .run();
  const id = ins.meta.last_row_id;
  const col = readCol(chat, viewer.id);
  await env.DB
    .prepare(
      `UPDATE chats SET last_message_id = MAX(last_message_id, ?), last_message_at = MAX(last_message_at, ?), ${col} = MAX(${col}, ?) WHERE id = ?`
    )
    .bind(id, t, id, chatId)
    .run();

  const message = { id, chatId, senderId: viewer.id, body: text, createdAt: t };
  const event = {
    type: 'message',
    chatId,
    message,
    from: { username: viewer.username, name: viewer.name, hasAvatar: Boolean(viewer.has_avatar) },
  };
  await push(env, ctx, peerOf(chat, viewer.id), event);
  await push(env, ctx, viewer.id, event);
  return json({ message });
}

async function markRead(request, env, ctx, chatId) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const chat = await getChat(env, chatId, viewer.id);
  if (!chat) return json({ error: 'Chat not found.' }, 404);

  const col = readCol(chat, viewer.id);
  const before = readOf(chat, viewer.id);
  await env.DB
    .prepare(`UPDATE chats SET ${col} = MAX(${col}, last_message_id) WHERE id = ?`)
    .bind(chatId)
    .run();
  const upTo = Math.max(before, chat.last_message_id);
  if (upTo > before) {
    await push(env, ctx, peerOf(chat, viewer.id), { type: 'read', chatId, upTo });
  }
  return json({ ok: true, upTo });
}

async function sendTyping(request, env, ctx, chatId) {
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const chat = await getChat(env, chatId, viewer.id);
  if (!chat) return json({ error: 'Chat not found.' }, 404);
  await push(env, ctx, peerOf(chat, viewer.id), { type: 'typing', chatId, username: viewer.username });
  return json({ ok: true });
}

async function openSocket(request, env) {
  if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
    return json({ error: 'Expected a WebSocket connection.' }, 426);
  }
  const viewer = await currentUser(request, env);
  if (!viewer) return json({ error: 'Not signed in.' }, 401);
  const origin = request.headers.get('Origin');
  if (origin && new URL(origin).host !== new URL(request.url).host) {
    return json({ error: 'Bad origin.' }, 403);
  }
  if (!env.HUB) return json({ error: 'Realtime is not set up.' }, 503);
  const stub = env.HUB.get(env.HUB.idFromName(String(viewer.id)));
  return stub.fetch(request);
}

// One of these exists per user. It holds that user's open WebSockets (phone, laptop...).
export class ChatHub {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === '/push') {
      const text = await request.text();
      for (const ws of this.ctx.getWebSockets()) {
        try {
          ws.send(text);
        } catch {
          /* socket already gone */
        }
      }
      return new Response('ok');
    }
    if ((request.headers.get('Upgrade') || '').toLowerCase() === 'websocket') {
      const sockets = this.ctx.getWebSockets();
      if (sockets.length >= 10) {
        try {
          sockets[0].close(1000, 'Too many connections');
        } catch {
          /* ignore */
        }
      }
      const pair = new WebSocketPair();
      const [client, server] = Object.values(pair);
      this.ctx.acceptWebSocket(server);
      return new Response(null, { status: 101, webSocket: client });
    }
    return new Response('Not found', { status: 404 });
  }

  webSocketMessage(ws, message) {
    if (message === 'ping') {
      try {
        ws.send('pong');
      } catch {
        /* ignore */
      }
    }
  }

  webSocketClose(ws) {
    try {
      ws.close();
    } catch {
      /* ignore */
    }
  }

  webSocketError(ws) {
    try {
      ws.close(1011, 'error');
    } catch {
      /* ignore */
    }
  }
}

async function logout(request, env) {
  const token = getCookie(request, COOKIE);
  if (token && /^[0-9a-f]{64}$/.test(token)) {
    const tokenHash = await sha256(token);
    await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
  }
  return json({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
}

// ---------- entry ----------

export default {
  async fetch(request, env, ctx) {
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
      if (route === 'POST /api/auth/signup') return await signup(request, env);
      if (route === 'POST /api/auth/login') return await login(request, env);
      if (route === 'POST /api/auth/reset-password') return await resetPassword(request, env);
      if (route === 'GET /api/username/check') return await usernameCheck(url, env);
      if (route === 'POST /api/profile') return await updateProfile(request, env);
      if (route === 'POST /api/auth/change-password') return await changePassword(request, env);
      if (route === 'POST /api/logout-all') return await logoutAll(request, env);
      if (route === 'POST /api/logout') return await logout(request, env);
      if (route === 'GET /api/ws') return await openSocket(request, env);
      if (route === 'POST /api/chats/open') return await openChat(request, env);
      if (route === 'GET /api/chats') return await listChats(request, env);
      if (route === 'GET /api/unread') return await unreadCount(request, env);
      if (route === 'POST /api/avatar') return await setAvatar(request, env);
      if (route === 'POST /api/avatar/remove') return await removeAvatar(request, env);
      if (route === 'POST /api/follow') return await setFollow(request, env, true);
      if (route === 'POST /api/unfollow') return await setFollow(request, env, false);
      if (route === 'GET /api/search') return await searchPeople(url, request, env);
      if (route === 'POST /api/account/delete') return await deleteAccount(request, env);
      if (route === 'GET /api/me') {
        const user = await currentUser(request, env);
        if (!user) return json({ error: 'Not signed in.' }, 401);
        const counts = await countsFor(env, user.id);
        return json({ user: { ...shapeUser(user), posts: 0, ...counts } });
      }

      let m;
      if ((m = /^\/api\/chats\/(\d{1,12})\/(messages|read|typing)$/.exec(path))) {
        const chatId = parseInt(m[1], 10);
        if (m[2] === 'messages' && request.method === 'GET') return await getMessages(request, env, url, chatId);
        if (m[2] === 'messages' && request.method === 'POST') return await sendMessage(request, env, ctx, chatId);
        if (m[2] === 'read' && request.method === 'POST') return await markRead(request, env, ctx, chatId);
        if (m[2] === 'typing' && request.method === 'POST') return await sendTyping(request, env, ctx, chatId);
      }
      if (request.method === 'GET' && (m = /^\/api\/avatar\/([a-z][a-z0-9_]{2,23})$/.exec(path))) {
        return await getAvatar(request, env, m[1]);
      }
      if (request.method === 'GET' && (m = /^\/api\/users\/([a-z][a-z0-9_]{2,23})$/.exec(path))) {
        return await getProfile(request, env, m[1]);
      }
      if (request.method === 'GET' && (m = /^\/api\/users\/([a-z][a-z0-9_]{2,23})\/(followers|following)$/.exec(path))) {
        return await listFollows(request, env, m[1], m[2]);
      }
      return json({ error: 'Not found.' }, 404);
    } catch (err) {
      console.error('zeviora error', err && err.message);
      return json({ error: 'Something went wrong.' }, 500);
    }
  },
};
