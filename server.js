require('dotenv').config();
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const express = require('express');
const nodemailer = require('nodemailer');
const twilio = require('twilio');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const DEV_MODE = process.env.DEV_MODE === 'true';
const DATA_FILE = path.join(__dirname, 'users.json');
const OTP_TTL_MS = 5 * 60 * 1000;
const RATE_LIMIT_MS = 30 * 1000;

app.use(express.json({ limit: '1mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function loadUsers() {
  try {
    if (!fs.existsSync(DATA_FILE)) return {};
    return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  } catch {
    return {};
  }
}

function saveUsers(users) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(users, null, 2), 'utf8');
}

const otpStore = new Map();
const sessions = new Map();

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  const [salt, keyHex] = String(stored || '').split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  return derived.length === keyBuf.length && crypto.timingSafeEqual(derived, keyBuf);
}

function hashOtp(code) {
  return crypto.createHash('sha256').update(String(code)).digest('hex');
}

function parseCookies(req) {
  const raw = req.headers.cookie || '';
  const out = {};
  raw.split(';').forEach(pair => {
    const idx = pair.indexOf('=');
    if (idx > 0) {
      out[pair.slice(0, idx).trim()] = decodeURIComponent(pair.slice(idx + 1).trim());
    }
  });
  return out;
}

function setSessionCookie(res, token) {
  res.setHeader(
    'Set-Cookie',
    `gbrowser_session=${encodeURIComponent(token)}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${7 * 24 * 60 * 60}`
  );
}

function clearSessionCookie(res) {
  res.setHeader(
    'Set-Cookie',
    'gbrowser_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0'
  );
}

function getAuthenticatedUser(req) {
  const token = parseCookies(req).gbrowser_session;
  if (!token || !sessions.has(token)) return null;
  const sess = sessions.get(token);
  const users = loadUsers();
  return users[sess.contact] || null;
}

function sanitizeUser(user) {
  if (!user) return null;
  return {
    name: user.name,
    email: user.contact,
    method: user.method,
    initial: user.initial,
    verified: true
  };
}

async function sendEmailOtp(to, code) {
  if (process.env.RESEND_API_KEY) {
    const resp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        from: process.env.RESEND_FROM || 'Google Browser <onboarding@resend.dev>',
        to: [to],
        subject: 'رمز التحقق للدخول إلى متصفح قوقل',
        html: `<div dir="rtl" style="font-family:Arial,sans-serif;padding:20px;border:1px solid #dadce0;border-radius:12px;">
          <h2 style="color:#1a73e8;margin-top:0;">رمز التحقق من الحساب</h2>
          <p>استخدم الرمز التالي لتأكيد دخولك إلى متصفح قوقل:</p>
          <div style="font-size:28px;font-weight:bold;letter-spacing:8px;background:#f1f3f4;padding:12px;text-align:center;border-radius:8px;margin:16px 0;">${code}</div>
          <p style="color:#5f6368;font-size:12px;">صالح لمدة 5 دقائق. إذا لم تطلب هذا الرمز، يمكنك تجاهل الرسالة.</p>
        </div>`
      })
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) {
      throw new Error(data.message || 'فشل إرسال البريد عبر Resend');
    }
    return { delivered: true, mode: 'resend' };
  }

  if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
    const transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT) || 465,
      secure: process.env.SMTP_SECURE !== 'false',
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
      }
    });
    await transporter.sendMail({
      from: process.env.SMTP_FROM || process.env.SMTP_USER,
      to,
      subject: 'رمز التحقق للدخول إلى متصفح قوقل',
      text: `رمز التحقق الخاص بك هو: ${code}\nصالح لمدة 5 دقائق فقط.`
    });
    return { delivered: true, mode: 'smtp' };
  }

  if (DEV_MODE) {
    console.log(`[DEV EMAIL OTP] إلى ${to} — الرمز: ${code}`);
    return { delivered: true, mode: 'dev' };
  }
  throw new Error('أضف RESEND_API_KEY في متغيرات البيئة داخل Render');
}

async function sendSmsOtp(toPhone, code) {
  if (!process.env.TWILIO_ACCOUNT_SID || !process.env.TWILIO_AUTH_TOKEN || !process.env.TWILIO_PHONE_NUMBER) {
    if (DEV_MODE) {
      console.log(`[DEV SMS OTP] إلى ${toPhone} — الرمز: ${code}`);
      return { delivered: true, mode: 'dev' };
    }
    throw new Error('إعدادات Twilio غير مكتملة في متغيرات البيئة');
  }
  const client = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);
  await client.messages.create({
    body: `رمز التحقق الخاص بك في متصفح قوقل: ${code} (صالح لمدة 5 دقائق)`,
    from: process.env.TWILIO_PHONE_NUMBER,
    to: toPhone.replace(/\s+/g, '')
  });
  return { delivered: true, mode: 'twilio' };
}

app.post('/api/auth/request-otp', async (req, res) => {
  try {
    const { mode, method, contact, password, name } = req.body || {};
    const cleanContact = String(contact || '').trim();

    if (method === 'email') {
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(cleanContact)) {
        return res.status(400).json({ error: 'صيغة البريد الإلكتروني غير صحيحة.' });
      }
    } else if (method === 'phone') {
      const e164 = cleanContact.replace(/\s+/g, '');
      if (!/^\+[1-9]\d{7,14}$/.test(e164)) {
        return res.status(400).json({ error: 'رقم الهاتف يجب أن يكون بصيغة دولية صحيحة مثل +9665XXXXXXXX.' });
      }
    } else {
      return res.status(400).json({ error: 'طريقة تحقق غير صالحة.' });
    }

    if (!password || String(password).length < 6) {
      return res.status(400).json({ error: 'كلمة المرور يجب أن تكون 6 أحرف على الأقل.' });
    }

    const users = loadUsers();
    const existing = users[cleanContact];

    if (mode === 'login' && existing && !verifyPassword(password, existing.passwordHash)) {
      return res.status(401).json({ error: 'كلمة المرور غير صحيحة لهذا الحساب.' });
    }
    if (mode === 'signup' && !String(name || '').trim()) {
      return res.status(400).json({ error: 'يرجى إدخال الاسم الكامل لإنشاء الحساب.' });
    }

    const prev = otpStore.get(cleanContact);
    if (prev && Date.now() - prev.lastSentAt < RATE_LIMIT_MS) {
      const waitSec = Math.ceil((RATE_LIMIT_MS - (Date.now() - prev.lastSentAt)) / 1000);
      return res.status(429).json({ error: `يرجى الانتظار ${waitSec} ثانية قبل إعادة إرسال الرمز.` });
    }

    const code = String(crypto.randomInt(100000, 999999));
    const displayName =
      String(name || '').trim() ||
      (existing && existing.name) ||
      (method === 'email' ? cleanContact.split('@')[0] : 'مستخدم قوقل');

    const result = method === 'email'
      ? await sendEmailOtp(cleanContact, code)
      : await sendSmsOtp(cleanContact, code);

    otpStore.set(cleanContact, {
      otpHash: hashOtp(code),
      expiresAt: Date.now() + OTP_TTL_MS,
      lastSentAt: Date.now(),
      payload: {
        contact: cleanContact,
        method,
        name: displayName,
        passwordHash: existing ? existing.passwordHash : hashPassword(password)
      }
    });

    res.json({
      ok: true,
      mode: result.mode,
      message: result.mode === 'dev'
        ? 'تم توليد الرمز في وضع التطوير (راجع طرفية الخادم Console).'
        : 'تم إرسال رمز التحقق إلى بريدك الإلكتروني بنجاح.'
    });
  } catch (err) {
    console.error('OTP send error:', err);
    res.status(500).json({ error: err.message || 'تعذر إرسال رمز التحقق.' });
  }
});

app.post('/api/auth/verify-otp', (req, res) => {
  const { contact, code } = req.body || {};
  const cleanContact = String(contact || '').trim();
  const cleanCode = String(code || '').replace(/\D/g, '');

  const record = otpStore.get(cleanContact);
  if (!record) {
    return res.status(400).json({ error: 'لا يوجد رمز تحقق نشط لهذا الحساب. أعد طلب الرمز.' });
  }
  if (Date.now() > record.expiresAt) {
    otpStore.delete(cleanContact);
    return res.status(400).json({ error: 'انتهت صلاحية رمز التحقق. يرجى طلب رمز جديد.' });
  }
  if (hashOtp(cleanCode) !== record.otpHash) {
    return res.status(401).json({ error: 'رمز التحقق غير صحيح.' });
  }

  const users = loadUsers();
  const user = {
    contact: record.payload.contact,
    method: record.payload.method,
    name: record.payload.name,
    initial: record.payload.name.charAt(0).toUpperCase(),
    passwordHash: record.payload.passwordHash,
    verifiedAt: new Date().toISOString()
  };
  users[cleanContact] = user;
  saveUsers(users);
  otpStore.delete(cleanContact);

  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { contact: cleanContact, createdAt: Date.now() });
  setSessionCookie(res, token);

  res.json({ ok: true, user: sanitizeUser(user) });
});

app.get('/api/auth/me', (req, res) => {
  const user = getAuthenticatedUser(req);
  if (!user) return res.status(401).json({ error: 'غير مسجّل الدخول' });
  res.json({ user: sanitizeUser(user) });
});

app.post('/api/auth/logout', (req, res) => {
  const token = parseCookies(req).gbrowser_session;
  if (token) sessions.delete(token);
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`✅ خادم متصفح قوقل يعمل الآن على: http://localhost:${PORT}`);
});
