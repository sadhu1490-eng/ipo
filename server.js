// server.js
import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import crypto from 'crypto';
import path from 'path';
import { fileURLToPath } from 'url';
import pg from 'pg';

const { Pool } = pg;
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;

// ---------- Neon connection ----------
if (!process.env.DATABASE_URL) {
  console.error('FATAL: DATABASE_URL is not set. Add it in Render Environment Variables.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false } // Neon requires SSL
});

// ---------- Security ----------
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'", 'https://cdnjs.cloudflare.com', 'https://cdn.jsdelivr.net'],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:', 'blob:'],
        connectSrc: ["'self'", 'https://cdn.jsdelivr.net', 'https://cdnjs.cloudflare.com'],
        workerSrc: ["'self'", 'blob:', 'https://cdn.jsdelivr.net'],
        fontSrc: ["'self'", 'data:'],
        objectSrc: ["'none'"],
        baseUri: ["'self'"]
      }
    },
    crossOriginEmbedderPolicy: false
  })
);

app.use(express.json({ limit: '50mb' }));
app.use(express.static(__dirname));

// ---------- Helpers ----------
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, stored) {
  if (!stored || typeof stored !== 'string') return false;
  const [salt, hash] = stored.split(':');
  if (!salt || !hash) return false;
  const test = crypto.scryptSync(password, salt, 64).toString('hex');
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(test, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

const sessions = new Map();

function newToken() {
  return crypto.randomBytes(32).toString('hex');
}

function publicUser(u) {
  return { id: u.id, username: u.username, role: u.role, isFrozen: !!u.is_frozen };
}

// ---------- DB init ----------
async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS app_data (
      key TEXT PRIMARY KEY,
      value JSONB NOT NULL
    );
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGINT PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('ADMIN', 'TRANSACTION_USER')),
      is_frozen BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);

  const keys = ['records', 'smallProfits', 'internalRecords', 'lenders', 'borrowers', 'transactionLogs', 'deletedLogs'];
  for (const k of keys) {
    await pool.query(
      `INSERT INTO app_data (key, value) VALUES ($1, '[]'::jsonb) ON CONFLICT (key) DO NOTHING`,
      [k]
    );
  }

  const admin = await pool.query(`SELECT id FROM users WHERE username = 'admin'`);
  if (admin.rowCount === 0) {
    await pool.query(
      `INSERT INTO users (id, username, password_hash, role, is_frozen) VALUES ($1, $2, $3, $4, $5)`,
      [Date.now(), 'admin', hashPassword('admin123'), 'ADMIN', false]
    );
    console.log('Seeded admin / admin123 — change it in User Management.');
  }
}

async function loadAppData() {
  const keys = ['records', 'smallProfits', 'internalRecords', 'lenders', 'borrowers', 'transactionLogs', 'deletedLogs'];
  const result = {};
  const rows = await pool.query(`SELECT key, value FROM app_data WHERE key = ANY($1)`, [keys]);
  for (const k of keys) {
    const row = rows.rows.find(r => r.key === k);
    result[k] = row ? row.value : [];
  }
  return result;
}

async function saveAppData(data) {
  const keys = ['records', 'smallProfits', 'internalRecords', 'lenders', 'borrowers', 'transactionLogs', 'deletedLogs'];
  for (const k of keys) {
    if (Array.isArray(data[k])) {
      await pool.query(
        `UPDATE app_data SET value = $1::jsonb WHERE key = $2`,
        [JSON.stringify(data[k]), k]
      );
    }
  }
}

// ---------- Middleware ----------
function authOptional(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  req.user = null;
  req.token = token || null;
  if (token && sessions.has(token)) req.user = sessions.get(token);
  next();
}

function requireAuth(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
  next();
}

function requireAdmin(req, res, next) {
  if (!req.user) return res.status(401).json({ error: 'Not authenticated' });
  if (req.user.role !== 'ADMIN') return res.status(403).json({ error: 'Admin privileges required' });
  next();
}

// ---------- Auth ----------
app.post('/api/auth/login', async (req, res, next) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

    const result = await pool.query(`SELECT * FROM users WHERE LOWER(username) = LOWER($1)`, [username]);
    const user = result.rows[0];
    if (!user) return res.status(401).json({ error: 'Invalid credentials' });
    if (user.is_frozen) return res.status(403).json({ error: 'Account is frozen' });
    if (!verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const token = newToken();
    sessions.set(token, { userId: user.id, username: user.username, role: user.role, createdAt: Date.now() });

    res.json({ token, user: publicUser(user) });
  } catch (err) { next(err); }
});

app.post('/api/auth/logout', (req, res) => {
  if (req.token) sessions.delete(req.token);
  res.json({ ok: true });
});

// ---------- Data ----------
app.get('/api/data', authOptional, async (req, res, next) => {
  try {
    const data = await loadAppData();
    const users = await pool.query(`SELECT id, username, role, is_frozen FROM users`);
    res.json({ ...data, users: users.rows.map(publicUser) });
  } catch (err) { next(err); }
});

app.put('/api/data', requireAdmin, async (req, res, next) => {
  try {
    await saveAppData(req.body || {});
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// ---------- Users ----------
app.get('/api/users', authOptional, async (req, res, next) => {
  try {
    const result = await pool.query(`SELECT id, username, role, is_frozen FROM users ORDER BY id`);
    res.json(result.rows.map(publicUser));
  } catch (err) { next(err); }
});

app.post('/api/users', requireAdmin, async (req, res, next) => {
  try {
    const { username, password, role } = req.body || {};
    if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
    if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
    if (!['ADMIN', 'TRANSACTION_USER'].includes(role)) return res.status(400).json({ error: 'Invalid role' });

    const exists = await pool.query(`SELECT 1 FROM users WHERE LOWER(username) = LOWER($1)`, [username]);
    if (exists.rowCount > 0) return res.status(409).json({ error: 'Username already exists' });

    const result = await pool.query(
      `INSERT INTO users (id, username, password_hash, role, is_frozen) VALUES ($1, $2, $3, $4, false) RETURNING id, username, role, is_frozen`,
      [Date.now(), username, hashPassword(String(password)), role]
    );
    res.json(publicUser(result.rows[0]));
  } catch (err) { next(err); }
});

app.patch('/api/users/:id', requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const { password, isFrozen, role } = req.body || {};

    const existing = await pool.query(`SELECT * FROM users WHERE id = $1`, [id]);
    const user = existing.rows[0];
    if (!user) return res.status(404).json({ error: 'User not found' });

    if (typeof password === 'string' && password.length > 0) {
      if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
      await pool.query(`UPDATE users SET password_hash = $1 WHERE id = $2`, [hashPassword(password), id]);
    }
    if (typeof isFrozen === 'boolean') {
      await pool.query(`UPDATE users SET is_frozen = $1 WHERE id = $2`, [isFrozen, id]);
    }
    if (typeof role === 'string') {
      if (!['ADMIN', 'TRANSACTION_USER'].includes(role)) return res.status(400).json({ error: 'Invalid role' });
      if (user.role === 'ADMIN' && role !== 'ADMIN') {
        const admins = await pool.query(`SELECT 1 FROM users WHERE role = 'ADMIN' AND is_frozen = false AND id <> $1`, [id]);
        if (admins.rowCount === 0) return res.status(400).json({ error: 'Cannot demote the last admin' });
      }
      await pool.query(`UPDATE users SET role = $1 WHERE id = $2`, [role, id]);
    }

    const updated = await pool.query(`SELECT id, username, role, is_frozen FROM users WHERE id = $1`, [id]);
    res.json(publicUser(updated.rows[0]));
  } catch (err) { next(err); }
});

app.delete('/api/users/:id', requireAdmin, async (req, res, next) => {
  try {
    const id = Number(req.params.id);
    const existing = await pool.query(`SELECT username FROM users WHERE id = $1`, [id]);
    if (existing.rowCount === 0) return res.status(404).json({ error: 'User not found' });
    if (existing.rows[0].username === 'admin') return res.status(400).json({ error: 'Cannot delete the admin account' });

    await pool.query(`DELETE FROM users WHERE id = $1`, [id]);
    for (const [t, s] of sessions) if (s.userId === id) sessions.delete(t);
    res.json({ ok: true });
  } catch (err) { next(err); }
});

// ---------- Repayment request ----------
app.post('/api/repayment-request', requireAuth, async (req, res, next) => {
  try {
    const { loanId, amount, date, time, method, notes, proof } = req.body || {};
    if (!loanId || !amount || !date || !time) return res.status(400).json({ error: 'Missing required fields' });
    if (Number(amount) <= 0) return res.status(400).json({ error: 'Amount must be > 0' });

    const data = await loadAppData();
    const loan = data.records.find(r => r.id === Number(loanId));
    if (!loan) return res.status(404).json({ error: 'Loan not found' });

    const log = {
      id: Date.now(),
      loanId: Number(loanId),
      timestamp: `${date} ${time}:00`,
      type: 'REPAYMENT_REQUEST',
      lender: loan.lender,
      borrower: loan.name,
      category: 'Repayment Request',
      method: method || 'UPI',
      principal: 0,
      profit: 0,
      total: Number(amount),
      notes: notes || '',
      proof: proof || '',
      status: 'PENDING',
      submittedAt: new Date().toISOString(),
      submittedBy: req.user.username,
      assignedUserId: null
    };

    data.transactionLogs.unshift(log);
    await pool.query(
      `UPDATE app_data SET value = $1::jsonb WHERE key = 'transactionLogs'`,
      [JSON.stringify(data.transactionLogs)]
    );
    res.json(log);
  } catch (err) { next(err); }
});

// ---------- Frontend ----------
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ---------- Error handler ----------
app.use((err, req, res, next) => {
  console.error(err);
  res.status(500).json({ error: err.message || 'Internal server error' });
});

// ---------- Start ----------
initDb()
  .then(() => {
    app.listen(PORT, '0.0.0.0', () => {
      console.log(`Listening on port ${PORT}`);
      console.log('Default admin: admin / admin123');
    });
  })
  .catch((err) => {
    console.error('DB init failed:', err);
    process.exit(1);
  });
