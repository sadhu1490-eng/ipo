import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'data.json');

// ---------- Security headers ----------
// CSP is relaxed enough to allow the CDNs used by index.html (xlsx, tesseract)
// and inline styles/scripts (the app is a single-file HTML with inline JS).
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: [
          "'self'",
          "'unsafe-inline'",
          'https://cdnjs.cloudflare.com',
          'https://cdn.jsdelivr.net'
        ],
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

// ---------- Persistence ----------
function defaultData() {
  return {
    records: [],
    smallProfits: [],
    internalRecords: [],
    lenders: [],
    borrowers: [],
    transactionLogs: [],
    deletedLogs: [],
    users: []
  };
}

function loadData() {
  if (!fs.existsSync(DB_FILE)) {
    const data = defaultData();
    data.users.push({
      id: 1,
      username: 'admin',
      passwordHash: hashPassword('admin123'),
      role: 'ADMIN',
      isFrozen: false,
      createdAt: new Date().toISOString()
    });
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
    return data;
  }
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  } catch (e) {
    console.error('Corrupt data.json, starting fresh:', e.message);
    const data = defaultData();
    data.users.push({
      id: 1,
      username: 'admin',
      passwordHash: hashPassword('admin123'),
      role: 'ADMIN',
      isFrozen: false,
      createdAt: new Date().toISOString()
    });
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2));
    return data;
  }
}

let db = loadData();

function persist() {
  fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
}

// ---------- Password hashing ----------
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

// ---------- Sessions ----------
const sessions = new Map(); // token -> { userId, username, role, createdAt }

function newToken() {
  return crypto.randomBytes(32).toString('hex');
}

function publicUser(u) {
  return { id: u.id, username: u.username, role: u.role, isFrozen: !!u.isFrozen };
}

// ---------- Middleware ----------
function authOptional(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  req.user = null;
  req.token = token || null;
  if (token && sessions.has(token)) {
    req.user = sessions.get(token);
  }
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
app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

  const user = db.users.find(u => u.username.toLowerCase() === String(username).toLowerCase());
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  if (user.isFrozen) return res.status(403).json({ error: 'Account is frozen' });
  if (!verifyPassword(password, user.passwordHash)) {
    return res.status(401).json({ error: 'Invalid credentials' });
  }

  const token = newToken();
  sessions.set(token, {
    userId: user.id,
    username: user.username,
    role: user.role,
    createdAt: Date.now()
  });

  res.json({ token, user: publicUser(user) });
});

app.post('/api/auth/logout', (req, res) => {
  if (req.token) sessions.delete(req.token);
  res.json({ ok: true });
});

// ---------- Data ----------
app.get('/api/data', authOptional, (req, res) => {
  res.json({
    records: db.records,
    smallProfits: db.smallProfits,
    internalRecords: db.internalRecords,
    lenders: db.lenders,
    borrowers: db.borrowers,
    transactionLogs: db.transactionLogs,
    deletedLogs: db.deletedLogs,
    users: db.users.map(publicUser)
  });
});

app.put('/api/data', requireAdmin, (req, res) => {
  const allowed = ['records', 'smallProfits', 'internalRecords', 'lenders', 'borrowers', 'transactionLogs', 'deletedLogs'];
  for (const key of allowed) {
    if (Array.isArray(req.body?.[key])) db[key] = req.body[key];
  }
  persist();
  res.json({ ok: true });
});

// ---------- Users ----------
app.get('/api/users', authOptional, (req, res) => {
  res.json(db.users.map(publicUser));
});

app.post('/api/users', requireAdmin, (req, res) => {
  const { username, password, role } = req.body || {};
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });
  if (String(password).length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
  if (!['ADMIN', 'TRANSACTION_USER'].includes(role)) return res.status(400).json({ error: 'Invalid role' });
  if (db.users.some(u => u.username.toLowerCase() === String(username).toLowerCase())) {
    return res.status(409).json({ error: 'Username already exists' });
  }
  const user = {
    id: Date.now(),
    username: String(username),
    passwordHash: hashPassword(String(password)),
    role,
    isFrozen: false,
    createdAt: new Date().toISOString()
  };
  db.users.push(user);
  persist();
  res.json(publicUser(user));
});

app.patch('/api/users/:id', requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const user = db.users.find(u => u.id === id);
  if (!user) return res.status(404).json({ error: 'User not found' });

  const { password, isFrozen, role } = req.body || {};
  if (typeof password === 'string' && password.length > 0) {
    if (password.length < 8) return res.status(400).json({ error: 'Password must be at least 8 characters' });
    user.passwordHash = hashPassword(password);
  }
  if (typeof isFrozen === 'boolean') user.isFrozen = isFrozen;
  if (typeof role === 'string') {
    if (!['ADMIN', 'TRANSACTION_USER'].includes(role)) return res.status(400).json({ error: 'Invalid role' });
    if (user.role === 'ADMIN' && role !== 'ADMIN') {
      const admins = db.users.filter(u => u.role === 'ADMIN' && !u.isFrozen && u.id !== user.id);
      if (admins.length === 0) return res.status(400).json({ error: 'Cannot demote the last admin' });
    }
    user.role = role;
  }
  persist();
  res.json(publicUser(user));
});

app.delete('/api/users/:id', requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const user = db.users.find(u => u.id === id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  if (user.username === 'admin') return res.status(400).json({ error: 'Cannot delete the admin account' });
  db.users = db.users.filter(u => u.id !== id);
  for (const [t, s] of sessions) if (s.userId === id) sessions.delete(t);
  persist();
  res.json({ ok: true });
});

// ---------- Repayment request ----------
app.post('/api/repayment-request', requireAuth, (req, res) => {
  const { loanId, amount, date, time, method, notes, proof } = req.body || {};
  if (!loanId || !amount || !date || !time) {
    return res.status(400).json({ error: 'Missing required fields' });
  }
  const loan = db.records.find(r => r.id === Number(loanId));
  if (!loan) return res.status(404).json({ error: 'Loan not found' });
  if (Number(amount) <= 0) return res.status(400).json({ error: 'Amount must be > 0' });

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
  db.transactionLogs.unshift(log);
  persist();
  res.json(log);
});

// ---------- Serve frontend ----------
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return next();
  res.sendFile(path.join(__dirname, 'index.html'));
});

// ---------- Start ----------
app.listen(PORT, () => {
  console.log(`Lending tracker running on http://localhost:${PORT}`);
  console.log('Default admin login: admin / admin123 (change it!)');
});
