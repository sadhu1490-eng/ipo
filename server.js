import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import cors from 'cors';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const { Pool } = pg;

if (!process.env.DATABASE_URL || !process.env.JWT_SECRET || !process.env.ADMIN_PASSWORD) {
  console.error('Missing DATABASE_URL, JWT_SECRET or ADMIN_PASSWORD environment variable.');
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false },
  max: 5
});

const app = express();
app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors());
app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

const resources = ['records', 'smallProfits', 'internalRecords', 'lenders', 'borrowers', 'transactionLogs', 'deletedLogs', 'subBorrowerLoans'];
const VALID_ROLES = ['ADMIN', 'TRANSACTION_USER', 'SUB_LENDER'];
const safeUser = u => ({ id: Number(u.id), username: u.username, role: u.role, isFrozen: u.is_frozen });

async function init() {
  await pool.query(fs.readFileSync(path.join(__dirname, 'db/schema.sql'), 'utf8'));
  const username = process.env.ADMIN_USERNAME || 'admin';
  const exists = await pool.query('SELECT id FROM app_users WHERE username=$1', [username]);
  if (!exists.rowCount) {
    const hash = await bcrypt.hash(process.env.ADMIN_PASSWORD, 12);
    await pool.query("INSERT INTO app_users(username,password_hash,role,is_frozen) VALUES($1,$2,'ADMIN',false)", [username, hash]);
    console.log(`Initial admin account created: ${username}`);
  }
}

function auth(req, res, next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Please log in again.' }); }
}

const adminOnly = (req, res, next) =>
  req.user.role === 'ADMIN' ? next() : res.status(403).json({ error: 'Admin permission required.' });

app.get('/api/health', (_req, res) => res.json({ ok: true }));

app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body || {};
  const q = await pool.query('SELECT * FROM app_users WHERE lower(username)=lower($1)', [String(username || '')]);
  const u = q.rows[0];
  if (!u || u.is_frozen || !(await bcrypt.compare(String(password || ''), u.password_hash)))
    return res.status(401).json({ error: 'Invalid username/password or account frozen.' });
  const token = jwt.sign({ id: Number(u.id), username: u.username, role: u.role }, process.env.JWT_SECRET, { expiresIn: '12h' });
  res.json({ token, user: safeUser(u) });
});

app.get('/api/auth/me', auth, async (req, res) => {
  const q = await pool.query('SELECT * FROM app_users WHERE id=$1', [req.user.id]);
  if (!q.rowCount || q.rows[0].is_frozen) return res.status(401).json({ error: 'Account unavailable.' });
  res.json({ user: safeUser(q.rows[0]) });
});

app.get('/api/users', auth, adminOnly, async (_req, res) => {
  const q = await pool.query('SELECT * FROM app_users ORDER BY id');
  res.json(q.rows.map(safeUser));
});

app.post('/api/users', auth, adminOnly, async (req, res) => {
  const { username, password, role } = req.body || {};
  if (!username?.trim() || !password || password.length < 8 || !VALID_ROLES.includes(role))
    return res.status(400).json({ error: 'Enter username, password (at least 8 characters), and a valid role.' });
  try {
    const hash = await bcrypt.hash(password, 12);
    const q = await pool.query("INSERT INTO app_users(username,password_hash,role,is_frozen) VALUES($1,$2,$3,false) RETURNING *", [username.trim(), hash, role]);
    res.status(201).json(safeUser(q.rows[0]));
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Username already exists.' });
    throw e;
  }
});

app.patch('/api/users/:id', auth, adminOnly, async (req, res) => {
  const { isFrozen, password, role } = req.body || {};
  const usernameGuard = process.env.ADMIN_USERNAME || 'admin';

  if (role !== undefined) {
    if (!VALID_ROLES.includes(role)) return res.status(400).json({ error: 'Invalid role.' });
    const r = await pool.query('UPDATE app_users SET role=$1 WHERE id=$2 AND username<>$3 RETURNING id', [role, req.params.id, usernameGuard]);
    if (!r.rowCount) return res.status(404).json({ error: 'User not found or protected admin account.' });
  }

  if (password !== undefined) {
    if (typeof password !== 'string' || password.length < 8)
      return res.status(400).json({ error: 'Password must be at least 8 characters.' });
    const hash = await bcrypt.hash(password, 12);
    const r = await pool.query('UPDATE app_users SET password_hash=$1 WHERE id=$2 AND username<>$3 RETURNING id', [hash, req.params.id, usernameGuard]);
    if (!r.rowCount) return res.status(404).json({ error: 'User not found or protected admin account.' });
  }

  if (isFrozen !== undefined) {
    const r = await pool.query('UPDATE app_users SET is_frozen=$1 WHERE id=$2 AND username<>$3 RETURNING id', [!!isFrozen, req.params.id, usernameGuard]);
    if (!r.rowCount) return res.status(404).json({ error: 'User not found or protected admin account.' });
  }

  const q = await pool.query('SELECT * FROM app_users WHERE id=$1', [req.params.id]);
  if (!q.rowCount) return res.status(404).json({ error: 'User not found.' });
  res.json(safeUser(q.rows[0]));
});

app.delete('/api/users/:id', auth, adminOnly, async (req, res) => {
  const q = await pool.query('DELETE FROM app_users WHERE id=$1 AND username<>$2 RETURNING id', [req.params.id, process.env.ADMIN_USERNAME || 'admin']);
  if (!q.rowCount) return res.status(404).json({ error: 'User not found or protected admin account.' });
  res.json({ ok: true });
});

app.post('/api/repayment-request', auth, async (req, res) => {
  try {
    if (req.user.role === 'ADMIN') return res.status(400).json({ error: 'Admins use the direct return modal.' });
    const { loanId, amount, date, time, method, notes, proof } = req.body || {};
    const amt = Number(amount);
    if (!loanId || !Number.isFinite(amt) || amt <= 0) return res.status(400).json({ error: 'Invalid amount.' });
    if (!date || !time) return res.status(400).json({ error: 'Date and time required.' });
    if (!proof || typeof proof !== 'string') return res.status(400).json({ error: 'Payment proof required.' });

    const loanQ = await pool.query("SELECT data FROM app_data WHERE resource='records' AND id=$1 AND assigned_user_id=$2", [loanId, req.user.id]);
    if (!loanQ.rowCount) return res.status(403).json({ error: 'Amount not found or not assigned to you.' });
    const loan = loanQ.rows[0].data;

    const newId = Date.now();
    const timestamp = `${date} ${time}:00`;
    const pendingEntry = {
      id: newId, loanId: Number(loanId), timestamp, type: 'REPAYMENT_REQUEST', status: 'PENDING',
      lender: loan.lender, borrower: loan.name, category: 'Repayment Request (Pending Approval)',
      method, principal: amt, profit: 0, total: amt,
      notes: notes || 'Repayment submitted by borrower', proof,
      assignedUserId: Number(req.user.id), submittedBy: req.user.username,
      submittedAt: new Date().toISOString()
    };

    await pool.query("INSERT INTO app_data(resource,id,assigned_user_id,data,updated_at) VALUES('transactionLogs',$1,$2,$3,NOW())", [newId, Number(req.user.id), pendingEntry]);
    res.json({ ok: true, id: newId });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not submit repayment.' }); }
});

app.post('/api/sub-borrower-loan', auth, async (req, res) => {
  try {
    if (!['ADMIN', 'SUB_LENDER'].includes(req.user.role))
      return res.status(403).json({ error: 'Only Admin or Sub-Lender can record sub-borrower amounts.' });
    const { borrower, subBorrower, subBorrowerContact, subBorrowerPan, principal, profit, dateGiven, description, method, proof, parentLoanId } = req.body || {};
    if (!borrower || !subBorrower) return res.status(400).json({ error: 'Borrower and sub-borrower names required.' });
    const principalNum = Number(principal);
    if (!Number.isFinite(principalNum) || principalNum <= 0) return res.status(400).json({ error: 'Principal must be > 0.' });

    const newId = Date.now();
    const entry = {
      id: newId,
      borrower,
      subBorrower,
      subBorrowerContact: subBorrowerContact || '',
      subBorrowerPan: (subBorrowerPan || '').toUpperCase(),
      principal: principalNum,
      profit: Number(profit) || 0,
      repaid: 0,
      dateGiven: dateGiven || new Date().toISOString().slice(0, 10),
      description: description || '',
      method: method || 'UPI',
      proof: proof || '',
      isFrozen: false,
      assignedUserId: req.user.role === 'SUB_LENDER' ? Number(req.user.id) : (req.body.assignedUserId ? Number(req.body.assignedUserId) : null),
      parentLoanId: parentLoanId || null,
      createdBy: req.user.username,
      createdAt: new Date().toISOString()
    };

    await pool.query("INSERT INTO app_data(resource,id,assigned_user_id,data,updated_at) VALUES('subBorrowerLoans',$1,$2,$3,NOW())", [newId, entry.assignedUserId, entry]);

    const logEntry = {
      id: newId + 1, loanId: newId, timestamp: `${entry.dateGiven} 00:00:00`, type: 'OUTFLOW',
      lender: borrower, borrower: subBorrower, category: 'Sub-Borrower Disbursement',
      method: entry.method, principal: principalNum, profit: 0, total: principalNum,
      notes: `Sub-borrower amount to ${subBorrower}${description ? ' — ' + description : ''}`,
      proof: entry.proof, assignedUserId: entry.assignedUserId
    };
    await pool.query("INSERT INTO app_data(resource,id,assigned_user_id,data,updated_at) VALUES('transactionLogs',$1,$2,$3,NOW())", [logEntry.id, entry.assignedUserId, logEntry]);

    res.json({ ok: true, id: newId });
  } catch (e) { console.error(e); res.status(500).json({ error: 'Could not save sub-borrower amount.' }); }
});

app.get('/api/data', auth, async (req, res) => {
  const out = Object.fromEntries(resources.map(r => [r, []]));
  const q = req.user.role === 'ADMIN'
    ? await pool.query('SELECT resource,data FROM app_data ORDER BY id')
    : await pool.query('SELECT resource,data FROM app_data WHERE assigned_user_id=$1 ORDER BY id', [req.user.id]);
  for (const row of q.rows) out[row.resource].push(row.data);

  if (req.user.role === 'ADMIN') {
    const u = await pool.query('SELECT * FROM app_users ORDER BY id');
    out.users = u.rows.map(safeUser);
  } else {
    const loanNames = new Set(out.records.map(x => x.lender));
    const borrowerNames = new Set(out.records.map(x => x.name));
    out.internalRecords.forEach(x => { loanNames.add(x.lenderFrom); loanNames.add(x.lenderTo); });
    out.smallProfits.forEach(x => { borrowerNames.add(x.borrower); loanNames.add(x.lender); });
    const related = await pool.query("SELECT resource,data FROM app_data WHERE resource IN ('lenders','borrowers')");
    for (const row of related.rows) {
      if (row.resource === 'lenders' && loanNames.has(row.data.name)) out.lenders.push(row.data);
      if (row.resource === 'borrowers' && borrowerNames.has(row.data.name)) out.borrowers.push(row.data);
    }
    out.users = [];
  }
  res.json(out);
});

app.put('/api/data', auth, async (req, res) => {
  if (req.user.role !== 'ADMIN') return res.status(403).json({ error: 'Only admins can save bulk data.' });
  const payload = req.body || {};
  const client = await pool.connect();

  try {
    await client.query('BEGIN');
    const borrowerLinkMap = new Map();
    if (Array.isArray(payload.borrowers)) {
      for (const b of payload.borrowers) {
        if (b && b.name && b.linkedUsername) borrowerLinkMap.set(b.name, b.linkedUsername);
      }
    }
    const existingBorrowers = await client.query("SELECT data FROM app_data WHERE resource='borrowers'");
    for (const r of existingBorrowers.rows) {
      if (r.data && r.data.name && r.data.linkedUsername && !borrowerLinkMap.has(r.data.name)) {
        borrowerLinkMap.set(r.data.name, r.data.linkedUsername);
      }
    }

    for (const resource of resources) {
      const rows = Array.isArray(payload[resource]) ? payload[resource] : [];
      const ids = rows.map(x => Number(x.id)).filter(Number.isFinite);
      if (ids.length) await client.query('DELETE FROM app_data WHERE resource=$1 AND NOT (id = ANY($2::bigint[]))', [resource, ids]);
      else await client.query('DELETE FROM app_data WHERE resource=$1', [resource]);

      for (const item of rows) {
        if (!item || !Number.isFinite(Number(item.id))) continue;
        let assigned = item.assignedUserId ? Number(item.assignedUserId) : null;
        if (!assigned && resource === 'records' && item.name && borrowerLinkMap.has(item.name)) {
          const linkedUsername = borrowerLinkMap.get(item.name);
          const uq = await client.query("SELECT id FROM app_users WHERE username=$1 AND role IN ('TRANSACTION_USER','SUB_LENDER') AND is_frozen=false", [linkedUsername]);
          if (uq.rowCount) assigned = Number(uq.rows[0].id);
        }
        if (assigned) {
          const valid = await client.query("SELECT id FROM app_users WHERE id=$1 AND role IN ('TRANSACTION_USER','SUB_LENDER') AND is_frozen=false", [assigned]);
          if (!valid.rowCount) assigned = null;
        }
        await client.query(
          `INSERT INTO app_data(resource,id,assigned_user_id,data,updated_at) VALUES($1,$2,$3,$4,NOW())
           ON CONFLICT(resource,id) DO UPDATE SET assigned_user_id=EXCLUDED.assigned_user_id, data=EXCLUDED.data, updated_at=NOW()`,
          [resource, Number(item.id), assigned, item]
        );
      }
    }
    await client.query('COMMIT');
    res.json({ ok: true });
  } catch (e) {
    await client.query('ROLLBACK');
    console.error(e);
    res.status(500).json({ error: 'Could not save records.' });
  } finally { client.release(); }
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

const port = process.env.PORT || 10000;
init().then(() => app.listen(port, () => console.log(`Server listening on ${port}`))).catch(e => { console.error(e); process.exit(1); });
