const express = require('express');
const session = require('express-session');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const db = new DatabaseSync(path.join(__dirname, 'users.db'));
db.exec(fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8'));

// CLI: node server.js make-admin you@example.com
if (process.argv[2] === 'make-admin') {
  const result = db.prepare("UPDATE users SET role = 'admin' WHERE email = ?").run(process.argv[3] || '');
  console.log(result.changes ? 'User is now an admin.' : 'No such user.');
  process.exit();
}

const app = express();
app.use(express.json({ limit: '10kb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(session({
  secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 3600000 }
}));
const limiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, message: { error: 'Too many attempts. Try again later.' } });

// ---------- Helpers and validation ----------
const clean = v => String(v ?? '').trim();
const cleanEmail = v => clean(v).toLowerCase();
const validName = n => n.length >= 2 && n.length <= 50;
const validEmail = e => e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);
const validPassword = p => typeof p === 'string'
  && /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/.test(p)
  && Buffer.byteLength(p) <= 72; // bcrypt ignores anything longer
const PASSWORD_RULE = 'Password needs 8+ characters with upper case, lower case, a number and a symbol.';
const fail = (res, status, error) => res.status(status).json({ error });
const sha256 = t => crypto.createHash('sha256').update(t).digest('hex');
const publicUser = ({ id, name, email, role, created_at }) => ({ id, name, email, role, created_at });
const DUMMY_HASH = bcrypt.hashSync('dummy', 12); // keeps login timing similar for unknown emails

function requireAuth(req, res, next) {
  const user = req.session.userId && db.prepare('SELECT * FROM users WHERE id = ?').get(req.session.userId);
  if (!user || user.session_version !== req.session.version) return fail(res, 401, 'Please log in.');
  req.user = user;
  next();
}
const requireAdmin = (req, res, next) => req.user.role === 'admin' ? next() : fail(res, 403, 'Admins only.');

// ---------- Routes (all queries are parameterised) ----------
app.post('/register', limiter, async (req, res) => {
  const { password, confirmPassword } = req.body || {};
  const name = clean(req.body?.name), email = cleanEmail(req.body?.email);
  if (!validName(name)) return fail(res, 400, 'Name must be 2 to 50 characters.');
  if (!validEmail(email)) return fail(res, 400, 'Enter a valid email.');
  if (!validPassword(password)) return fail(res, 400, PASSWORD_RULE);
  if (password !== confirmPassword) return fail(res, 400, 'Passwords do not match.');
  const hash = await bcrypt.hash(password, 12);
  try {
    db.prepare('INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)').run(name, email, hash);
  } catch (err) {
    if (/UNIQUE/.test(err.message)) return fail(res, 409, 'That email is already registered.');
    throw err;
  }
  res.status(201).json({ message: 'Account created.' });
});

app.post('/login', limiter, async (req, res, next) => {
  const user = db.prepare('SELECT * FROM users WHERE email = ?').get(cleanEmail(req.body?.email));
  const ok = await bcrypt.compare(String(req.body?.password ?? ''), user?.password_hash || DUMMY_HASH);
  if (!user || !ok) return fail(res, 401, 'Wrong email or password.');
  req.session.regenerate(err => { // prevents session fixation
    if (err) return next(err);
    req.session.userId = user.id;
    req.session.version = user.session_version;
    res.json(publicUser(user));
  });
});

app.post('/logout', (req, res, next) => req.session.destroy(err => {
  if (err) return next(err);
  res.clearCookie('connect.sid').json({ message: 'Logged out.' });
}));

app.get('/me', requireAuth, (req, res) => res.json(publicUser(req.user)));

app.put('/me', requireAuth, limiter, async (req, res) => {
  const name = clean(req.body?.name), email = cleanEmail(req.body?.email);
  if (!validName(name) || !validEmail(email)) return fail(res, 400, 'Enter a valid name and email.');
  if (email !== req.user.email && !await bcrypt.compare(String(req.body.currentPassword ?? ''), req.user.password_hash))
    return fail(res, 403, 'Enter your current password to change email.');
  try {
    db.prepare('UPDATE users SET name = ?, email = ? WHERE id = ?').run(name, email, req.user.id);
  } catch (err) {
    if (/UNIQUE/.test(err.message)) return fail(res, 409, 'That email is already registered.');
    throw err;
  }
  res.json({ message: 'Profile saved.' });
});

app.post('/forgot-password', limiter, (req, res) => {
  const user = db.prepare('SELECT id FROM users WHERE email = ?').get(cleanEmail(req.body?.email));
  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    db.prepare('UPDATE users SET reset_hash = ?, reset_expires = ? WHERE id = ?')
      .run(sha256(token), Date.now() + 15 * 60 * 1000, user.id);
    console.log(`Password reset link: http://localhost:${PORT}/#reset=${token}`); // demo stand-in for email
  }
  res.json({ message: 'If that email exists, a reset link was created.' });
});

app.post('/reset-password', limiter, async (req, res) => {
  const { token, password, confirmPassword } = req.body || {};
  if (!validPassword(password)) return fail(res, 400, PASSWORD_RULE);
  if (password !== confirmPassword) return fail(res, 400, 'Passwords do not match.');
  const hash = await bcrypt.hash(password, 12);
  const result = db.prepare(`UPDATE users SET password_hash = ?, reset_hash = NULL, reset_expires = NULL,
    session_version = session_version + 1 WHERE reset_hash = ? AND reset_expires > ?`)
    .run(hash, sha256(String(token)), Date.now());
  if (!result.changes) return fail(res, 400, 'Reset link is invalid or expired.');
  res.json({ message: 'Password updated.' });
});

app.get('/admin/users', requireAuth, requireAdmin, (req, res) =>
  res.json(db.prepare('SELECT id, name, email, role, created_at FROM users').all()));

app.use((err, req, res, next) => {
  if (!err.status) console.error(err);
  fail(res, err.status || 500, err.status ? 'Invalid request.' : 'Server error.');
});

app.listen(PORT, () => console.log(`Running at http://localhost:${PORT}`));
