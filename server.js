// Examora local server: static app + persistent role-based authentication.
// Uses only Node built-ins; no paid service or external package is required.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = __dirname;
const dataDir = process.env.DATA_DIR || path.join(root, 'data');
const dbFile = path.join(dataDir, 'examora-db.json');
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png' };

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) { return `${salt}:${crypto.scryptSync(password, salt, 64).toString('hex')}`; }
function matchesPassword(password, stored) { const [salt, hash] = stored.split(':'); const attempt = crypto.scryptSync(password, salt, 64).toString('hex'); return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(attempt, 'hex')); }
function loadDb() {
  fs.mkdirSync(dataDir, { recursive: true });
  if (!fs.existsSync(dbFile)) { const adminPassword = process.env.INITIAL_ADMIN_PASSWORD || crypto.randomBytes(18).toString('base64url'); if (!process.env.INITIAL_ADMIN_PASSWORD) console.warn('Generated one-time initial admin password:', adminPassword); const initial = { users: [{ id: crypto.randomUUID(), name: 'System Administrator', email: process.env.INITIAL_ADMIN_EMAIL || 'admin@examora.local', role: 'admin', passwordHash: hashPassword(adminPassword), createdAt: new Date().toISOString() }], sessions: {}, activity: [] }; fs.writeFileSync(dbFile, JSON.stringify(initial, null, 2)); return initial; }
  const existing = JSON.parse(fs.readFileSync(dbFile, 'utf8')); if (!existing.activity) { existing.activity = []; fs.writeFileSync(dbFile, JSON.stringify(existing, null, 2)); } return existing;
}
let db = loadDb();
const saveDb = () => fs.writeFileSync(dbFile, JSON.stringify(db, null, 2));
const publicUser = user => ({ id: user.id, name: user.name, email: user.email, role: user.role, createdAt: user.createdAt });
function logActivity(user, type, message) { db.activity.unshift({ id: crypto.randomUUID(), userId: user.id, actor: user.name, role: user.role, type, message, at: new Date().toISOString() }); db.activity = db.activity.slice(0, 500); saveDb(); }
function send(res, status, data) { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(data)); }
function readBody(req) { return new Promise((resolve, reject) => { let body = ''; req.on('data', chunk => { body += chunk; if (body.length > 20_000) reject(new Error('Request too large')); }); req.on('end', () => { try { resolve(JSON.parse(body || '{}')); } catch { reject(new Error('Invalid JSON')); } }); req.on('error', reject); }); }
function authenticated(req) { const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, ''); const userId = db.sessions[token]; return userId && db.users.find(user => user.id === userId); }

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  try {
    if (url.pathname === '/api/register' && req.method === 'POST') {
      const { name, email, password, role } = await readBody(req); const normalEmail = String(email || '').trim().toLowerCase();
      if (!String(name || '').trim() || !/^\S+@\S+\.\S+$/.test(normalEmail) || String(password || '').length < 8) return send(res, 400, { error: 'Enter a name, valid email, and a password of at least 8 characters.' });
      if (!['teacher', 'student'].includes(role)) return send(res, 403, { error: 'Only teacher and student accounts can register.' });
      if (db.users.some(user => user.email === normalEmail)) return send(res, 409, { error: 'An account already exists for this email.' });
      const user = { id: crypto.randomUUID(), name: String(name).trim(), email: normalEmail, role, passwordHash: hashPassword(password), createdAt: new Date().toISOString() };
      db.users.push(user); logActivity(user, 'account_created', `${user.role === 'teacher' ? 'Teacher' : 'Student'} account registered`); return send(res, 201, { message: 'Registration successful. Please sign in.', user: publicUser(user) });
    }
    if (url.pathname === '/api/login' && req.method === 'POST') {
      const { email, password } = await readBody(req); const user = db.users.find(item => item.email === String(email || '').trim().toLowerCase());
      if (!user || !matchesPassword(String(password || ''), user.passwordHash)) return send(res, 401, { error: 'Incorrect email or password.' });
      const token = crypto.randomBytes(32).toString('hex'); db.sessions[token] = user.id; logActivity(user, 'sign_in', 'Signed in to the portal'); return send(res, 200, { token, user: publicUser(user) });
    }
    if (url.pathname === '/api/me' && req.method === 'GET') { const user = authenticated(req); return user ? send(res, 200, { user: publicUser(user) }) : send(res, 401, { error: 'Sign in required.' }); }
    if (url.pathname === '/api/admin/users' && req.method === 'GET') { const user = authenticated(req); if (!user || user.role !== 'admin') return send(res, 403, { error: 'Administrator access required.' }); return send(res, 200, { users: db.users.map(publicUser) }); }
    if (url.pathname === '/api/admin/overview' && req.method === 'GET') { const user = authenticated(req); if (!user || user.role !== 'admin') return send(res, 403, { error: 'Administrator access required.' }); const users = db.users.map(publicUser); return send(res, 200, { users, activity: db.activity.slice(0, 50), summary: { totalUsers: users.length, teachers: users.filter(x => x.role === 'teacher').length, students: users.filter(x => x.role === 'student').length, administrators: users.filter(x => x.role === 'admin').length } }); }
    if (url.pathname === '/api/activity' && req.method === 'POST') { const user = authenticated(req); if (!user) return send(res, 401, { error: 'Sign in required.' }); const { type, message } = await readBody(req); if (!String(type || '').trim() || !String(message || '').trim()) return send(res, 400, { error: 'Activity type and message are required.' }); logActivity(user, String(type).slice(0, 50), String(message).slice(0, 200)); return send(res, 201, { message: 'Activity logged.' }); }
    if (url.pathname === '/api/logout' && req.method === 'POST') { const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, ''); const user = authenticated(req); if (user) logActivity(user, 'sign_out', 'Signed out of the portal'); delete db.sessions[token]; saveDb(); return send(res, 200, { message: 'Signed out.' }); }
    if (url.pathname.startsWith('/api/')) return send(res, 404, { error: 'Endpoint not found.' });
    const requested = url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname); const file = path.resolve(root, `.${requested}`);
    if (!file.startsWith(root)) { res.writeHead(403); return res.end('Forbidden'); }
    fs.readFile(file, (error, data) => { if (error) { res.writeHead(error.code === 'ENOENT' ? 404 : 500); return res.end('Not found'); } res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store, max-age=0' }); res.end(data); });
  } catch (error) { send(res, 400, { error: error.message || 'Request could not be processed.' }); }
});
const port = Number(process.env.PORT || 8080);
server.listen(port, '0.0.0.0', () => console.log(`Examora is running on port ${port}`));
