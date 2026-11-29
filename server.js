// Examora local server: static app + persistent role-based authentication.
// Uses only Node built-ins; no paid service or external package is required.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const root = __dirname;
const dataDir = process.env.DATA_DIR || path.join(root, 'data');
const dbFile = path.join(dataDir, 'examora-db.json');
const paperDir = path.join(dataDir, 'papers');
const evidenceDir = path.join(dataDir, 'integrity-evidence');
const proctorDir = path.join(dataDir, 'live-proctoring');
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png' };

function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) { return `${salt}:${crypto.scryptSync(password, salt, 64).toString('hex')}`; }
function matchesPassword(password, stored) { const [salt, hash] = stored.split(':'); const attempt = crypto.scryptSync(password, salt, 64).toString('hex'); return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(attempt, 'hex')); }
function loadDb() {
  fs.mkdirSync(dataDir, { recursive: true });
  if (!fs.existsSync(dbFile)) { const adminPassword = process.env.INITIAL_ADMIN_PASSWORD || crypto.randomBytes(18).toString('base64url'); if (!process.env.INITIAL_ADMIN_PASSWORD) console.warn('Generated one-time initial admin password:', adminPassword); const initial = { users: [{ id: crypto.randomUUID(), name: 'System Administrator', email: process.env.INITIAL_ADMIN_EMAIL || 'admin@examora.local', role: 'admin', passwordHash: hashPassword(adminPassword), createdAt: new Date().toISOString() }], sessions: {}, activity: [], attempts: [], examSessions: [], integrityEvidence: [], proctorFrames: [] }; fs.writeFileSync(dbFile, JSON.stringify(initial, null, 2)); return initial; }
  const existing = JSON.parse(fs.readFileSync(dbFile, 'utf8')); let changed = false; if (!existing.activity) { existing.activity = []; changed = true; } if (!existing.attempts) { existing.attempts = []; changed = true; } if (!existing.examSessions) { existing.examSessions = []; changed = true; } if (!existing.integrityEvidence) { existing.integrityEvidence = []; changed = true; } if (!existing.proctorFrames) { existing.proctorFrames = []; changed = true; } if (changed) fs.writeFileSync(dbFile, JSON.stringify(existing, null, 2)); return existing;
}
let db = loadDb();
const saveDb = () => fs.writeFileSync(dbFile, JSON.stringify(db, null, 2));
const publicUser = user => ({ id: user.id, name: user.name, email: user.email, role: user.role, createdAt: user.createdAt });
function logActivity(user, type, message) { db.activity.unshift({ id: crypto.randomUUID(), userId: user.id, actor: user.name, role: user.role, type, message, at: new Date().toISOString() }); db.activity = db.activity.slice(0, 500); saveDb(); }
function send(res, status, data) { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(data)); }
function readBody(req) { return new Promise((resolve, reject) => { let body = ''; req.on('data', chunk => { body += chunk; if (body.length > 15_000_000) reject(new Error('Request too large')); }); req.on('end', () => { try { resolve(JSON.parse(body || '{}')); } catch { reject(new Error('Invalid JSON')); } }); req.on('error', reject); }); }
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
    if (url.pathname === '/api/admin/overview' && req.method === 'GET') { const user = authenticated(req); if (!user || user.role !== 'admin') return send(res, 403, { error: 'Administrator access required.' }); const users = db.users.map(publicUser); const liveSessions = db.examSessions.filter(x => x.status === 'active' && Date.now() - new Date(x.lastSeenAt).getTime() < 300000); return send(res, 200, { users, activity: db.activity.slice(0, 50), attempts: db.attempts.slice(0, 50), liveSessions, summary: { totalUsers: users.length, teachers: users.filter(x => x.role === 'teacher').length, students: users.filter(x => x.role === 'student').length, administrators: users.filter(x => x.role === 'admin').length, attempts: db.attempts.length, liveSessions: liveSessions.length } }); }
    if (url.pathname === '/api/live-sessions/start' && req.method === 'POST') { const user = authenticated(req); if (!user || user.role !== 'student') return send(res, 403, { error: 'Only students can start an exam session.' }); const { exam, totalQuestions } = await readBody(req); if (!String(exam || '').trim()) return send(res, 400, { error: 'Exam name is required.' }); db.examSessions = db.examSessions.filter(x => !(x.studentId === user.id && x.status === 'active')); const session = { id: crypto.randomUUID(), studentId: user.id, student: user.name, exam: String(exam).slice(0, 150), totalQuestions: Math.max(1, Number(totalQuestions) || 1), currentQuestion: 1, answered: 0, integrityEvents: 0, status: 'active', startedAt: new Date().toISOString(), lastSeenAt: new Date().toISOString() }; db.examSessions.unshift(session); logActivity(user, 'exam_started', `Started live exam: ${session.exam}`); return send(res, 201, { session }); }
    if (url.pathname === '/api/live-sessions/update' && req.method === 'POST') { const user = authenticated(req); const { sessionId, currentQuestion, answered, integrityEvents } = await readBody(req); const session = db.examSessions.find(x => x.id === sessionId && x.studentId === user?.id && x.status === 'active'); if (!session) return send(res, 404, { error: 'Live exam session not found.' }); session.currentQuestion = Math.max(1, Number(currentQuestion) || 1); session.answered = Math.max(0, Number(answered) || 0); session.integrityEvents = Math.max(0, Number(integrityEvents) || 0); session.lastSeenAt = new Date().toISOString(); saveDb(); return send(res, 200, { session }); }
    if (url.pathname === '/api/live-sessions/complete' && req.method === 'POST') { const user = authenticated(req); const { sessionId } = await readBody(req); const session = db.examSessions.find(x => x.id === sessionId && x.studentId === user?.id && x.status === 'active'); if (!session) return send(res, 404, { error: 'Live exam session not found.' }); session.status = 'completed'; session.lastSeenAt = new Date().toISOString(); logActivity(user, 'exam_completed', `Finished live exam: ${session.exam}`); return send(res, 200, { session }); }
    if (url.pathname === '/api/proctoring/frame' && req.method === 'POST') {
      const user = authenticated(req); if (!user || user.role !== 'student') return send(res, 403, { error: 'Only a signed-in student can send a live proctoring frame.' });
      const { sessionId, imageData } = await readBody(req); const session = db.examSessions.find(x => x.id === sessionId && x.studentId === user.id && x.status === 'active'); const base64 = String(imageData || '').replace(/^data:image\/jpeg;base64,/, ''); const bytes = Buffer.from(base64, 'base64');
      if (!session || !bytes.length || bytes.length > 1_500_000 || bytes.subarray(0, 2).toString('hex') !== 'ffd8') return send(res, 400, { error: 'A valid live camera frame is required.' });
      fs.mkdirSync(proctorDir, { recursive: true }); const old = db.proctorFrames.find(x => x.sessionId === session.id); if (old) { try { fs.unlinkSync(path.join(proctorDir, old.fileName)); } catch {} db.proctorFrames = db.proctorFrames.filter(x => x.id !== old.id); }
      const fileName = `${crypto.randomUUID()}.jpg`; fs.writeFileSync(path.join(proctorDir, fileName), bytes); const frame = { id: crypto.randomUUID(), sessionId: session.id, student: user.name, exam: session.exam, fileName, at: new Date().toISOString() }; db.proctorFrames.unshift(frame); saveDb(); return send(res, 201, { frame: { ...frame, imageData: `data:image/jpeg;base64,${base64}` } });
    }
    if (url.pathname === '/api/proctoring/live' && req.method === 'GET') {
      const user = authenticated(req); if (!user || !['teacher', 'admin'].includes(user.role)) return send(res, 403, { error: 'Teacher or administrator access required.' }); const activeIds = new Set(db.examSessions.filter(x => x.status === 'active' && Date.now() - new Date(x.lastSeenAt).getTime() < 300000).map(x => x.id));
      const frames = db.proctorFrames.filter(x => activeIds.has(x.sessionId)).map(item => { let imageData = null; try { imageData = `data:image/jpeg;base64,${fs.readFileSync(path.join(proctorDir, item.fileName)).toString('base64')}`; } catch {} return { ...item, imageData }; }); return send(res, 200, { frames });
    }
    if (url.pathname === '/api/integrity/evidence' && req.method === 'POST') {
      const user = authenticated(req); if (!user || user.role !== 'student') return send(res, 403, { error: 'Only a signed-in student can submit integrity evidence.' });
      const { sessionId, eventType, imageData } = await readBody(req); const session = db.examSessions.find(x => x.id === sessionId && x.studentId === user.id && x.status === 'active');
      if (!session || !String(eventType || '').trim()) return send(res, 400, { error: 'A live session and event type are required.' });
      const base64 = String(imageData || '').replace(/^data:image\/jpeg;base64,/, ''); const bytes = Buffer.from(base64, 'base64');
      if (!bytes.length || bytes.length > 1_500_000 || bytes.subarray(0, 2).toString('hex') !== 'ffd8') return send(res, 400, { error: 'A valid JPEG evidence image smaller than 1.5 MB is required.' });
      fs.mkdirSync(evidenceDir, { recursive: true }); const fileName = `${crypto.randomUUID()}.jpg`; fs.writeFileSync(path.join(evidenceDir, fileName), bytes);
      const item = { id: crypto.randomUUID(), sessionId: session.id, studentId: user.id, student: user.name, exam: session.exam, eventType: String(eventType).slice(0, 140), fileName, at: new Date().toISOString() };
      db.integrityEvidence.unshift(item); db.integrityEvidence = db.integrityEvidence.slice(0, 200); session.integrityEvents += 1; session.lastSeenAt = new Date().toISOString(); logActivity(user, 'integrity_alert', `Integrity alert: ${item.eventType} during ${session.exam}`); return send(res, 201, { evidence: { ...item, imageData: `data:image/jpeg;base64,${base64}` } });
    }
    if (url.pathname === '/api/integrity/evidence' && req.method === 'GET') {
      const user = authenticated(req); if (!user || !['teacher', 'admin'].includes(user.role)) return send(res, 403, { error: 'Teacher or administrator access required.' });
      const evidence = db.integrityEvidence.slice(0, 40).map(item => { let imageData = null; try { imageData = `data:image/jpeg;base64,${fs.readFileSync(path.join(evidenceDir, item.fileName)).toString('base64')}`; } catch {} return { ...item, imageData }; }); return send(res, 200, { evidence });
    }
    if (url.pathname === '/api/question-papers' && req.method === 'POST') { const user = authenticated(req); if (!user || user.role !== 'teacher') return send(res, 403, { error: 'Only teachers can upload question papers.' }); const { fileName, contentBase64 } = await readBody(req); const encoded = String(contentBase64 || '').replace(/^data:application\/pdf;base64,/, ''); const bytes = Buffer.from(encoded, 'base64'); if (!String(fileName || '').toLowerCase().endsWith('.pdf') || bytes.length < 5 || bytes.length > 10_000_000 || bytes.subarray(0, 4).toString() !== '%PDF') return send(res, 400, { error: 'Upload a valid PDF question paper smaller than 10 MB.' }); fs.mkdirSync(paperDir, { recursive: true }); const file = `${crypto.randomUUID()}.pdf`; fs.writeFileSync(path.join(paperDir, file), bytes); logActivity(user, 'question_paper_uploaded', `Uploaded PDF question paper: ${String(fileName).slice(0, 120)}`); return send(res, 201, { url: `/papers/${file}`, fileName: String(fileName).slice(0, 120) }); }
    if (url.pathname === '/api/attempts' && req.method === 'GET') { const user = authenticated(req); if (!user || !['teacher', 'admin'].includes(user.role)) return send(res, 403, { error: 'Teacher or administrator access required.' }); return send(res, 200, { attempts: db.attempts.slice(0, 100) }); }
    if (url.pathname === '/api/attempts' && req.method === 'POST') { const user = authenticated(req); if (!user || user.role !== 'student') return send(res, 403, { error: 'Only a signed-in student can submit an assessment result.' }); const { exam, score, correct, total, integrityEvents } = await readBody(req); if (!String(exam || '').trim() || !Number.isFinite(Number(score)) || !Number.isFinite(Number(total))) return send(res, 400, { error: 'Invalid assessment result.' }); const events = Math.max(0, Number(integrityEvents) || 0); const attempt = { id: crypto.randomUUID(), studentId: user.id, student: user.name, exam: String(exam).slice(0, 150), score: Math.max(0, Math.min(100, Math.round(Number(score)))), correct: Math.max(0, Number(correct) || 0), total: Math.max(1, Number(total)), integrityEvents: events, integrityScore: Math.max(0, 100 - events * 10), at: new Date().toISOString() }; db.attempts.unshift(attempt); db.attempts = db.attempts.slice(0, 5000); logActivity(user, 'assessment_submitted', `Submitted ${attempt.exam}: ${attempt.score}% with integrity score ${attempt.integrityScore}/100`); return send(res, 201, { attempt }); }
    if (url.pathname === '/api/activity' && req.method === 'POST') { const user = authenticated(req); if (!user) return send(res, 401, { error: 'Sign in required.' }); const { type, message } = await readBody(req); if (!String(type || '').trim() || !String(message || '').trim()) return send(res, 400, { error: 'Activity type and message are required.' }); logActivity(user, String(type).slice(0, 50), String(message).slice(0, 200)); return send(res, 201, { message: 'Activity logged.' }); }
    if (url.pathname === '/api/logout' && req.method === 'POST') { const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, ''); const user = authenticated(req); if (user) logActivity(user, 'sign_out', 'Signed out of the portal'); delete db.sessions[token]; saveDb(); return send(res, 200, { message: 'Signed out.' }); }
    if (url.pathname.startsWith('/api/')) return send(res, 404, { error: 'Endpoint not found.' });
    if (url.pathname.startsWith('/papers/')) { const file = path.resolve(paperDir, `.${url.pathname.replace('/papers', '')}`); if (!file.startsWith(paperDir)) { res.writeHead(403); return res.end('Forbidden'); } return fs.readFile(file, (error, data) => { if (error) { res.writeHead(404); return res.end('Not found'); } res.writeHead(200, { 'Content-Type': 'application/pdf', 'Cache-Control': 'no-store' }); res.end(data); }); }
    const requested = url.pathname === '/' ? '/index.html' : decodeURIComponent(url.pathname); const file = path.resolve(root, `.${requested}`);
    if (!file.startsWith(root)) { res.writeHead(403); return res.end('Forbidden'); }
    fs.readFile(file, (error, data) => { if (error) { res.writeHead(error.code === 'ENOENT' ? 404 : 500); return res.end('Not found'); } res.writeHead(200, { 'Content-Type': types[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store, max-age=0' }); res.end(data); });
  } catch (error) { send(res, 400, { error: error.message || 'Request could not be processed.' }); }
});
const port = Number(process.env.PORT || 8080);
server.listen(port, '0.0.0.0', () => console.log(`Examora is running on port ${port}`));
