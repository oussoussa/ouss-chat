// OussChat — WeChat-style messaging app (MVP): accounts, contacts, 1:1 chat, groups, Moments feed, mini-apps launcher. Payments postponed.
const express = require("express");
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: "*" } });
app.use(express.json({ limit: "100kb" }));
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:");
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  next();
});
app.use(express.static(path.join(__dirname, "public")));

// Rate limiting + brute-force lockout
const hits = new Map();
function rateLimit(windowMs, max) {
  return (req, res, next) => {
    const key = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "?") + ":" + req.path;
    const now = Date.now();
    const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
    arr.push(now); hits.set(key, arr);
    if (arr.length > max) return res.status(429).json({ error: "too_many_requests" });
    next();
  };
}
const loginFails = new Map();
function loginGuard(req, res, next) {
  const key = String(req.body?.username || "");
  const rec = loginFails.get(key);
  if (rec && rec.count >= 5 && Date.now() - rec.at < 15 * 60 * 1000) return res.status(429).json({ error: "account_locked" });
  next();
}

const DATA_DIR = process.env.DATA_DIR || __dirname;
const DB_FILE = path.join(DATA_DIR, "data.json");
let db = { users: {}, messages: [], moments: [] };
try { db = JSON.parse(fs.readFileSync(DB_FILE, "utf8")); } catch {}
function save() { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(DB_FILE, JSON.stringify(db)); } catch {} }

function hash(pw, salt) { return crypto.scryptSync(pw, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString("hex"); }
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString("hex");
function tokenFor(u) {
  const exp = Date.now() + 7 * 24 * 3600 * 1000;
  const payload = Buffer.from(JSON.stringify({ id: u.id, exp })).toString("base64url");
  const sig = crypto.createHmac("sha256", SECRET).update(payload + ":" + u.pwHash).digest("base64url");
  return payload + "." + sig;
}
function verifyToken(t) {
  try {
    const [payload, sig] = String(t || "").split(".");
    const { id, exp } = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (Date.now() > exp) return null;
    const u = db.users[id];
    if (!u) return null;
    const expected = crypto.createHmac("sha256", SECRET).update(payload + ":" + u.pwHash).digest("base64url");
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    return u;
  } catch { return null; }
}
function publicUser(u) {
  const v = u.verif || {};
  return { id: u.id, username: u.username, name: u.name, avatar: u.avatar || "🙂", bio: u.bio || "",
    verified: v.id === "approved", verif: { email: !!v.email, phone: !!v.phone, id: v.id || "none" } };
}

// --- Account verification: email code, phone code, ID card review ---
const nodemailer = require("nodemailer");
let mailer = null;
if (process.env.SMTP_HOST && process.env.SMTP_USER && process.env.SMTP_PASS) {
  mailer = nodemailer.createTransport({ host: process.env.SMTP_HOST, port: Number(process.env.SMTP_PORT || 587), secure: false, auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } });
}
function makeCode() { return String(crypto.randomInt(100000, 1000000)); }
function storeCode(u, kind, code) {
  u.codes = u.codes || {};
  u.codes[kind] = { hash: crypto.createHash("sha256").update(code + u.salt).digest("hex"), exp: Date.now() + 10 * 60 * 1000, tries: 0 };
  save();
}
function checkCode(u, kind, code) {
  const c = u.codes?.[kind];
  if (!c || Date.now() > c.exp || c.tries >= 5) return false;
  c.tries++;
  const ok = crypto.createHash("sha256").update(String(code || "") + u.salt).digest("hex") === c.hash;
  if (ok) delete u.codes[kind];
  save();
  return ok;
}

app.post("/api/verify/email/start", auth, rateLimit(60000, 5), async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "invalid_email" });
  req.user.email = email;
  const code = makeCode(); storeCode(req.user, "email", code);
  if (mailer) {
    try { await mailer.sendMail({ from: process.env.SMTP_FROM || process.env.SMTP_USER, to: email, subject: "رمز توثيق OussChat", text: "رمز التوثيق الخاص بك: " + code + "\nصالح لمدة 10 دقائق." }); }
    catch { return res.status(502).json({ error: "mail_failed" }); }
    return res.json({ ok: true, sent: true });
  }
  res.json({ ok: true, sent: false, note: "email_sending_not_configured" });
});
app.post("/api/verify/email/confirm", auth, (req, res) => {
  if (!checkCode(req.user, "email", req.body?.code)) return res.status(400).json({ error: "bad_code" });
  req.user.verif = req.user.verif || {}; req.user.verif.email = true; save();
  res.json({ ok: true, user: publicUser(req.user) });
});

app.post("/api/verify/phone/start", auth, rateLimit(60000, 5), async (req, res) => {
  const phone = String(req.body?.phone || "").replace(/[\s-]/g, "");
  if (!/^\+213[567]\d{8}$/.test(phone)) return res.status(400).json({ error: "invalid_phone" });
  req.user.phone = phone;
  const code = makeCode(); storeCode(req.user, "phone", code);
  if (process.env.SMS_WEBHOOK_URL) {
    try { await fetch(process.env.SMS_WEBHOOK_URL, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ to: phone, text: "رمز توثيق OussChat: " + code }) }); }
    catch { return res.status(502).json({ error: "sms_failed" }); }
    return res.json({ ok: true, sent: true });
  }
  res.json({ ok: true, sent: false, note: "sms_sending_not_configured" });
});
app.post("/api/verify/phone/confirm", auth, (req, res) => {
  if (!checkCode(req.user, "phone", req.body?.code)) return res.status(400).json({ error: "bad_code" });
  req.user.verif = req.user.verif || {}; req.user.verif.phone = true; save();
  res.json({ ok: true, user: publicUser(req.user) });
});

app.post("/api/verify/id/upload", express.json({ limit: "3mb" }), auth, rateLimit(60000, 3), (req, res) => {
  const img = String(req.body?.image || "");
  const m = img.match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return res.status(400).json({ error: "invalid_image" });
  const buf = Buffer.from(m[2], "base64");
  if (buf.length > 2 * 1024 * 1024) return res.status(400).json({ error: "image_too_large" });
  const dir = path.join(DATA_DIR, "ids");
  fs.mkdirSync(dir, { recursive: true });
  const file = req.user.id + "-" + Date.now() + "." + (m[1] === "jpeg" ? "jpg" : m[1]);
  fs.writeFileSync(path.join(dir, file), buf);
  req.user.verif = req.user.verif || {};
  req.user.verif.id = "pending"; req.user.idFile = file;
  save();
  res.json({ ok: true, status: "pending" });
});

function adminOnly(req, res, next) {
  if (!process.env.ADMIN_KEY || req.headers["x-admin-key"] !== process.env.ADMIN_KEY) return res.status(403).json({ error: "forbidden" });
  next();
}
app.get("/api/admin/id/pending", adminOnly, (req, res) => {
  res.json({ pending: Object.values(db.users).filter(u => u.verif?.id === "pending").map(u => ({ username: u.username, name: u.name, file: u.idFile })) });
});
app.post("/api/admin/id/decide", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u) return res.status(404).json({ error: "not_found" });
  u.verif.id = req.body?.approve ? "approved" : "rejected";
  save(); res.json({ ok: true, status: u.verif.id });
});
function auth(req, res, next) {
  const u = verifyToken((req.headers.authorization || "").replace("Bearer ", ""));
  if (!u) return res.status(401).json({ error: "unauthorized" });
  req.user = u; next();
}

app.get("/health", (req, res) => res.json({ ok: true }));

// Algeria-only access: check country from proxy header or IP lookup
const geoCache = {};
async function isAlgeria(req) {
  const cc = req.headers["cf-ipcountry"] || req.headers["x-vercel-ip-country"];
  if (cc) return cc === "DZ";
  const ip = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim().replace("::ffff:", "");
  if (!ip || ip === "127.0.0.1" || ip.startsWith("192.168.") || ip.startsWith("10.")) return true;
  if (geoCache[ip] !== undefined) return geoCache[ip];
  try {
    const r = await fetch("http://ip-api.com/json/" + ip + "?fields=countryCode");
    const j = await r.json();
    geoCache[ip] = j.countryCode === "DZ";
    return geoCache[ip];
  } catch { return true; }
}
async function algeriaOnly(req, res, next) {
  if (await isAlgeria(req)) return next();
  res.status(403).json({ error: "algeria_only" });
}

app.post("/api/register", rateLimit(60000, 10), algeriaOnly, (req, res) => {
  const { username, password, name } = req.body || {};
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || "")) return res.status(400).json({ error: "invalid_username" });
  if (!password || password.length < 6) return res.status(400).json({ error: "weak_password" });
  if (db.users[username]) return res.status(409).json({ error: "username_taken" });
  const salt = crypto.randomBytes(16).toString("hex");
  const u = { id: username, username, name: (name || username).slice(0, 40), salt, pwHash: hash(password, salt), contacts: [], groups: [], createdAt: Date.now() };
  db.users[username] = u; save();
  res.json({ token: tokenFor(u), user: publicUser(u) });
});

app.post("/api/login", rateLimit(60000, 20), loginGuard, algeriaOnly, (req, res) => {
  const { username, password } = req.body || {};
  const u = db.users[username || ""];
  const ok = u && crypto.timingSafeEqual(Buffer.from(hash(password || "", u.salt)), Buffer.from(u.pwHash));
  if (!ok) {
    const rec = loginFails.get(username || "") || { count: 0, at: 0 };
    rec.count++; rec.at = Date.now(); loginFails.set(username || "", rec);
    return res.status(401).json({ error: "bad_credentials" });
  }
  loginFails.delete(username || "");
  res.json({ token: tokenFor(u), user: publicUser(u) });
});

app.get("/api/me", auth, (req, res) => res.json({ user: publicUser(req.user), contacts: req.user.contacts.map(id => db.users[id] && publicUser(db.users[id])).filter(Boolean) }));
app.get("/api/search", auth, (req, res) => {
  const q = String(req.query.q || "").toLowerCase();
  const found = Object.values(db.users).filter(u => u.id !== req.user.id && (u.username.includes(q) || u.name.toLowerCase().includes(q))).slice(0, 20).map(publicUser);
  res.json({ users: found });
});
app.post("/api/contacts/add", auth, (req, res) => {
  const target = db.users[String(req.body?.username || "")];
  if (!target) return res.status(404).json({ error: "not_found" });
  if (!req.user.contacts.includes(target.id)) req.user.contacts.push(target.id);
  if (!target.contacts.includes(req.user.id)) target.contacts.push(req.user.id);
  save(); res.json({ ok: true });
});

app.get("/api/chats", auth, (req, res) => {
  const mine = db.messages.filter(m => m.from === req.user.id || m.to === req.user.id);
  const peers = {};
  for (const m of mine) { const p = m.from === req.user.id ? m.to : m.from; if (!peers[p] || peers[p].at < m.at) peers[p] = m; }
  res.json({ chats: Object.entries(peers).map(([id, m]) => ({ user: db.users[id] ? publicUser(db.users[id]) : { id, name: id }, last: m.text, at: m.at })).sort((a, b) => b.at - a.at) });
});
app.get("/api/messages/:peer", auth, (req, res) => {
  const peer = req.params.peer;
  res.json({ messages: db.messages.filter(m => (m.from === req.user.id && m.to === peer) || (m.from === peer && m.to === req.user.id)).slice(-200) });
});

app.get("/api/moments", auth, (req, res) => {
  const visible = new Set([req.user.id, ...req.user.contacts]);
  res.json({ moments: db.moments.filter(m => visible.has(m.from)).slice(-50).reverse().map(m => ({ ...m, user: db.users[m.from] ? publicUser(db.users[m.from]) : { name: m.from } })) });
});
app.post("/api/moments", auth, (req, res) => {
  const text = String(req.body?.text || "").slice(0, 500);
  if (!text) return res.status(400).json({ error: "empty" });
  const m = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, text, likes: [], at: Date.now() };
  db.moments.push(m); save(); res.json({ ok: true, moment: m });
});
app.post("/api/moments/:id/like", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: "not_found" });
  if (!m.likes.includes(req.user.id)) m.likes.push(req.user.id);
  save(); res.json({ ok: true, likes: m.likes.length });
});

// Real-time messaging
io.use((socket, next) => {
  const u = verifyToken(socket.handshake.auth?.token || "");
  if (!u) return next(new Error("unauthorized"));
  socket.user = u; next();
});
io.on("connection", (socket) => {
  socket.join("u:" + socket.user.id);
  socket.on("send", ({ to, text }) => {
    const target = db.users[String(to || "")];
    const clean = String(text || "").slice(0, 2000);
    if (!target || !clean) return;
    const m = { id: crypto.randomBytes(6).toString("hex"), from: socket.user.id, to: target.id, text: clean, at: Date.now() };
    db.messages.push(m); save();
    io.to("u:" + target.id).emit("message", m);
    socket.emit("message", m);
  });
  socket.on("typing", ({ to }) => io.to("u:" + String(to || "")).emit("typing", { from: socket.user.id }));
});

server.listen(process.env.PORT || 3000, () => console.log("OussChat listening"));
