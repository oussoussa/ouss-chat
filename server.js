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
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://accounts.google.com https://connect.facebook.net; style-src 'self' 'unsafe-inline' https://accounts.google.com; connect-src 'self' ws: wss: https://accounts.google.com https://graph.facebook.com; frame-src https://accounts.google.com https://www.facebook.com https://www.openstreetmap.org; img-src 'self' data: https:");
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

// --- Cash wallet (DZD) with BaridiMob manual settlement ---
// BaridiMob has no public third-party API; top-ups/withdrawals settle via Algérie Poste CCP with admin confirmation.
db.ledger = db.ledger || [];
function walletOf(u) { u.wallet = u.wallet || { balance: 0 }; return u.wallet; }
function addLedger(u, type, amount, note, status) {
  const e = { id: crypto.randomBytes(6).toString("hex"), user: u.id, type, amount, note: note || "", status: status || "done", at: Date.now() };
  db.ledger.push(e); return e;
}
app.get("/api/wallet", auth, (req, res) => {
  const w = walletOf(req.user);
  res.json({ balance: w.balance, currency: "DZD", ledger: db.ledger.filter(e => e.user === req.user.id).slice(-50).reverse() });
});
app.post("/api/wallet/topup", auth, rateLimit(60000, 5), (req, res) => {
  const amount = Number(req.body?.amount);
  const ref = String(req.body?.baridiRef || "").trim();
  if (!amount || amount < 100 || amount > 100000) return res.status(400).json({ error: "invalid_amount" });
  if (!ref || ref.length < 4) return res.status(400).json({ error: "missing_baridi_ref" });
  const e = addLedger(req.user, "topup_request", amount, "BaridiMob ref: " + ref.slice(0, 60), "pending");
  save(); res.json({ ok: true, entry: e, note: "سيُضاف الرصيد بعد تأكيد الدفع عبر بريدي موب" });
});
app.post("/api/wallet/pin/set", auth, rateLimit(60000, 5), (req, res) => {
  const pin = String(req.body?.pin || "");
  if (!/^\d{4,6}$/.test(pin)) return res.status(400).json({ error: "invalid_pin" });
  const w = walletOf(req.user);
  w.pinHash = crypto.createHash("sha256").update(pin + req.user.salt).digest("hex");
  w.pinFails = 0; save();
  res.json({ ok: true });
});
function checkPin(req, res) {
  const w = walletOf(req.user);
  if (!w.pinHash) { res.status(400).json({ error: "pin_not_set" }); return false; }
  if ((w.pinFails || 0) >= 5) { res.status(429).json({ error: "wallet_locked" }); return false; }
  const ok = crypto.createHash("sha256").update(String(req.body?.pin || "") + req.user.salt).digest("hex") === w.pinHash;
  if (!ok) { w.pinFails = (w.pinFails || 0) + 1; save(); res.status(401).json({ error: "bad_pin" }); return false; }
  w.pinFails = 0; save(); return true;
}
app.post("/api/wallet/transfer", auth, rateLimit(60000, 20), (req, res) => {
  if (!checkPin(req, res)) return;
  const amount = Number(req.body?.amount);
  const target = db.users[String(req.body?.to || "")];
  if (!target || target.id === req.user.id) return res.status(400).json({ error: "invalid_recipient" });
  if (!amount || amount < 10) return res.status(400).json({ error: "invalid_amount" });
  const w = walletOf(req.user);
  if (w.balance < amount) return res.status(400).json({ error: "insufficient_balance" });
  w.balance -= amount; walletOf(target).balance += amount;
  addLedger(req.user, "transfer_out", -amount, "إلى " + target.username);
  addLedger(target, "transfer_in", amount, "من " + req.user.username);
  save(); res.json({ ok: true, balance: w.balance });
});
app.post("/api/wallet/withdraw", auth, rateLimit(60000, 5), (req, res) => {
  if (!checkPin(req, res)) return;
  if (req.user.verif?.id !== "approved") return res.status(403).json({ error: "id_verification_required" });
  const amount = Number(req.body?.amount);
  const ccp = String(req.body?.ccp || "").replace(/\s/g, "");
  if (!amount || amount < 500) return res.status(400).json({ error: "invalid_amount" });
  if (!/^\d{10,20}$/.test(ccp)) return res.status(400).json({ error: "invalid_ccp" });
  const w = walletOf(req.user);
  if (w.balance < amount) return res.status(400).json({ error: "insufficient_balance" });
  w.balance -= amount;
  const e = addLedger(req.user, "withdraw_request", -amount, "CCP: " + ccp, "pending");
  save(); res.json({ ok: true, entry: e, balance: w.balance });
});
app.get("/api/admin/wallet/pending", adminOnly, (req, res) => {
  res.json({ pending: db.ledger.filter(e => e.status === "pending") });
});
app.post("/api/admin/wallet/decide", adminOnly, (req, res) => {
  const e = db.ledger.find(x => x.id === String(req.body?.id || ""));
  if (!e || e.status !== "pending") return res.status(404).json({ error: "not_found" });
  const u = db.users[e.user];
  if (req.body?.approve) {
    e.status = "done";
    if (e.type === "topup_request") walletOf(u).balance += e.amount;
  } else {
    e.status = "rejected";
    if (e.type === "withdraw_request") walletOf(u).balance += Math.abs(e.amount);
  }
  save(); res.json({ ok: true, entry: e });
});

// --- Orders & delivery: escrow hold, two-party confirmation, map points ---
db.orders = db.orders || [];
app.post("/api/orders", auth, rateLimit(60000, 10), (req, res) => {
  if (!checkPin(req, res)) return;
  const post = db.moments.find(m => m.id === String(req.body?.postId || "") && m.category === "commercial");
  if (!post) return res.status(404).json({ error: "post_not_found" });
  if (post.from === req.user.id) return res.status(400).json({ error: "own_post" });
  const amount = Number(req.body?.amount);
  if (!amount || amount < 100) return res.status(400).json({ error: "invalid_amount" });
  const lat = Number(req.body?.lat), lng = Number(req.body?.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < 18 || lat > 37.5 || lng < -9 || lng > 12) return res.status(400).json({ error: "delivery_point_required" });
  const w = walletOf(req.user);
  if (w.balance < amount) return res.status(400).json({ error: "insufficient_balance" });
  w.balance -= amount; // escrow hold until both parties confirm
  const order = { id: crypto.randomBytes(6).toString("hex"), postId: post.id, buyer: req.user.id, seller: post.from, amount,
    productLocation: post.location, deliveryLocation: { lat: Math.round(lat * 1e6) / 1e6, lng: Math.round(lng * 1e6) / 1e6, label: String(req.body?.placeLabel || "").slice(0, 80) },
    status: "pending_seller", sellerConfirmed: false, buyerConfirmed: false, at: Date.now() };
  db.orders.push(order);
  addLedger(req.user, "escrow_hold", -amount, "طلب " + order.id);
  save(); res.json({ ok: true, order, balance: w.balance });
});
app.get("/api/orders", auth, (req, res) => {
  res.json({ orders: db.orders.filter(o => o.buyer === req.user.id || o.seller === req.user.id).slice(-30).reverse().map(o => ({ ...o, post: db.moments.find(m => m.id === o.postId) || null })) });
});
app.post("/api/orders/:id/confirm-seller", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && x.seller === req.user.id);
  if (!o || o.status !== "pending_seller") return res.status(400).json({ error: "invalid_state" });
  o.sellerConfirmed = true; o.status = "shipped"; save();
  res.json({ ok: true, order: o });
});
app.post("/api/orders/:id/confirm-buyer", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && x.buyer === req.user.id);
  if (!o || o.status !== "shipped") return res.status(400).json({ error: "invalid_state" });
  o.buyerConfirmed = true; o.status = "delivered";
  walletOf(db.users[o.seller]).balance += o.amount; // release escrow only after both confirmations
  addLedger(db.users[o.seller], "sale_received", o.amount, "طلب " + o.id);
  save(); res.json({ ok: true, order: o });
});
app.post("/api/orders/:id/cancel", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && (x.buyer === req.user.id || x.seller === req.user.id));
  if (!o || o.status !== "pending_seller") return res.status(400).json({ error: "invalid_state" });
  o.status = "cancelled";
  walletOf(db.users[o.buyer]).balance += o.amount; // refund escrow
  addLedger(db.users[o.buyer], "escrow_refund", o.amount, "طلب " + o.id);
  save(); res.json({ ok: true, order: o });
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
app.get("/api/config-public", (req, res) => res.json({ googleClientId: process.env.GOOGLE_CLIENT_ID || "", fbAppId: process.env.FB_APP_ID || "" }));

// Social sign-in: Google ID token + Facebook access token (verified server-side)
function socialUser(provider, providerId, email, name) {
  let u = Object.values(db.users).find(x => x.social?.[provider] === providerId) || (email && Object.values(db.users).find(x => x.email === email));
  if (!u) {
    let username = (email ? email.split("@")[0] : provider + providerId).replace(/[^a-zA-Z0-9_]/g, "").slice(0, 16) || (provider + providerId);
    if (db.users[username]) username = username.slice(0, 12) + crypto.randomBytes(2).toString("hex");
    const salt = crypto.randomBytes(16).toString("hex");
    u = { id: username, username, name: (name || username).slice(0, 40), salt, pwHash: hash(crypto.randomBytes(24).toString("hex"), salt), contacts: [], groups: [], social: {}, createdAt: Date.now() };
    db.users[username] = u;
  }
  u.social = u.social || {}; u.social[provider] = providerId;
  if (email) { u.email = email; u.verif = u.verif || {}; u.verif.email = true; }
  save();
  return u;
}
app.post("/api/auth/google", rateLimit(60000, 20), algeriaOnly, async (req, res) => {
  const idToken = String(req.body?.idToken || "");
  if (!idToken) return res.status(400).json({ error: "missing_token" });
  try {
    const r = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(idToken));
    const j = await r.json();
    if (!r.ok || !j.sub) return res.status(401).json({ error: "invalid_google_token" });
    if (process.env.GOOGLE_CLIENT_ID && j.aud !== process.env.GOOGLE_CLIENT_ID) return res.status(401).json({ error: "invalid_google_token" });
    const u = socialUser("google", j.sub, j.email, j.name);
    res.json({ token: tokenFor(u), user: publicUser(u) });
  } catch { res.status(502).json({ error: "google_unreachable" }); }
});
app.post("/api/auth/facebook", rateLimit(60000, 20), algeriaOnly, async (req, res) => {
  const accessToken = String(req.body?.accessToken || "");
  if (!accessToken) return res.status(400).json({ error: "missing_token" });
  try {
    const r = await fetch("https://graph.facebook.com/me?fields=id,name,email&access_token=" + encodeURIComponent(accessToken));
    const j = await r.json();
    if (!r.ok || !j.id) return res.status(401).json({ error: "invalid_facebook_token" });
    const u = socialUser("facebook", j.id, j.email, j.name);
    res.json({ token: tokenFor(u), user: publicUser(u) });
  } catch { res.status(502).json({ error: "facebook_unreachable" }); }
});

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
const QRCode = require("qrcode");
app.get("/api/qr/:username", (req, res, next) => { if (req.query.t) req.headers.authorization = "Bearer " + req.query.t; next(); }, auth, async (req, res) => {
  const target = db.users[String(req.params.username || "")];
  if (!target) return res.status(404).json({ error: "not_found" });
  const base = process.env.PUBLIC_URL || (req.protocol + "://" + req.get("host"));
  try {
    const svg = await QRCode.toString(base + "/?add=" + target.username, { type: "svg", margin: 1, width: 260 });
    res.type("image/svg+xml").send(svg);
  } catch { res.status(500).json({ error: "qr_failed" }); }
});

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
  res.json({ chats: Object.entries(peers).map(([id, m]) => ({ user: db.users[id] ? publicUser(db.users[id]) : { id, name: id }, last: m.kind === "image" ? "🖼️ صورة" : m.kind === "voice" ? "🎤 رسالة صوتية" : m.text, at: m.at, unread: db.messages.filter(x => x.from === id && x.to === req.user.id && !x.read).length })).sort((a, b) => b.at - a.at) });
});
app.get("/api/messages/:peer", auth, (req, res) => {
  const peer = req.params.peer;
  res.json({ messages: db.messages.filter(m => (m.from === req.user.id && m.to === peer) || (m.from === peer && m.to === req.user.id)).slice(-200) });
});

const MOMENT_CATEGORIES = ["commercial", "entertainment", "news"];
app.get("/api/moments", auth, (req, res) => {
  const visible = new Set([req.user.id, ...req.user.contacts]);
  const cat = MOMENT_CATEGORIES.includes(req.query.category) ? req.query.category : null;
  res.json({ moments: db.moments.filter(m => visible.has(m.from) && (!cat || (m.category || "entertainment") === cat)).slice(-50).reverse().map(m => ({ ...m, user: db.users[m.from] ? publicUser(db.users[m.from]) : { name: m.from } })) });
});
app.post("/api/moments", express.json({ limit: "3mb" }), auth, (req, res) => {
  const text = String(req.body?.text || "").slice(0, 500);
  if (!text) return res.status(400).json({ error: "empty" });
  const category = MOMENT_CATEGORIES.includes(req.body?.category) ? req.body.category : "entertainment";
  const m = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, text, category, likes: [], at: Date.now() };
  if (category === "commercial") {
    // Strict commercial rules: verified seller identity + product photo + clear map point in Algeria
    if (req.user.verif?.id !== "approved") return res.status(403).json({ error: "seller_id_required", note: "النشر التجاري يتطلب توثيق الهوية" });
    const img = String(req.body?.image || "").match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
    if (!img) return res.status(400).json({ error: "product_photo_required", note: "أرفق صورة السلعة" });
    const buf = Buffer.from(img[2], "base64");
    if (buf.length > 2 * 1024 * 1024) return res.status(400).json({ error: "image_too_large" });
    const lat = Number(req.body?.lat), lng = Number(req.body?.lng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < 18 || lat > 37.5 || lng < -9 || lng > 12) return res.status(400).json({ error: "map_point_required", note: "حدّد نقطة واضحة على الخريطة داخل الجزائر" });
    const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
    const file = "prod-" + crypto.randomBytes(8).toString("hex") + "." + img[1].replace("jpeg", "jpg");
    fs.writeFileSync(path.join(dir, file), buf);
    m.image = file;
    m.location = { lat: Math.round(lat * 1e6) / 1e6, lng: Math.round(lng * 1e6) / 1e6, label: String(req.body?.placeLabel || "").slice(0, 80) };
    m.sellerVerified = true;
  }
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
const online = new Set();
io.on("connection", (socket) => {
  socket.join("u:" + socket.user.id);
  online.add(socket.user.id);
  io.emit("presence", { user: socket.user.id, online: true });
  socket.on("disconnect", () => { online.delete(socket.user.id); io.emit("presence", { user: socket.user.id, online: false }); });
  socket.on("send", ({ to, text, kind, media, replyTo }) => {
    const target = db.users[String(to || "")];
    if (!target) return;
    const k = ["text", "image", "voice"].includes(kind) ? kind : "text";
    const clean = String(text || "").slice(0, 2000);
    let mediaFile = null;
    if (k !== "text") {
      const m = String(media || "").match(/^data:(image\/(jpeg|png|webp)|audio\/(webm|ogg|mp4));base64,([A-Za-z0-9+/=]+)$/);
      if (!m) return;
      const buf = Buffer.from(m[4], "base64");
      if (buf.length > 2 * 1024 * 1024) return;
      const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
      const ext = m[1].split("/")[1].replace("jpeg", "jpg");
      mediaFile = crypto.randomBytes(8).toString("hex") + "." + ext;
      fs.writeFileSync(path.join(dir, mediaFile), buf);
    } else if (!clean) return;
    const msg = { id: crypto.randomBytes(6).toString("hex"), from: socket.user.id, to: target.id, kind: k, text: clean, media: mediaFile, replyTo: replyTo || null, read: false, edited: false, at: Date.now() };
    db.messages.push(msg); save();
    io.to("u:" + target.id).emit("message", msg);
    socket.emit("message", msg);
  });
  socket.on("read", ({ peer }) => {
    let changed = false;
    for (const m of db.messages) if (m.from === peer && m.to === socket.user.id && !m.read) { m.read = true; changed = true; }
    if (changed) { save(); io.to("u:" + String(peer || "")).emit("read", { by: socket.user.id }); }
  });
  socket.on("edit", ({ id, text }) => {
    const m = db.messages.find(x => x.id === id && x.from === socket.user.id);
    if (!m || m.kind !== "text") return;
    m.text = String(text || "").slice(0, 2000); m.edited = true; save();
    io.to("u:" + m.to).emit("edited", m); socket.emit("edited", m);
  });
  socket.on("delete", ({ id }) => {
    const i = db.messages.findIndex(x => x.id === id && x.from === socket.user.id);
    if (i < 0) return;
    const [m] = db.messages.splice(i, 1); save();
    io.to("u:" + m.to).emit("deleted", { id }); socket.emit("deleted", { id });
  });
  socket.on("typing", ({ to }) => io.to("u:" + String(to || "")).emit("typing", { from: socket.user.id }));
});

app.get("/api/media/:file", (req, res) => {
  const f = path.basename(String(req.params.file || ""));
  const p = path.join(DATA_DIR, "media", f);
  if (!fs.existsSync(p)) return res.status(404).send("not_found");
  res.sendFile(p);
});
app.get("/api/presence", auth, (req, res) => res.json({ online: [...online] }));

// --- Precise 5-star ratings per person (Bayesian weighted average, anti-manipulation) ---
db.ratings = db.ratings || [];
function ratingSummary(username) {
  const rs = db.ratings.filter(r => r.to === username);
  const priorMean = 3.5, priorWeight = 5; // Bayesian prior: stabilizes small samples
  let sum = priorMean * priorWeight, wsum = priorWeight;
  const dist = { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };
  for (const r of rs) { sum += r.stars * r.weight; wsum += r.weight; dist[r.stars]++; }
  return { average: Math.round((sum / wsum) * 10) / 10, count: rs.length, distribution: dist };
}
function ratingEligibility(fromId, toId) {
  const tx = db.ledger.some(e => e.status === "done" && ((e.type === "transfer_out" && e.user === fromId) || (e.type === "transfer_in" && e.user === fromId)));
  const msgs = db.messages.filter(m => (m.from === fromId && m.to === toId) || (m.from === toId && m.to === fromId)).length;
  if (tx) return { eligible: true, weight: 3, basis: "transaction" };
  if (msgs >= 20) return { eligible: true, weight: 1, basis: "conversation" };
  return { eligible: false, weight: 0, basis: "none" };
}
app.post("/api/ratings", auth, rateLimit(60000, 10), (req, res) => {
  const to = db.users[String(req.body?.to || "")];
  const stars = Number(req.body?.stars);
  if (!to || to.id === req.user.id) return res.status(400).json({ error: "invalid_target" });
  if (!Number.isInteger(stars) || stars < 1 || stars > 5) return res.status(400).json({ error: "invalid_stars" });
  const elig = ratingEligibility(req.user.id, to.id);
  if (!elig.eligible) return res.status(403).json({ error: "not_eligible", note: "قيّم بعد معاملة مالية أو 20 رسالة متبادلة" });
  const existing = db.ratings.find(r => r.from === req.user.id && r.to === to.id);
  if (existing) { existing.stars = stars; existing.weight = elig.weight; existing.at = Date.now(); }
  else db.ratings.push({ from: req.user.id, to: to.id, stars, weight: elig.weight, at: Date.now() });
  save();
  res.json({ ok: true, summary: ratingSummary(to.id) });
});
app.get("/api/ratings/:username", auth, (req, res) => {
  const target = db.users[String(req.params.username || "")];
  if (!target) return res.status(404).json({ error: "not_found" });
  const mine = db.ratings.find(r => r.from === req.user.id && r.to === target.id);
  res.json({ summary: ratingSummary(target.id), trust: trustView(target), myRating: mine ? mine.stars : null, eligibility: ratingEligibility(req.user.id, target.id) });
});

// Hidden trust engine: the real rating service. Raw score/formula never leave the server;
// users only see stars and a tier derived from verified behaviour.
function computeTrust(u) {
  let score = 0;
  const v = u.verif || {};
  if (v.email) score += 50;
  if (v.phone) score += 100;
  if (v.id === "approved") score += 250;
  const doneTx = db.ledger.filter(e => e.user === u.id && e.status === "done" && (e.type.startsWith("transfer") || e.type === "topup_request" || e.type === "withdraw_request")).length;
  score += Math.min(doneTx * 10, 200);
  const rejected = db.ledger.filter(e => e.user === u.id && e.status === "rejected").length;
  score -= rejected * 20;
  const s = ratingSummary(u.id);
  score += (s.average / 5) * 300 * Math.min(s.count / 5, 1);
  const mine = db.messages.filter(m => m.from === u.id);
  const days = new Set(mine.map(m => new Date(m.at).toDateString())).size;
  score += Math.min(days * 5, 50);
  // responsiveness: median reply gap to incoming messages
  const gaps = [];
  const sorted = [...db.messages].sort((a, b) => a.at - b.at);
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i].from === u.id && sorted[i - 1].to === u.id) gaps.push(sorted[i].at - sorted[i - 1].at);
  }
  if (gaps.length) {
    gaps.sort((a, b) => a - b);
    const med = gaps[Math.floor(gaps.length / 2)];
    if (med < 5 * 60 * 1000) score += 100; else if (med < 3600 * 1000) score += 60; else if (med < 86400 * 1000) score += 25;
  }
  const ageDays = (Date.now() - (u.createdAt || Date.now())) / 86400000;
  score += Math.min(ageDays * 2, 50);
  return Math.max(0, Math.min(1000, Math.round(score)));
}
function trustView(u) {
  const score = computeTrust(u);
  const stars = score >= 800 ? 5 : score >= 600 ? 4.5 : score >= 450 ? 4 : score >= 320 ? 3.5 : score >= 200 ? 3 : score >= 100 ? 2 : 1;
  const tier = score >= 800 ? "ممتاز" : score >= 600 ? "موثوق جدًا" : score >= 450 ? "موثوق" : score >= 200 ? "جيد" : "جديد";
  return { stars, tier };
}

server.listen(process.env.PORT || 3000, () => console.log("OussChat listening"));
