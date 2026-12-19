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
app.disable("x-powered-by");
app.set("trust proxy", 1);
// Behind Cloudflare, the real visitor IP arrives in CF-Connecting-IP
app.use((req, res, next) => { if (req.headers["cf-connecting-ip"]) req.realIp = req.headers["cf-connecting-ip"]; next(); });
app.use(express.json({ limit: "100kb" }));
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Permissions-Policy", "camera=(self), microphone=(self), geolocation=(self), payment=(), usb=()");
  res.setHeader("Cross-Origin-Opener-Policy", "same-origin");
  res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
  res.setHeader("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://accounts.google.com https://connect.facebook.net; style-src 'self' 'unsafe-inline' https://accounts.google.com; connect-src 'self' ws: wss: https://accounts.google.com https://graph.facebook.com https://api.mymemory.translated.net; frame-src https://accounts.google.com https://www.facebook.com https://www.openstreetmap.org; img-src 'self' data: https:; object-src 'none'; base-uri 'self'; form-action 'self'");
  res.setHeader("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
  next();
});
// CSRF defence: state-changing API calls must come from our own origin when Origin is present
app.use("/api", (req, res, next) => {
  // Google's redirect-mode login legitimately POSTs cross-site from accounts.google.com
  if (req.path === "/auth/google/redirect") return next();
  if (req.method !== "GET" && req.headers.origin) {
    try { if (new URL(req.headers.origin).host !== req.headers.host) return res.status(403).json({ error: "bad_origin" }); } catch { return res.status(403).json({ error: "bad_origin" }); }
  }
  next();
});
// Global per-IP rate limit
const ipHits = new Map();
app.use("/api", (req, res, next) => {
  const ip = req.headers["cf-connecting-ip"] || req.ip || req.socket.remoteAddress || "?";
  const now = Date.now();
  const arr = (ipHits.get(ip) || []).filter(t => now - t < 60000);
  arr.push(now); ipHits.set(ip, arr);
  if (arr.length > 300) return res.status(429).json({ error: "rate_limited" });
  next();
});
// Performance: gzip compression + long-lived caching for static assets
const zlib = require("zlib");
app.use((req, res, next) => {
  if (!/gzip/.test(req.headers["accept-encoding"] || "") || req.method !== "GET") return next();
  const origSend = res.send.bind(res);
  res.send = (body) => {
    if (typeof body === "string" && body.length > 1024 && /text|json|javascript/.test(res.getHeader("Content-Type") || "")) {
      res.setHeader("Content-Encoding", "gzip");
      return origSend(zlib.gzipSync(body));
    }
    return origSend(body);
  };
  next();
});
app.use(express.static(path.join(__dirname, "public"), { maxAge: "7d", etag: true, setHeaders: (res, p) => { if (p.endsWith("index.html") || p.endsWith("sw.js")) res.setHeader("Cache-Control", "no-cache"); } }));

// Rate limiting + brute-force lockout
const hits = new Map();
function rateLimit(windowMs, max) {
  return (req, res, next) => {
    const key = (req.headers["cf-connecting-ip"] || req.headers["x-forwarded-for"] || req.socket.remoteAddress || "?") + ":" + req.path;
    const now = Date.now();
    const arr = (hits.get(key) || []).filter(t => now - t < windowMs);
    arr.push(now); hits.set(key, arr);
    if (arr.length > max) return res.status(429).json({ error: "too_many_requests" });
    next();
  };
}
const loginFails = new Map();
function loginGuard(req, res, next) {
  const key = String(req.body?.username || req.body?.identifier || "");
  const rec = loginFails.get(key);
  if (rec && rec.count >= 5 && Date.now() - rec.at < 15 * 60 * 1000) return res.status(429).json({ error: "account_locked" });
  next();
}

const DATA_DIR = process.env.DATA_DIR || __dirname;
const DB_FILE = path.join(DATA_DIR, "data.json");
// Web Push notifications (VAPID): keys persist in DATA_DIR so subscriptions survive redeploys
const webpush = require("web-push");
const VAPID_FILE = path.join(DATA_DIR, "vapid.json");
let vapidKeys;
try { vapidKeys = JSON.parse(fs.readFileSync(VAPID_FILE, "utf8")); }
catch { vapidKeys = webpush.generateVAPIDKeys(); try { fs.writeFileSync(VAPID_FILE, JSON.stringify(vapidKeys)); } catch {} }
webpush.setVapidDetails("mailto:security@ousschat.app", vapidKeys.publicKey, vapidKeys.privateKey);
function pushTo(userId, title, body, url) {
  const u = db.users[userId]; if (!u?.pushSubs?.length) return;
  const payload = JSON.stringify({ title, body: String(body || "").slice(0, 120), url: url || "/" });
  u.pushSubs = u.pushSubs.filter(sub => {
    webpush.sendNotification(sub, payload).catch(err => { if (err.statusCode === 404 || err.statusCode === 410) { u.pushSubs = u.pushSubs.filter(s => s !== sub); save(); } });
    return true;
  });
}
// Private encrypted backups of the user database: daily snapshot in DATA_DIR/backups (keeps 14),
// ready to move to dedicated private storage (e.g. PostgreSQL/object storage) when the owner decides.
function backupDb() {
  try {
    const dir = path.join(DATA_DIR, "backups"); fs.mkdirSync(dir, { recursive: true });
    const stamp = new Date().toISOString().slice(0, 10);
    const file = path.join(dir, "backup-" + stamp + ".json.enc");
    if (!fs.existsSync(file) && fs.existsSync(DB_FILE)) fs.writeFileSync(file, encryptBuf(fs.readFileSync(DB_FILE)));
    const files = fs.readdirSync(dir).filter(f => f.startsWith("backup-")).sort();
    while (files.length > 14) fs.unlinkSync(path.join(dir, files.shift()));
  } catch {}
}
let db = { users: {}, messages: [], moments: [] };
try { db = JSON.parse(fs.readFileSync(DB_FILE, "utf8")); } catch {}
// Real database: when DATABASE_URL is set (PostgreSQL), state lives in PG (JSONB) with the
// local file kept as an instant backup. Without it, the atomic JSON file remains the store.
let pgPool = null, pgReady = false, pgSaveTimer = null;
async function initPg() {
  if (!process.env.DATABASE_URL) return;
  try {
    const { Pool } = require("pg");
    pgPool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: /sslmode=require|neon\.tech|supabase/.test(process.env.DATABASE_URL) ? { rejectUnauthorized: false } : undefined, max: 5 });
    await pgPool.query("CREATE TABLE IF NOT EXISTS app_state (id INT PRIMARY KEY, data JSONB NOT NULL, updated_at TIMESTAMPTZ DEFAULT now())");
    const r = await pgPool.query("SELECT data FROM app_state WHERE id = 1");
    if (r.rows[0]?.data) { db = r.rows[0].data; console.log("Loaded state from PostgreSQL"); }
    else { await pgPool.query("INSERT INTO app_state (id, data) VALUES (1, $1) ON CONFLICT (id) DO NOTHING", [JSON.stringify(db)]); console.log("Seeded PostgreSQL from local state"); }
    pgReady = true;
  } catch (e) { console.error("PostgreSQL unavailable, using file store:", e.message); pgPool = null; }
}
function pgSave() {
  if (!pgReady || !pgPool) return;
  clearTimeout(pgSaveTimer);
  pgSaveTimer = setTimeout(() => {
    pgPool.query("INSERT INTO app_state (id, data, updated_at) VALUES (1, $1, now()) ON CONFLICT (id) DO UPDATE SET data = $1, updated_at = now()", [JSON.stringify(db)]).catch(e => console.error("PG save failed:", e.message));
  }, 400);
}
function save() {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const tmp = DB_FILE + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(db));
    fs.renameSync(tmp, DB_FILE); // atomic: a crash mid-write can never corrupt the database
    try { fs.copyFileSync(DB_FILE, DB_FILE + ".bak"); } catch {}
  } catch {}
  pgSave();
}
// Security audit log (append-only)
function audit(event, detail) {
  try { fs.appendFileSync(path.join(DATA_DIR, "audit.log"), JSON.stringify({ at: new Date().toISOString(), event, detail }) + "\n"); } catch {}
}
// Encrypt sensitive files at rest (ID images) with AES-256-GCM
const ENC_KEY = crypto.createHash("sha256").update((process.env.SECRET || crypto.randomBytes(32).toString("hex")) + ":enc").digest();
function encryptBuf(buf) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", ENC_KEY, iv);
  const enc = Buffer.concat([c.update(buf), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), enc]);
}
function decryptBuf(buf) {
  const iv = buf.subarray(0, 12), tag = buf.subarray(12, 28), enc = buf.subarray(28);
  const d = crypto.createDecipheriv("aes-256-gcm", ENC_KEY, iv);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(enc), d.final()]);
}
// TOTP two-factor (RFC 6238)
function totpCode(secretHex, t = Date.now()) {
  const buf = Buffer.alloc(8); buf.writeBigUInt64BE(BigInt(Math.floor(t / 30000)));
  const h = crypto.createHmac("sha1", Buffer.from(secretHex, "hex")).update(buf).digest();
  const off = h[h.length - 1] & 0xf;
  return String(((h.readUInt32BE(off) & 0x7fffffff) % 1000000)).padStart(6, "0");
}
function totpValid(secretHex, code) {
  const c = String(code || "").padStart(6, "0");
  return [-30000, 0, 30000].some(d => { const v = totpCode(secretHex, Date.now() + d); return v.length === c.length && crypto.timingSafeEqual(Buffer.from(v), Buffer.from(c)); });
}

function hash(pw, salt) { return crypto.scryptSync(pw, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 }).toString("hex"); }
const SECRET = process.env.SECRET || crypto.randomBytes(32).toString("hex");
function tokenFor(u) {
  const exp = Date.now() + 7 * 24 * 3600 * 1000;
  const payload = Buffer.from(JSON.stringify({ id: u.id, exp, tv: u.tokenVersion || 0 })).toString("base64url");
  const sig = crypto.createHmac("sha256", SECRET).update(payload + ":" + u.pwHash).digest("base64url");
  return payload + "." + sig;
}
function verifyToken(t) {
  try {
    const [payload, sig] = String(t || "").split(".");
    const { id, exp, tv } = JSON.parse(Buffer.from(payload, "base64url").toString());
    if (Date.now() > exp) return null;
    const u = db.users[id];
    if (!u) return null;
    if ((tv || 0) !== (u.tokenVersion || 0)) return null; // revoked sessions die instantly
    const expected = crypto.createHmac("sha256", SECRET).update(payload + ":" + u.pwHash).digest("base64url");
    if (!crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) return null;
    return u;
  } catch { return null; }
}
function strongPassword(pw) {
  return typeof pw === "string" && pw.length >= 8 && /[a-zA-Z\u0600-\u06FF]/.test(pw) && /\d/.test(pw);
}
function privacyOf(u) {
  return { avatar: "contacts", online: "contacts", discoverable: true, messagesFrom: "contacts", readReceipts: true, locationShare: true, allowCalls: "contacts",
    showTrust: true, showTyping: true, lastSeen: "contacts", ghostMode: false, postsAudience: "contacts", showBusiness: true, ...(u.privacy || {}) };
}
// Every account has its own unique ID (ouss-XXXXXXXXXX) plus its QR code
function newAccountId() {
  let id;
  // The numeric range ouss-0000000001..ouss-0000010001 is reserved: 0000000001 is the owner's,
  // the next 10,000 are premium IDs kept for later sale — random IDs never fall into it
  do { id = "ouss-00" + String(crypto.randomInt(0, 100000000)).padStart(8, "0"); } // random IDs: digits only — two leading zeros + 8 random digits
  while (Object.values(db.users).some(x => x.accountId === id) || premiumIdValid(id));
  return id;
}
function premiumIdValid(id) {
  // Premium IDs also start with two zeros: ouss-00 + 8 digits
  const m = /^ouss-00(\d{8})$/.exec(String(id || ""));
  if (!m) return false;
  const n = Number(m[1]);
  if (n >= 1 && n <= 10001) return true; // ouss-0000000001 is the owner's; ouss-0000000002 .. ouss-0000010001 (10,000 reserved)
  if (/^(\d)\1{7}$/.test(m[1])) return true; // repeated-digit vanity IDs (ouss-0011111111, ouss-0022222222, ...)
  return false;
}
app.get("/api/admin/premium-ids", adminOnly, (req, res) => {
  const assigned = Object.values(db.users).filter(u => premiumIdValid(u.accountId) && u.accountId !== "ouss-0000000001").map(u => ({ username: u.username, accountId: u.accountId }));
  res.json({ reserved: 10000, assigned: assigned.length, remaining: 10000 - assigned.length, list: assigned.slice(0, 100) });
});
app.post("/api/admin/premium-id", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  const id = String(req.body?.accountId || "").trim();
  if (!u) return res.status(404).json({ error: "not_found" });
  if (!premiumIdValid(id)) return res.status(400).json({ error: "not_premium_range", note: "المعرّفات المميزة المحفوظة: ouss-0000000002 إلى ouss-0000010001" });
  if (Object.values(db.users).some(x => x.accountId === id)) return res.status(409).json({ error: "id_taken" });
  u.accountId = id; audit("premium_id_assigned", u.id + " " + id); save();
  res.json({ ok: true, username: u.username, accountId: id });
});
function ensureAccountId(u) {
  if (process.env.OWNER_USERNAME && u.username === process.env.OWNER_USERNAME) { u.accountId = "ouss-0000000001"; return u.accountId; }
  if (!u.accountId) u.accountId = newAccountId();
  return u.accountId;
}

function publicUser(u, viewer) {
  const v = u.verif || {};
  const p = privacyOf(u);
  const isSelf = viewer && viewer.id === u.id;
  const isContact = viewer && (viewer.contacts?.includes(u.id) || u.contacts?.includes(viewer.id));
  const canSeeAvatar = isSelf || p.avatar === "public" || (p.avatar === "contacts" && isContact);
  return { id: u.id, username: u.username, accountId: ensureAccountId(u), name: u.name, avatar: canSeeAvatar ? (u.avatar || "🙂") : "🙂", avatarPhoto: canSeeAvatar ? (u.avatarPhoto || null) : null, bio: u.bio || "",
    verified: v.id === "approved", verifLevel: v.id === "approved" ? "full" : (v.email && v.phone ? "half" : "none"), verif: { email: !!v.email, phone: !!v.phone, id: v.id || "none" },
    business: u.business ? { type: u.business.type || "shop", name: u.business.name, activity: u.business.activity, wilaya: u.business.wilaya, status: u.business.status || "approved" } : null,
    role: u.role || null, official: !!u.official,
    linked: { google: !!u.social?.google, facebook: !!u.social?.facebook }, ...(isSelf ? { dob: u.dob || null } : {}) };
}
app.post("/api/privacy", auth, (req, res) => {
  // Work accounts have no privacy-hiding option: they stay visible and reachable for their customers
  if (req.user.business?.status === "approved") return res.status(403).json({ error: "business_privacy_locked", note: "حسابات العمل ظاهرة دائمًا لزبائنها — لا خيار خصوصية للإخفاء" });
  const p = privacyOf(req.user);
  const b = req.body || {};
  if (["public", "contacts", "private"].includes(b.avatar)) p.avatar = b.avatar;
  if (["public", "contacts", "private"].includes(b.online)) p.online = b.online;
  if (typeof b.discoverable === "boolean") p.discoverable = b.discoverable;
  if (["everyone", "contacts"].includes(b.messagesFrom)) p.messagesFrom = b.messagesFrom;
  if (typeof b.readReceipts === "boolean") p.readReceipts = b.readReceipts;
  if (typeof b.locationShare === "boolean") p.locationShare = b.locationShare;
  if (["contacts", "nobody"].includes(b.allowCalls)) p.allowCalls = b.allowCalls;
  if (typeof b.showTrust === "boolean") p.showTrust = b.showTrust;
  if (typeof b.showTyping === "boolean") p.showTyping = b.showTyping;
  if (["public", "contacts", "private"].includes(b.lastSeen)) p.lastSeen = b.lastSeen;
  if (["contacts", "public"].includes(b.postsAudience)) p.postsAudience = b.postsAudience;
  if (typeof b.showBusiness === "boolean") p.showBusiness = b.showBusiness;
  if (typeof b.ghostMode === "boolean") {
    p.ghostMode = b.ghostMode;
    if (b.ghostMode) { // High privacy preset — comfortable, NOT full invisibility: still reachable and discoverable
      p.online = "contacts"; p.readReceipts = false; p.showTyping = false; p.lastSeen = "contacts";
      p.discoverable = true; p.avatar = "contacts"; p.locationShare = false; p.allowCalls = "contacts"; p.messagesFrom = "contacts";
    }
  }
  // Commercial accounts stay visible for business: privacy max applies to regular accounts only
  if (req.user.business?.status === "approved") {
    p.discoverable = true; p.showBusiness = true; p.ghostMode = false;
    if (p.online === "private") p.online = "contacts";
    if (p.lastSeen === "private") p.lastSeen = "contacts";
    if (p.allowCalls === "nobody") p.allowCalls = "contacts";
  }
  req.user.privacy = p; save();
  res.json({ ok: true, privacy: p });
});
app.get("/api/privacy", auth, (req, res) => res.json({ privacy: privacyOf(req.user) }));
app.post("/api/profile/avatar", express.json({ limit: "3mb" }), auth, rateLimit(60000, 5), (req, res) => {
  const m = String(req.body?.image || "").match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return res.status(400).json({ error: "invalid_image" });
  const buf = Buffer.from(m[2], "base64");
  if (buf.length > 2 * 1024 * 1024) return res.status(400).json({ error: "image_too_large" });
  const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
  const file = "avatar-" + crypto.randomBytes(8).toString("hex") + "." + m[1].replace("jpeg", "jpg");
  fs.writeFileSync(path.join(dir, file), buf);
  req.user.avatarPhoto = file; save();
  res.json({ ok: true, avatarPhoto: file });
});

// Link other platforms to the OussChat account (attach Google/Facebook to the signed-in user)
app.post("/api/link/google", auth, rateLimit(60000, 10), async (req, res) => {
  try {
    const r = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(String(req.body?.idToken || "")));
    const j = await r.json();
    if (!r.ok || !j.sub) return res.status(401).json({ error: "invalid_google_token" });
    if (process.env.GOOGLE_CLIENT_ID && j.aud !== process.env.GOOGLE_CLIENT_ID) return res.status(401).json({ error: "invalid_google_token" });
    const clash = Object.values(db.users).find(x => x.id !== req.user.id && x.social?.google === j.sub);
    if (clash) return res.status(409).json({ error: "already_linked" });
    req.user.social = req.user.social || {}; req.user.social.google = j.sub;
    if (j.email) { req.user.email = j.email; req.user.verif = req.user.verif || {}; req.user.verif.email = true; }
    audit("link_google", req.user.id); save();
    res.json({ ok: true, user: publicUser(req.user) });
  } catch { res.status(502).json({ error: "google_unreachable" }); }
});
app.post("/api/link/facebook", auth, rateLimit(60000, 10), async (req, res) => {
  try {
    const r = await fetch("https://graph.facebook.com/me?fields=id,name,email&access_token=" + encodeURIComponent(String(req.body?.accessToken || "")));
    const j = await r.json();
    if (!r.ok || !j.id) return res.status(401).json({ error: "invalid_facebook_token" });
    const clash = Object.values(db.users).find(x => x.id !== req.user.id && x.social?.facebook === j.id);
    if (clash) return res.status(409).json({ error: "already_linked" });
    req.user.social = req.user.social || {}; req.user.social.facebook = j.id;
    audit("link_facebook", req.user.id); save();
    res.json({ ok: true, user: publicUser(req.user) });
  } catch { res.status(502).json({ error: "facebook_unreachable" }); }
});
app.post("/api/link/unlink", auth, (req, res) => {
  const p = String(req.body?.provider || "");
  if (!["google", "facebook"].includes(p)) return res.status(400).json({ error: "bad_provider" });
  if (req.user.social) delete req.user.social[p];
  audit("unlink_" + p, req.user.id); save();
  res.json({ ok: true, user: publicUser(req.user) });
});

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

async function sendEmailCode(to, code, purpose) {
  if (!mailer) return false;
  await mailer.sendMail({ from: process.env.SMTP_FROM || process.env.SMTP_USER, to, subject: "رمز OussChat — " + purpose, text: "رمزك: " + code + "\nصالح لمدة 10 دقائق. لا تشاركه مع أحد." });
  return true;
}
async function sendSmsCode(to, code, purpose) {
  if (!process.env.SMS_WEBHOOK_URL) return false;
  await fetch(process.env.SMS_WEBHOOK_URL, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ to, text: "OussChat — " + purpose + ": " + code }) });
  return true;
}
function maskDest(channel, u) {
  if (channel === "email") { const [a, b] = String(u.email || "").split("@"); return (a || "").slice(0, 2) + "***@" + (b || ""); }
  return String(u.phone || "").slice(0, 6) + "***" + String(u.phone || "").slice(-2);
}
app.post("/api/verify/email/start", auth, rateLimit(60000, 5), async (req, res) => {
  const email = String(req.body?.email || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "invalid_email" });
  req.user.email = email;
  const code = makeCode(); storeCode(req.user, "email", code);
  try { if (await sendEmailCode(email, code, "توثيق البريد")) return res.json({ ok: true, sent: true }); }
  catch { return res.status(502).json({ error: "mail_failed" }); }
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
  try { if (await sendSmsCode(phone, code, "توثيق الهاتف")) return res.json({ ok: true, sent: true }); }
  catch { return res.status(502).json({ error: "sms_failed" }); }
  res.json({ ok: true, sent: false, note: "sms_sending_not_configured" });
});
app.post("/api/verify/phone/confirm", auth, (req, res) => {
  if (!checkCode(req.user, "phone", req.body?.code)) return res.status(400).json({ error: "bad_code" });
  req.user.verif = req.user.verif || {}; req.user.verif.phone = true; save();
  res.json({ ok: true, user: publicUser(req.user) });
});

// Verification levels: half = email AND phone both confirmed; full = ID card photo + owner photo approved by admins
function verifLevel(u) {
  if (u?.verif?.id === "approved") return "full";
  if (u?.verif?.email && u?.verif?.phone) return "half";
  return "none";
}
function halfVerified(u) { return verifLevel(u) !== "none"; }

app.post("/api/verify/id/upload", express.json({ limit: "6mb" }), auth, rateLimit(60000, 3), (req, res) => {
  if (!halfVerified(req.user)) return res.status(403).json({ error: "half_verification_first", note: "أكمل النصف الموثق أولًا: أكّد بريدك ورقم هاتفك معًا" });
  const parse = (v) => { const m = String(v || "").match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/); return m ? { ext: m[1] === "jpeg" ? "jpg" : m[1], buf: Buffer.from(m[2], "base64") } : null; };
  const idImg = parse(req.body?.image);
  const selfie = parse(req.body?.selfie);
  if (!idImg) return res.status(400).json({ error: "invalid_image", note: "صوّر بطاقة الهوية" });
  if (!selfie) return res.status(400).json({ error: "selfie_required", note: "التوثيق الكامل يتطلب صورة صاحب البطاقة ممسكًا بها" });
  if (idImg.buf.length > 2 * 1024 * 1024 || selfie.buf.length > 2 * 1024 * 1024) return res.status(400).json({ error: "image_too_large" });
  const dir = path.join(DATA_DIR, "ids");
  fs.mkdirSync(dir, { recursive: true });
  const stamp = Date.now();
  const file = req.user.id + "-" + stamp + "." + idImg.ext + ".enc";
  const selfieFile = req.user.id + "-selfie-" + stamp + "." + selfie.ext + ".enc";
  fs.writeFileSync(path.join(dir, file), encryptBuf(idImg.buf)); // encrypted at rest
  fs.writeFileSync(path.join(dir, selfieFile), encryptBuf(selfie.buf));
  req.user.verif = req.user.verif || {};
  req.user.verif.id = "pending"; req.user.idFile = file; req.user.selfieFile = selfieFile;
  audit("id_upload", req.user.id);
  save();
  res.json({ ok: true, status: "pending", note: "بانتظار مراجعة المسؤولين للبطاقة وصورة صاحبها" });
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
  const amount = Math.round(Number(req.body?.amount));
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
  const amount = Math.round(Number(req.body?.amount));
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
  const gate = adultGate(req.user);
  if (!gate.ok) return res.status(403).json({ error: gate.error, note: gate.note });
  if (!checkPin(req, res)) return;
  let post = db.moments.find(m => m.id === String(req.body?.postId || "") && m.category === "commercial" && m.status !== "pending");
  // Catalog order: seller + productCode → price from inventory (current market price)
  if (!post && req.body?.seller && req.body?.productCode) {
    const seller = db.users[String(req.body.seller)];
    const prod = seller && db.inventory?.[seller.username]?.[String(req.body.productCode)];
    if (!seller || !prod) return res.status(404).json({ error: "product_not_found" });
    if (prod.stock <= 0) return res.status(400).json({ error: "out_of_stock" });
    post = { id: null, from: seller.id, location: seller.business?.location || null, productCode: prod.code, catalogPrice: prod.price };
  }
  if (!post) return res.status(404).json({ error: "post_not_found" });
  if (post.from === req.user.id) return res.status(400).json({ error: "own_post" });
  // Buying is by code: a post order prices from the seller's inventory via the post's product code.
  // Freelance service posts carry their declared price instead (no codes, no storekeeper).
  if (!post.catalogPrice && post.service && post.price) post = { ...post, catalogPrice: post.price };
  if (!post.catalogPrice) {
    if (!post.productCode) return res.status(400).json({ error: "product_code_required", note: "هذا المنشور بلا رمز سلعة — الشراء يكون بالرمز" });
    const sellerUser = Object.values(db.users).find(u => u.id === post.from);
    const prod = sellerUser && db.inventory?.[sellerUser.username]?.[post.productCode];
    if (!prod) return res.status(404).json({ error: "product_not_found" });
    if (prod.stock <= 0) return res.status(400).json({ error: "out_of_stock" });
    post = { ...post, catalogPrice: prod.price };
  }
  const amount = post.catalogPrice;
  if (!amount || amount < 100) return res.status(400).json({ error: "invalid_amount" });
  const lat = Number(req.body?.lat), lng = Number(req.body?.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < 18 || lat > 37.5 || lng < -9 || lng > 12) return res.status(400).json({ error: "delivery_point_required" });
  // Delivery price is set by distance AND demand: (200 + 15/km) × demand multiplier (1×–2× by pending jobs)
  const deliveryLocation = { lat: Math.round(lat * 1e6) / 1e6, lng: Math.round(lng * 1e6) / 1e6, label: String(req.body?.placeLabel || "").slice(0, 80) };
  const distanceKm = post.location ? Math.round(haversineKm(post.location, deliveryLocation) * 10) / 10 : null;
  // Delivery is subject to distance constraints: service radius 50 km from the product location
  const MAX_DELIVERY_KM = Number(process.env.MAX_DELIVERY_KM || 50);
  if (distanceKm != null && distanceKm > MAX_DELIVERY_KM) return res.status(400).json({ error: "distance_exceeded", distanceKm, maxKm: MAX_DELIVERY_KM, note: `التوصيل متاح ضمن ${MAX_DELIVERY_KM} كم من مكان السلعة — مسافتك ${distanceKm} كم` });
  const pendingJobs = db.orders.filter(o => ["shipped", "out_for_delivery"].includes(o.status)).length;
  const demandMultiplier = Math.round((1 + Math.min(pendingJobs / 10, 1)) * 100) / 100;
  const deliveryFee = Math.round((distanceKm != null ? 200 + distanceKm * 15 : 300) * demandMultiplier);
  const etaMinutes = distanceKm != null ? Math.round(30 + distanceKm * 2) : 120;
  const total = amount + deliveryFee;
  // Cash on delivery is allowed only with the consent of buyer + seller + courier
  const paymentMethod = req.body?.paymentMethod === "cash" ? "cash" : "wallet";
  const w = walletOf(req.user);
  if (paymentMethod === "wallet") {
    if (w.balance < total) return res.status(400).json({ error: "insufficient_balance", total, deliveryFee });
    w.balance -= total; // escrow hold (product + delivery) until both parties confirm
  }
  const order = { id: crypto.randomBytes(6).toString("hex"), postId: post.id, productCode: post.productCode || null, buyer: req.user.id, seller: post.from, amount,
    deliveryFee, demandMultiplier, total, distanceKm, etaMinutes, paymentMethod,
    // Cash is an option at the parties' own responsibility: the app disclaims liability for cash settlements
    cashConsents: paymentMethod === "cash" ? { buyer: true, seller: false, courier: false, disclaimer: "الدفع النقدي خيار بين الأطراف على مسؤوليتهم الكاملة — التطبيق يخلي مسؤوليته عن أي نزاع نقدي، ولا يضمن الاسترداد كما في دفع المحفظة المحمي", buyerDisclaimerAt: Date.now() } : null,
    productLocation: post.location, deliveryLocation,
    status: "pending_seller", sellerConfirmed: false, buyerConfirmed: false, at: Date.now(),
    timeline: [{ status: "pending_seller", at: Date.now(), note: paymentMethod === "cash" ? "أُنشئ طلب نقدي — بانتظار موافقة البائع على الدفع نقدًا" : "أُنشئ الطلب — بانتظار تأكيد البائع" }] };
  db.orders.push(order);
  if (paymentMethod === "wallet") addLedger(req.user, "escrow_hold", -total, "طلب " + order.id);
  save(); res.json({ ok: true, order, balance: w.balance });
});
app.get("/api/orders", auth, (req, res) => {
  // Tracking is private: full order view (timeline, photos, locations) only for seller and buyer.
  // The assigned courier sees only operational essentials for their own job.
  // Order priority by seniority: queue position among the seller's pending orders, oldest first
  const pendingBySeller = {};
  for (const o of [...db.orders].sort((a, b) => a.at - b.at)) {
    if (["pending_seller", "shipped"].includes(o.status)) { pendingBySeller[o.seller] = (pendingBySeller[o.seller] || 0) + 1; o._queue = pendingBySeller[o.seller]; }
  }
  const mine = db.orders.filter(o => o.buyer === req.user.id || o.seller === req.user.id)
    .map(o => ({ ...o, queue: o._queue || null, post: db.moments.find(m => m.id === o.postId) || null }));
  const courierJobs = db.orders.filter(o => o.courier === req.user.id && o.buyer !== req.user.id && o.seller !== req.user.id)
    .map(o => ({ id: o.id, status: o.status, deliveryFee: o.deliveryFee, distanceKm: o.distanceKm, etaMinutes: o.etaMinutes, productLocation: o.productLocation, deliveryLocation: o.deliveryLocation, courier: o.courier, pickupPhoto: o.pickupPhoto || null, deliveryPhoto: o.deliveryPhoto || null, at: o.at }));
  res.json({ orders: [...mine, ...courierJobs].sort((a, b) => b.at - a.at).slice(0, 30) });
});
app.get("/api/orders/:id/track", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id);
  if (!o) return res.status(404).json({ error: "not_found" });
  // Parcel tracking is available to the seller and buyer ONLY
  if (o.buyer !== req.user.id && o.seller !== req.user.id) return res.status(403).json({ error: "tracking_private", note: "تتبع الطرد متاح للبائع والمشتري فقط" });
  res.json({ order: { id: o.id, status: o.status, timeline: o.timeline || [], productLocation: o.productLocation, deliveryLocation: o.deliveryLocation, distanceKm: o.distanceKm, etaMinutes: o.etaMinutes, courier: o.courier || null, courierLocation: o.courierLocation || null, trackingDevice: o.trackingDevice || null, scannedAt: o.scannedAt || null, pickupPhoto: o.pickupPhoto || null, deliveryPhoto: o.deliveryPhoto || null } });
});
function pushTimeline(o, status, note) { o.timeline = o.timeline || []; o.timeline.push({ status, at: Date.now(), note }); }
// Delivery workers: verified account + verified vehicle; two proof photos per operation (pickup at seller, delivery at buyer)
app.post("/api/courier/apply", express.json({ limit: "3mb" }), auth, (req, res) => {
  if (req.user.verif?.id !== "approved") return res.status(403).json({ error: "verification_required", note: "عامل التوصيل يجب أن يكون حسابه موثقًا أولًا" });
  const vehicleType = String(req.body?.vehicleType || "").slice(0, 30);
  const plate = String(req.body?.plate || "").trim().toUpperCase().slice(0, 20);
  // The courier must declare the storage capacity of the vehicle so shop owners know what fits
  const capacityKg = Math.round(Number(req.body?.capacityKg));
  const capacityLiters = Math.round(Number(req.body?.capacityLiters));
  const img = String(req.body?.vehiclePhoto || "").match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!vehicleType || plate.length < 4 || !img) return res.status(400).json({ error: "vehicle_required", note: "أدخل نوع وسيلة التوصيل ورقم اللوحة وصورتها" });
  if (!capacityKg || capacityKg < 1 || capacityKg > 5000 || !capacityLiters || capacityLiters < 1 || capacityLiters > 20000) return res.status(400).json({ error: "capacity_required", note: "أعلن مساحة التخزين في وسيلة نقلك: الحمولة بالكيلوغرام والحجم باللتر" });
  const buf = Buffer.from(img[2], "base64");
  if (buf.length > 2 * 1024 * 1024) return res.status(400).json({ error: "image_too_large" });
  const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
  const file = "veh-" + crypto.randomBytes(8).toString("hex") + "." + img[1].replace("jpeg", "jpg");
  fs.writeFileSync(path.join(dir, file), buf);
  req.user.courier = { vehicleType, plate, vehiclePhoto: file, capacityKg, capacityLiters, status: "pending", deliveries: 0 };
  audit("courier_apply", req.user.id); save();
  res.json({ ok: true, status: "pending", note: "تُراجَع وسيلة التوصيل قبل الاعتماد" });
});
app.get("/api/admin/couriers/pending", adminOnly, (req, res) => {
  res.json({ couriers: Object.values(db.users).filter(u => u.courier?.status === "pending").map(u => ({ username: u.username, vehicleType: u.courier.vehicleType, plate: u.courier.plate, vehiclePhoto: u.courier.vehiclePhoto })) });
});
app.post("/api/admin/couriers/decide", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u?.courier) return res.status(404).json({ error: "not_found" });
  u.courier.status = req.body?.approve ? "approved" : "rejected";
  audit("courier_" + u.courier.status, u.id); save();
  res.json({ ok: true, status: u.courier.status });
});
function approvedCourier(req, res) {
  if (req.user.courier?.status !== "approved") { res.status(403).json({ error: "courier_required", note: "التوصيل للعمال الموثقين بوسيلة موثقة فقط" }); return false; }
  return true;
}
app.get("/api/courier/jobs", auth, (req, res) => {
  if (!approvedCourier(req, res)) return;
  // Order priority by seniority: the oldest order is served first
  const jobs = db.orders.filter(o => o.status === "shipped" && !o.courier).sort((a, b) => a.at - b.at).slice(0, 20)
    .map((o, i) => ({ id: o.id, queue: i + 1, deliveryFee: o.deliveryFee, distanceKm: o.distanceKm, etaMinutes: o.etaMinutes, productLocation: o.productLocation, deliveryLocation: o.deliveryLocation, at: o.at }));
  res.json({ jobs });
});
app.post("/api/orders/:id/courier-accept", auth, (req, res) => {
  if (!approvedCourier(req, res)) return;
  const o = db.orders.find(x => x.id === req.params.id && x.status === "shipped" && !x.courier);
  if (!o) return res.status(400).json({ error: "not_available" });
  if (o.seller === req.user.id || o.buyer === req.user.id) return res.status(400).json({ error: "own_order" });
  // Distance constraint: the courier must be within 30 km of the pickup point (live location)
  const cl = req.user.courierLocation;
  if (cl && o.productLocation) {
    const pickupKm = Math.round(haversineKm(cl, o.productLocation) * 10) / 10;
    if (pickupKm > 30) return res.status(400).json({ error: "pickup_too_far", pickupKm, note: `نقطة الجلب بعيدة ${pickupKm} كم — الحد 30 كم` });
  }
  // Capacity constraint: the product must fit the courier's declared storage
  const sellerUser = db.users[o.seller];
  const prod = o.productCode && sellerUser ? db.inventory?.[sellerUser.username]?.[o.productCode] : null;
  const cap = req.user.courier || {};
  if (prod?.weightKg && cap.capacityKg && prod.weightKg > cap.capacityKg) return res.status(400).json({ error: "over_capacity", note: `وزن السلعة ${prod.weightKg} كغ يتجاوز حمولة وسيلتك ${cap.capacityKg} كغ` });
  if (prod?.volumeLiters && cap.capacityLiters && prod.volumeLiters > cap.capacityLiters) return res.status(400).json({ error: "over_capacity", note: `حجم السلعة ${prod.volumeLiters} لتر يتجاوز مساحة تخزينك ${cap.capacityLiters} لتر` });
  o.courierCapacity = { vehicleType: cap.vehicleType, capacityKg: cap.capacityKg, capacityLiters: cap.capacityLiters };
  if (o.paymentMethod === "cash" && req.body?.cashConsent !== true) return res.status(400).json({ error: "cash_consent_required", note: "هذا الطلب نقدي — قبولك يعني موافقتك على الدفع نقدًا" });
  if (o.paymentMethod === "cash") { o.cashConsents.courier = true; o.cashConsents.courierDisclaimerAt = Date.now(); pushTimeline(o, "cash_courier_ok", "وافق عامل التوصيل على الدفع نقدًا على مسؤوليته 💵"); }
  o.courier = req.user.id; pushTimeline(o, "courier_assigned", "قبل عامل توصيل موثّق جلب الطلب 🛵"); save();
  res.json({ ok: true, order: o });
});
function proofPhoto(req, res) {
  const img = String(req.body?.photo || "").match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (!img) { res.status(400).json({ error: "photo_required", note: "التوثيق بالصورة إلزامي لهذه العملية" }); return null; }
  const buf = Buffer.from(img[2], "base64");
  if (buf.length > 2 * 1024 * 1024) { res.status(400).json({ error: "image_too_large" }); return null; }
  const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
  const file = "proof-" + crypto.randomBytes(8).toString("hex") + "." + img[1].replace("jpeg", "jpg");
  fs.writeFileSync(path.join(dir, file), buf);
  return file;
}
// Courier must keep phone location ON during delivery: live position updates are mandatory
app.post("/api/courier/location", auth, (req, res) => {
  const lat = Number(req.body?.lat), lng = Number(req.body?.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < 18 || lat > 37.5 || lng < -9 || lng > 12) return res.status(400).json({ error: "invalid_location" });
  req.user.courierLocation = { lat: Math.round(lat * 1e6) / 1e6, lng: Math.round(lng * 1e6) / 1e6, at: Date.now() };
  const active = db.orders.find(o => o.courier === req.user.id && ["shipped", "out_for_delivery", "awaiting_buyer"].includes(o.status));
  if (active) active.courierLocation = req.user.courierLocation;
  save(); res.json({ ok: true });
});
function requireFreshLocation(req, res) {
  const loc = req.user.courierLocation;
  if (!loc || Date.now() - loc.at > 180000) { res.status(403).json({ error: "location_required", note: "فعّل خاصية الموقع في هاتفك — التوصيل يتطلب موقعًا حيًا" }); return false; }
  return true;
}
app.post("/api/orders/:id/pickup-photo", express.json({ limit: "3mb" }), auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && x.courier === req.user.id);
  if (!o || o.status !== "shipped") return res.status(400).json({ error: "invalid_state" });
  if (!requireFreshLocation(req, res)) return;
  // The courier scans the product code at pickup — from that moment tracking follows the courier's phone
  const scanned = String(req.body?.scannedCode || "").trim();
  if (o.productCode && scanned !== o.productCode) return res.status(400).json({ error: "code_mismatch", note: "امسح رمز السلعة الصحيح عند الاستلام" });
  o.trackingDevice = req.user.id; o.scannedAt = Date.now();
  const file = proofPhoto(req, res); if (!file) return;
  o.pickupPhoto = file; o.status = "out_for_delivery";
  pushTimeline(o, "out_for_delivery", "مسح العامل رمز السلعة ووثّق الاستلام عند البائع 📸 — التتبع الآن عبر هاتف العامل"); save();
  res.json({ ok: true, order: o });
});
app.post("/api/orders/:id/delivery-photo", express.json({ limit: "3mb" }), auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && x.courier === req.user.id);
  if (!o || o.status !== "out_for_delivery") return res.status(400).json({ error: "invalid_state" });
  if (!requireFreshLocation(req, res)) return;
  const file = proofPhoto(req, res); if (!file) return;
  o.deliveryPhoto = file; o.status = "awaiting_buyer";
  pushTimeline(o, "awaiting_buyer", "وثّق العامل التسليم عند المشتري بالصورة 📸 — بانتظار تأكيد المشتري"); save();
  res.json({ ok: true, order: o });
});
app.post("/api/orders/:id/confirm-seller", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && x.seller === req.user.id);
  if (!o || o.status !== "pending_seller") return res.status(400).json({ error: "invalid_state" });
  if (o.paymentMethod === "cash") {
    if (req.body?.cashConsent === true) {
      o.cashConsents.seller = true; o.cashConsents.sellerDisclaimerAt = Date.now();
      pushTimeline(o, "cash_seller_ok", "وافق البائع على الدفع نقدًا على مسؤوليته 💵");
    } else {
      // Seller declines cash → fall back to wallet escrow if the buyer can cover it, else cancel
      const buyer = db.users[o.buyer];
      const bw = buyer ? walletOf(buyer) : null;
      if (!bw || bw.balance < o.total) {
        o.status = "cancelled"; pushTimeline(o, "cancelled", "رفض البائع الدفع نقدًا ورصيد المشتري لا يكفي للمحفظة — أُلغي الطلب"); save();
        return res.json({ ok: true, order: o, note: "أُلغي الطلب: لا موافقة على النقد ولا رصيد كافٍ" });
      }
      bw.balance -= o.total; o.paymentMethod = "wallet"; o.cashConsents = null;
      addLedger(buyer, "escrow_hold", -o.total, "طلب " + o.id);
      pushTimeline(o, "wallet_fallback", "رفض البائع النقد — تحوّل الطلب إلى دفع المحفظة المحمي");
    }
  }
  o.sellerConfirmed = true; o.status = "shipped"; pushTimeline(o, "shipped", "أكّد البائع البيع — جارٍ التجهيز"); save();
  res.json({ ok: true, order: o });
});
app.post("/api/orders/:id/out-for-delivery", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && x.seller === req.user.id);
  if (!o || o.status !== "shipped") return res.status(400).json({ error: "invalid_state" });
  if (o.courier) return res.status(400).json({ error: "courier_assigned", note: "عامل توصيل موثّق تولّى هذا الطلب" });
  o.status = "out_for_delivery"; pushTimeline(o, "out_for_delivery", "خرج الطلب للتوصيل 🚚"); save();
  res.json({ ok: true, order: o });
});
app.post("/api/orders/:id/confirm-buyer", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && x.buyer === req.user.id);
  if (!o || !["shipped", "out_for_delivery", "awaiting_buyer"].includes(o.status)) return res.status(400).json({ error: "invalid_state" });
  if (o.courier && !o.deliveryPhoto) return res.status(400).json({ error: "delivery_photo_required", note: "بانتظار توثيق العامل للتسليم بالصورة" });
  // The buyer scans the product code from the goods — that scan completes the mission
  if (o.productCode) {
    const scanned = String(req.body?.scannedCode || "").trim();
    if (scanned !== o.productCode) return res.status(400).json({ error: "code_mismatch", note: "امسح رمز السلعة من المنتج لإتمام المهمة" });
    o.buyerScannedAt = Date.now();
  }
  // Cash completes only when buyer + seller (+ courier when assigned) all consented
  if (o.paymentMethod === "cash") {
    const c = o.cashConsents || {};
    if (!c.buyer || !c.seller || (o.courier && !c.courier)) return res.status(400).json({ error: "cash_consents_incomplete", note: "الدفع نقدًا يتطلب موافقة البائع والمشتري وعامل التوصيل" });
  }
  o.buyerConfirmed = true; o.status = "delivered"; pushTimeline(o, "delivered", o.productCode ? "مسح المشتري رمز السلعة — اكتملت المهمة ✅" : "أكّد المشتري الاستلام ✅");
  if (o.paymentMethod === "cash") {
    // Cash settles in person: no wallet movement, documented in the ledger as cash
    addLedger(db.users[o.seller], "cash_sale", o.amount, "بيع نقدي — طلب " + o.id);
    if (o.courier && db.users[o.courier]) {
      addLedger(db.users[o.courier], "cash_delivery", o.deliveryFee || 0, "رسوم توصيل نقدية — طلب " + o.id);
      db.users[o.courier].courier.deliveries = (db.users[o.courier].courier.deliveries || 0) + 1;
    }
    pushTimeline(o, "cash_settled", "دُفع نقدًا بموافقة الأطراف الثلاثة 💵");
  } else {
    walletOf(db.users[o.seller]).balance += o.amount; // product amount to seller
    addLedger(db.users[o.seller], "sale_received", o.amount, "طلب " + o.id);
    if (o.courier && db.users[o.courier]) {
      walletOf(db.users[o.courier]).balance += (o.deliveryFee || 0); // delivery fee to the verified courier
      addLedger(db.users[o.courier], "delivery_fee", o.deliveryFee || 0, "توصيل طلب " + o.id);
      db.users[o.courier].courier.deliveries = (db.users[o.courier].courier.deliveries || 0) + 1;
    } else {
      walletOf(db.users[o.seller]).balance += (o.deliveryFee || 0);
    }
  }
  // Storekeeper: auto-record the sale in the seller's inventory by product code
  const post = db.moments.find(m => m.id === o.postId);
  const seller = db.users[o.seller];
  const code = o.productCode || post?.productCode;
  if (code && seller) {
    const inv = invOf(seller); const p = inv[code];
    if (p && p.stock > 0) { p.stock -= 1; p.sold += 1; recordMove(seller, code, "sold", 1, "طلب " + o.id); }
  }
  // Referral popularity: an invitee's first completed transaction boosts their inviter
  for (const partyId of [o.buyer, o.seller]) {
    const party = db.users[partyId];
    if (party?.referredBy) {
      const rec = db.users[party.referredBy]?.referrals?.find(r => r.user === partyId);
      if (rec && !rec.firstTx) { rec.firstTx = true; audit("referral_first_tx", party.referredBy + "->" + partyId); }
    }
  }
  // Document the completed transaction permanently
  const prodInfo = code && seller ? invOf(seller)[code] : null;
  recordTransaction("order_sale", o.buyer, o.seller, { orderId: o.id, productCode: code || null, productName: prodInfo?.name || post?.text?.slice(0, 60) || "منتج", qty: 1, amount: o.amount, currency: "DZD", paymentMethod: o.paymentMethod || "wallet", deliveryLocation: o.deliveryLocation });
  save(); res.json({ ok: true, order: o });
});
app.post("/api/orders/:id/cancel", auth, (req, res) => {
  const o = db.orders.find(x => x.id === req.params.id && (x.buyer === req.user.id || x.seller === req.user.id));
  if (!o || o.status !== "pending_seller") return res.status(400).json({ error: "invalid_state" });
  o.status = "cancelled"; pushTimeline(o, "cancelled", "أُلغي الطلب واستُرد المبلغ");
  const refund = o.total || o.amount;
  walletOf(db.users[o.buyer]).balance += refund; // refund full escrow incl. delivery fee
  addLedger(db.users[o.buyer], "escrow_refund", refund, "طلب " + o.id);
  save(); res.json({ ok: true, order: o });
});

function adminOnly(req, res, next) {
  const given = String(req.headers["x-admin-key"] || "");
  const expected = process.env.ADMIN_KEY || "";
  const ok = expected && given.length === expected.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected));
  if (!ok) { audit("admin_denied", req.ip || "?"); return res.status(403).json({ error: "forbidden" }); }
  next();
}
app.get("/api/admin/id/pending", adminOnly, (req, res) => {
  res.json({ pending: Object.values(db.users).filter(u => u.verif?.id === "pending").map(u => ({ username: u.username, name: u.name, file: u.idFile })) });
});
app.post("/api/admin/id/decide", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u) return res.status(404).json({ error: "not_found" });
  u.verif.id = req.body?.approve ? "approved" : "rejected";
  // Date of birth is read from the ID card by the reviewing admin — it overrides any self-declared date
  const cardDob = String(req.body?.dob || "");
  if (u.verif.id === "approved" && /^\d{4}-\d{2}-\d{2}$/.test(cardDob) && !isNaN(new Date(cardDob))) {
    u.dob = cardDob; u.dobSource = "id_card"; audit("dob_from_id_card", u.id);
  }
  if (u.verif.id === "approved" && u.referredBy) {
    const inviter = db.users[u.referredBy];
    const rec = inviter?.referrals?.find(r => r.user === u.id);
    if (rec) rec.idApproved = true; // referral popularity counts only for ID-verified invitees
  }
  audit("id_" + u.verif.id, u.id); save(); res.json({ ok: true, status: u.verif.id });
});
// Admin views the encrypted ID image for review (decrypted in memory only, never written plain)
app.get("/api/admin/id/image/:username", adminOnly, (req, res) => {
  const u = db.users[String(req.params.username || "")];
  const file = req.query.kind === "selfie" ? u?.selfieFile : u?.idFile;
  if (!file) return res.status(404).json({ error: "not_found" });
  const p = path.join(DATA_DIR, "ids", path.basename(file));
  if (!fs.existsSync(p)) return res.status(404).json({ error: "not_found" });
  try {
    const plain = decryptBuf(fs.readFileSync(p));
    audit("id_viewed", u.id);
    res.setHeader("Cache-Control", "private, no-store");
    res.type(file.includes(".png") ? "png" : "jpeg").send(plain);
  } catch { res.status(500).json({ error: "decrypt_failed" }); }
});
// One account per device at a time: a device stays bound to its account until logout
db.deviceBindings = db.deviceBindings || {};
db.deviceCooldown = db.deviceCooldown || {}; // after logout, no account may be opened on that device the same day
function algiersDay() { return new Date().toLocaleDateString("en-CA", { timeZone: "Africa/Algiers" }); }
function deviceGate(req, res, username) {
  const d = String(req.body?.deviceId || "").slice(0, 64);
  if (!d) return true;
  const cd = db.deviceCooldown[d];
  if (cd && cd.date === algiersDay() && cd.username !== username) {
    res.status(403).json({ error: "same_day_cooldown", note: "لا يمكن فتح حساب على هذا الجهاز اليوم بعد تسجيل الخروج — حاول غدًا" });
    return false;
  }
  const bound = db.deviceBindings[d];
  if (bound && bound !== username) { res.status(403).json({ error: "device_bound", note: "هذا الجهاز مرتبط بحساب آخر — سجّل الخروج منه أولًا" }); return false; }
  // The account lives on one device: release its other device bindings
  for (const k of Object.keys(db.deviceBindings)) if (db.deviceBindings[k] === username && k !== d) delete db.deviceBindings[k];
  db.deviceBindings[d] = username;
  return true;
}
app.post("/api/logout", auth, (req, res) => {
  const d = String(req.body?.deviceId || "").slice(0, 64);
  if (d && db.deviceBindings[d] === req.user.id) delete db.deviceBindings[d];
  if (d) db.deviceCooldown[d] = { date: algiersDay(), username: req.user.id };
  req.user.tokenVersion = (req.user.tokenVersion || 0) + 1;
  audit("logout", req.user.id); save();
  res.json({ ok: true, note: "سُجّل الخروج — لا يمكن فتح حساب آخر على هذا الجهاز اليوم" });
});
// Owner bootstrap: the account named in OWNER_USERNAME is the app owner (official + moderator).
// The owner's identity is already established (Google-verified email + owner-confirmed phone),
// so half-verification gates must not lock the owner out of groups/posting/ID upload while
// SMS/email code providers are not configured yet. Full (ID) verification still goes through ID review.
function applyOwner(u) {
  const owner = String(process.env.OWNER_USERNAME || "").trim();
  const ownerEmail = String(process.env.OWNER_EMAIL || "oussamaguellouza@gmail.com").trim().toLowerCase();
  if ((owner && u.username === owner) || (u.email && String(u.email).toLowerCase() === ownerEmail)) { u.official = true; u.role = "moderator"; u.owner = true; u.verif = u.verif || {}; u.verif.email = true; u.verif.phone = true; }
}
function banState(u) {
  if (u.banned) return "permanent";
  if (u.bannedUntil && u.bannedUntil > Date.now()) return "suspended";
  return null;
}
function auth(req, res, next) {
  const u = verifyToken((req.headers.authorization || "").replace("Bearer ", ""));
  if (!u) return res.status(401).json({ error: "unauthorized" });
  const b = banState(u);
  if (b) return res.status(403).json({ error: "banned", ban: b, until: u.bannedUntil || null, note: "حسابك محظور بسبب بلاغات مؤكدة — يمكنك الطعن" });
  req.user = u; next();
}

app.get("/health", (req, res) => res.json({ ok: true, db: pgReady ? "postgresql" : "file", uptime: Math.round(process.uptime()), users: Object.keys(db.users).length }));
app.get("/api/config-public", (req, res) => res.json({ googleClientId: process.env.GOOGLE_CLIENT_ID || "", fbAppId: process.env.FB_APP_ID || "" }));

// Social sign-in: Google ID token + Facebook access token (verified server-side)
function socialUser(provider, providerId, email, name, picture) {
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
  // Import the account's info straight from Google into the app profile
  if (name && (!u.name || u.name === u.username)) u.name = String(name).slice(0, 40);
  if (picture && /^https:\/\//.test(picture) && !u.avatarPhoto) u.avatarPhoto = picture;
  save();
  return u;
}
// Google redirect-mode login (works where popups hang, e.g. inside the Android app):
// Google POSTs the credential here; we verify it and bounce back with the session token.
app.post("/api/auth/google/redirect", express.urlencoded({ extended: false }), rateLimit(60000, 20), algeriaOnly, async (req, res) => {
  const idToken = String(req.body?.credential || "");
  if (!idToken) return res.redirect("/#google_error=missing");
  try {
    const r = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(idToken), { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    if (!r.ok || !j.sub || (process.env.GOOGLE_CLIENT_ID && j.aud !== process.env.GOOGLE_CLIENT_ID)) return res.redirect("/#google_error=invalid");
    const u = socialUser("google", j.sub, j.email, j.name, j.picture);
    applyOwner(u); save();
    res.redirect("/#token=" + encodeURIComponent(tokenFor(u)));
  } catch { res.redirect("/#google_error=unreachable"); }
});
app.post("/api/auth/google", rateLimit(60000, 20), algeriaOnly, async (req, res) => {
  const idToken = String(req.body?.idToken || "");
  if (!idToken) return res.status(400).json({ error: "missing_token" });
  try {
    const r = await fetch("https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(idToken), { signal: AbortSignal.timeout(6000) });
    const j = await r.json();
    if (!r.ok || !j.sub) return res.status(401).json({ error: "invalid_google_token" });
    if (process.env.GOOGLE_CLIENT_ID && j.aud !== process.env.GOOGLE_CLIENT_ID) return res.status(401).json({ error: "invalid_google_token" });
    const u = socialUser("google", j.sub, j.email, j.name, j.picture);
    applyOwner(u); save();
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
    const r = await fetch("http://ip-api.com/json/" + ip + "?fields=countryCode", { signal: AbortSignal.timeout(3000) });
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
  // Owner decision 2026-12-17: open/random registration is stopped — new accounts
  // are created only through Google sign-in (verified email). Existing accounts log in normally.
  return res.status(403).json({ error: "registration_via_google_only", note: "التسجيل المفتوح متوقف — أنشئ حسابك بزر Google" });
  const { username, password, name } = req.body || {};
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || "")) return res.status(400).json({ error: "invalid_username" });
  // Brand protection: no impersonation of OussChat or staff identities
  const norm = String(username).toLowerCase().replace(/[^a-z0-9]/g, "").replace(/0/g, "o").replace(/1/g, "i");
  const reserved = ["ousschat", "ouss", "admin", "administrator", "official", "support", "moderator", "mod", "system", "security", "helpdesk", "ousschatdz", "ousschatapp"];
  if (reserved.includes(norm) || norm.includes("ousschat") || ["admin", "official", "support", "moderator"].some(w => norm.startsWith(w))) return res.status(403).json({ error: "brand_reserved", note: "هذا الاسم محمي كعلامة OussChat" });
  if (!strongPassword(password)) return res.status(400).json({ error: "weak_password", note: "كلمة المرور: 8 أحرف على الأقل مع حرف ورقم" });
  if (req.body?.acceptTerms !== true) return res.status(400).json({ error: "terms_required", note: "يجب قبول شروط الاستخدام الخاضعة للقانون الجزائري" });
  if (db.users[username]) return res.status(409).json({ error: "username_taken" });
  if (!deviceGate(req, res, username)) return;
  const salt = crypto.randomBytes(16).toString("hex");
  const dobRaw = String(req.body?.dob || "");
  const dob = /^\d{4}-\d{2}-\d{2}$/.test(dobRaw) && !isNaN(new Date(dobRaw)) ? dobRaw : null;
  const u = { id: username, username, name: (name || username).slice(0, 40), salt, pwHash: hash(password, salt), contacts: [], groups: [], createdAt: Date.now(), termsAcceptedAt: Date.now(), ...(dob ? { dob } : {}) };
  applyOwner(u);
  // Referrals: invite link ?ref=<username> — popularity grows as invitees verify and transact
  const ref = String(req.body?.ref || "").trim();
  if (ref && ref !== username && db.users[ref]) {
    u.referredBy = ref;
    const inviter = db.users[ref];
    inviter.referrals = inviter.referrals || [];
    inviter.referrals.push({ user: username, at: Date.now(), idApproved: false, firstTx: false });
    if (!inviter.contacts.includes(username)) inviter.contacts.push(username);
    if (!u.contacts.includes(ref)) u.contacts.push(ref);
    audit("referral_signup", ref + "->" + username);
  }
  db.users[username] = u; save();
  res.json({ token: tokenFor(u), user: publicUser(u) });
});

// Find an account by username, verified email, or verified phone number
function findByIdentifier(idRaw) {
  const id = String(idRaw || "").trim();
  if (!id) return null;
  if (db.users[id]) return db.users[id];
  const lower = id.toLowerCase();
  const phone = id.replace(/[\s-]/g, "").replace(/^0/, "+213");
  return Object.values(db.users).find(x =>
    (x.verif?.email && x.email?.toLowerCase() === lower) ||
    (x.verif?.phone && x.phone === phone)) || null;
}

app.post("/api/login", rateLimit(60000, 10), loginGuard, algeriaOnly, async (req, res) => {
  const { password } = req.body || {};
  const identifier = req.body?.username || req.body?.identifier || "";
  const u = findByIdentifier(identifier);
  const ok = u && crypto.timingSafeEqual(Buffer.from(hash(password || "", u.salt)), Buffer.from(u.pwHash));
  if (!ok) {
    const rec = loginFails.get(identifier || "") || { count: 0, at: 0 };
    rec.count++; rec.at = Date.now(); loginFails.set(identifier || "", rec);
    audit("login_fail", String(identifier || ""));
    return res.status(401).json({ error: "bad_credentials" });
  }
  if (u.totpSecret && !totpValid(u.totpSecret, req.body?.totp)) return res.status(401).json({ error: "totp_required" });
  if (!deviceGate(req, res, u.username)) return;
  const b = banState(u);
  if (b) return res.status(403).json({ error: "banned", ban: b, until: u.bannedUntil || null, note: "حسابك محظور بسبب بلاغات مؤكدة — يمكنك الطعن" });
  // Two-factor by email or phone: send a code and wait for it before issuing the session
  const tf = u.twoFactor?.channel;
  if (tf === "email" || tf === "phone") {
    const code = makeCode(); storeCode(u, "2fa", code);
    try {
      const sent = tf === "email" ? await sendEmailCode(u.email, code, "المصادقة الثنائية") : await sendSmsCode(u.phone, code, "المصادقة الثنائية");
      if (!sent) return res.status(503).json({ error: "2fa_delivery_unconfigured", note: "إرسال الرموز غير مفعّل بعد — تواصل مع صاحب التطبيق" });
    } catch { return res.status(502).json({ error: "2fa_send_failed" }); }
    audit("2fa_code_sent", u.id);
    return res.json({ twoFactorRequired: true, channel: tf, destination: maskDest(tf, u) });
  }
  finishLogin(u, req, res);
});
function finishLogin(u, req, res) {
  loginFails.delete(u.username);
  applyOwner(u);
  // One device per account: a new login revokes every previous session instantly
  u.tokenVersion = (u.tokenVersion || 0) + 1;
  u.activeDevice = String(req.body?.deviceId || "").slice(0, 64) || u.activeDevice || null;
  for (const [sid, s] of io.sockets.sockets) if (s.user?.id === u.id) { s.emit("session_revoked", { note: "سُجّل الدخول من جهاز آخر — هذا الحساب يعمل على جهاز واحد فقط" }); s.disconnect(true); }
  audit("login_ok", u.id);
  const ip = String(req.headers["cf-connecting-ip"] || req.ip || "").slice(0, 45);
  u.loginHistory = u.loginHistory || [];
  const knownIp = u.loginHistory.some(h => h.ip === ip);
  u.loginHistory.push({ ip, at: Date.now(), ua: String(req.headers["user-agent"] || "").slice(0, 80) });
  u.loginHistory = u.loginHistory.slice(-20);
  save();
  res.json({ token: tokenFor(u), user: publicUser(u), securityNotice: !knownIp && u.loginHistory.length > 1 ? "تسجيل دخول من جهاز/عنوان جديد — إن لم تكن أنت، غيّر كلمة المرور فورًا وأنهِ كل الجلسات" : null });
}
// Passwordless login: request a one-time code to the account's verified email or phone
app.post("/api/login/code/request", rateLimit(60000, 5), algeriaOnly, async (req, res) => {
  const u = findByIdentifier(req.body?.identifier);
  // Always answer the same way so accounts cannot be enumerated
  const generic = { ok: true, note: "إذا كان الحساب موجودًا وموثّقًا فسيصلك رمز الدخول" };
  if (!u) return res.json(generic);
  const channel = req.body?.channel === "phone" ? "phone" : "email";
  if (channel === "email" && !u.verif?.email) return res.json(generic);
  if (channel === "phone" && !u.verif?.phone) return res.json(generic);
  const code = makeCode(); storeCode(u, "login", code);
  try {
    const sent = channel === "email" ? await sendEmailCode(u.email, code, "رمز الدخول") : await sendSmsCode(u.phone, code, "رمز الدخول");
    if (!sent) return res.status(503).json({ error: "delivery_unconfigured", note: "إرسال الرموز غير مفعّل بعد على الخادم" });
  } catch { return res.status(502).json({ error: "send_failed" }); }
  audit("login_code_sent", u.id);
  res.json({ ...generic, destination: maskDest(channel, u) });
});
app.post("/api/login/code", rateLimit(60000, 10), algeriaOnly, (req, res) => {
  const u = findByIdentifier(req.body?.identifier);
  if (!u || !checkCode(u, "login", req.body?.code)) return res.status(401).json({ error: "bad_code" });
  if (!deviceGate(req, res, u.username)) return;
  const b = banState(u);
  if (b) return res.status(403).json({ error: "banned", ban: b, until: u.bannedUntil || null, note: "حسابك محظور بسبب بلاغات مؤكدة — يمكنك الطعن" });
  audit("login_code", u.id);
  finishLogin(u, req, res);
});

app.post("/api/login/2fa", rateLimit(60000, 10), algeriaOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u || !u.twoFactor?.channel) return res.status(400).json({ error: "no_2fa" });
  if (!checkCode(u, "2fa", req.body?.code)) return res.status(401).json({ error: "bad_code", note: "رمز غير صحيح أو منتهٍ" });
  if (!deviceGate(req, res, u.username)) return;
  finishLogin(u, req, res);
});
// Enable/disable two-factor authentication (email, phone, or authenticator app)
app.post("/api/security/2fa/enable", auth, rateLimit(60000, 5), async (req, res) => {
  const channel = String(req.body?.channel || "");
  if (channel === "email" && !req.user.verif?.email) return res.status(400).json({ error: "email_not_verified", note: "وثّق بريدك أولًا" });
  if (channel === "phone" && !req.user.verif?.phone) return res.status(400).json({ error: "phone_not_verified", note: "وثّق رقم هاتفك أولًا" });
  if (channel !== "email" && channel !== "phone") return res.status(400).json({ error: "bad_channel" });
  const code = makeCode(); storeCode(req.user, "2fa", code);
  req.user.twoFactorPending = channel; save();
  try {
    const sent = channel === "email" ? await sendEmailCode(req.user.email, code, "تفعيل المصادقة الثنائية") : await sendSmsCode(req.user.phone, code, "تفعيل المصادقة الثنائية");
    if (!sent) return res.status(503).json({ error: "delivery_unconfigured", note: "إرسال الرموز غير مفعّل بعد على الخادم" });
  } catch { return res.status(502).json({ error: "send_failed" }); }
  res.json({ ok: true, sent: true, destination: maskDest(channel, req.user) });
});
app.post("/api/security/2fa/confirm", auth, (req, res) => {
  if (!req.user.twoFactorPending || !checkCode(req.user, "2fa", req.body?.code)) return res.status(400).json({ error: "bad_code" });
  req.user.twoFactor = { channel: req.user.twoFactorPending, at: Date.now() };
  delete req.user.twoFactorPending;
  audit("2fa_enabled_" + req.user.twoFactor.channel, req.user.id); save();
  res.json({ ok: true, channel: req.user.twoFactor.channel, note: "المصادقة الثنائية مفعّلة" });
});
app.post("/api/security/2fa/disable", auth, (req, res) => {
  const cur = hash(String(req.body?.password || ""), req.user.salt);
  if (!crypto.timingSafeEqual(Buffer.from(cur), Buffer.from(req.user.pwHash))) return res.status(401).json({ error: "bad_credentials" });
  delete req.user.twoFactor; delete req.user.totpSecret;
  audit("2fa_disabled", req.user.id); save();
  res.json({ ok: true, note: "عُطّلت المصادقة الثنائية" });
});

// Two-factor setup (TOTP) + password change (old sessions die: token is bound to pwHash)
app.post("/api/security/totp/setup", auth, (req, res) => {
  req.user.totpPending = crypto.randomBytes(20).toString("hex"); save();
  res.json({ secret: req.user.totpPending });
});
app.post("/api/security/totp/confirm", auth, (req, res) => {
  if (!req.user.totpPending || !totpValid(req.user.totpPending, req.body?.code)) return res.status(400).json({ error: "bad_code" });
  req.user.totpSecret = req.user.totpPending; delete req.user.totpPending;
  audit("totp_enabled", req.user.id); save(); res.json({ ok: true });
});
app.post("/api/security/revoke-sessions", auth, (req, res) => {
  req.user.tokenVersion = (req.user.tokenVersion || 0) + 1; // kills every existing session instantly
  audit("sessions_revoked", req.user.id); save();
  res.json({ ok: true, token: tokenFor(req.user), note: "أُنهيت كل الجلسات الأخرى" });
});
app.get("/api/security/logins", auth, (req, res) => res.json({ logins: (req.user.loginHistory || []).slice().reverse(), totpEnabled: !!req.user.totpSecret }));
app.post("/api/security/password", auth, (req, res) => {
  const cur = hash(String(req.body?.current || ""), req.user.salt);
  if (!crypto.timingSafeEqual(Buffer.from(cur), Buffer.from(req.user.pwHash))) return res.status(401).json({ error: "bad_credentials" });
  const next = String(req.body?.next || "");
  if (!strongPassword(next)) return res.status(400).json({ error: "weak_password", note: "كلمة المرور: 8 أحرف على الأقل مع حرف ورقم" });
  req.user.salt = crypto.randomBytes(16).toString("hex");
  req.user.pwHash = hash(next, req.user.salt);
  audit("password_change", req.user.id); save();
  res.json({ ok: true, token: tokenFor(req.user) });
});

app.get("/api/me", auth, (req, res) => res.json({ user: publicUser(req.user), contacts: req.user.contacts.map(id => db.users[id] && publicUser(db.users[id])).filter(Boolean) }));
const QRCode = require("qrcode");
app.get("/api/qr/:username", (req, res, next) => { if (req.query.t) req.headers.authorization = "Bearer " + req.query.t; next(); }, auth, async (req, res) => {
  const target = db.users[String(req.params.username || "")];
  if (!target) return res.status(404).json({ error: "not_found" });
  const base = process.env.PUBLIC_URL || (req.protocol + "://" + req.get("host"));
  try {
    const svg = await QRCode.toString(base + "/?addid=" + ensureAccountId(target), { type: "svg", margin: 1, width: 260 });
    res.type("image/svg+xml").send(svg);
  } catch { res.status(500).json({ error: "qr_failed" }); }
});

app.get("/api/search", auth, (req, res) => {
  const q = String(req.query.q || "").toLowerCase();
  const found = Object.values(db.users).filter(u => u.id !== req.user.id && privacyOf(u).discoverable && (u.username.includes(q) || u.name.toLowerCase().includes(q) || ensureAccountId(u).toLowerCase() === q)).slice(0, 20).map(u => publicUser(u, req.user));
  res.json({ users: found });
});
// Product & category search — priority always by the seller's rating
app.get("/api/search/products", auth, rateLimit(60000, 60), (req, res) => {
  const q = String(req.query.q || "").trim().toLowerCase();
  const cat = String(req.query.category || "").trim();
  const viewerLoc = req.user.lastLocation || req.user.business?.location || null;
  const results = [];
  for (const seller of Object.values(db.users)) {
    if (seller.business?.status !== "approved" || seller.business?.type !== "shop") continue;
    if ((req.user.blocked || []).includes(seller.id) || (seller.blocked || []).includes(req.user.id)) continue;
    const trust = trustView(seller).percent;
    for (const prod of Object.values(db.inventory?.[seller.username] || {})) {
      if (prod.stock <= 0) continue;
      if (cat && prod.category !== cat) continue;
      if (q && !(prod.name.toLowerCase().includes(q) || prod.code.toLowerCase().includes(q) || (prod.category || "").toLowerCase().includes(q))) continue;
      const distanceKm = viewerLoc && seller.business.location ? haversineKm(viewerLoc, seller.business.location) : null;
      results.push({ code: prod.code, name: prod.name, category: prod.category, price: prod.price, stock: prod.stock, image: prod.image || null, seller: seller.username, sellerName: seller.business.name, sellerPercent: trust, trustedShop: trust >= 80, distanceKm });
    }
  }
  results.sort((a, b) => b.sellerPercent - a.sellerPercent || (a.distanceKm ?? 1e9) - (b.distanceKm ?? 1e9) || b.stock - a.stock);
  const categories = [...new Set(Object.values(db.inventory || {}).flatMap(inv => Object.values(inv).map(p => p.category).filter(Boolean)))];
  res.json({ products: results.slice(0, 60), categories });
});
// Chat search, pinned conversations, starred messages
app.get("/api/search/messages", auth, rateLimit(60000, 60), (req, res) => {
  const q = String(req.query.q || "").trim().toLowerCase();
  if (q.length < 2) return res.json({ results: [] });
  const results = db.messages.filter(m => (m.from === req.user.id || m.to === req.user.id) && m.kind === "text" && m.text.toLowerCase().includes(q))
    .slice(-40).reverse().map(m => ({ id: m.id, peer: m.from === req.user.id ? m.to : m.from, text: m.text.slice(0, 160), at: m.at, mine: m.from === req.user.id }));
  res.json({ results });
});
// ===== Integrated chat system: per-chat preferences =====
// mute notifications, archive, wallpaper theme, disappearing messages, mark unread, forward
app.post("/api/chats/prefs", auth, (req, res) => {
  const peer = String(req.body?.peer || "");
  if (!db.users[peer]) return res.status(404).json({ error: "not_found" });
  req.user.chatPrefs = req.user.chatPrefs || {};
  const p = req.user.chatPrefs[peer] = req.user.chatPrefs[peer] || {};
  const { muted, archived, wallpaper, disappearHours } = req.body || {};
  if (typeof muted === "boolean") p.muted = muted;
  if (typeof archived === "boolean") p.archived = archived;
  if (typeof wallpaper === "string") p.wallpaper = ["sea", "night", "sand", "forest", "rose"].includes(wallpaper) ? wallpaper : "sea";
  if (disappearHours !== undefined) p.disappearHours = [0, 1, 24, 168].includes(Number(disappearHours)) ? Number(disappearHours) : 0;
  save(); res.json({ ok: true, prefs: p });
});
app.post("/api/chats/unread", auth, (req, res) => {
  const peer = String(req.body?.peer || "");
  const mine = db.messages.filter(m => m.from === peer && m.to === req.user.id);
  if (mine.length) mine[mine.length - 1].read = false;
  save(); res.json({ ok: true });
});
app.get("/api/chats/prefs", auth, (req, res) => res.json({ prefs: req.user.chatPrefs || {}, pinned: req.user.pinnedChats || [] }));

// ===== Personal account protection checkup =====
app.get("/api/security/checkup", auth, (req, res) => {
  const u = req.user; const v = verifLevel(u);
  const items = [
    { key: "google", label: "الدخول بجوجل (بريد موثّق)", ok: !!(u.email && u.verif?.email) },
    { key: "phone", label: "رقم الهاتف مؤكد", ok: !!u.verif?.phone },
    { key: "id", label: "الهوية موثّقة بالبطاقة", ok: v === "full" },
    { key: "totp", label: "المصادقة الثنائية (تطبيق)", ok: !!u.totpSecret },
    { key: "twofa", label: "المصادقة الثنائية (بريد/هاتف)", ok: !!u.twoFactor?.channel },
    { key: "passkey", label: "البصمة / مفتاح المرور", ok: !!(u.passkeys && u.passkeys.length) },
    { key: "device", label: "جهاز واحد فقط + تنبيه دخول جديد", ok: true },
    { key: "lockout", label: "قفل تلقائي بعد محاولات فاشلة", ok: true }
  ];
  const score = Math.round(items.filter(i => i.ok).length / items.length * 100);
  res.json({ score, items });
});

app.post("/api/chats/pin", auth, (req, res) => {
  const peer = String(req.body?.peer || "");
  if (!db.users[peer]) return res.status(404).json({ error: "not_found" });
  req.user.pinnedChats = req.user.pinnedChats || [];
  const i = req.user.pinnedChats.indexOf(peer);
  if (i >= 0) req.user.pinnedChats.splice(i, 1); else req.user.pinnedChats.unshift(peer);
  save(); res.json({ ok: true, pinned: req.user.pinnedChats });
});
// Instagram-style message reactions: double-tap or long-press to react
app.post("/api/messages/:id/react", auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id);
  if (!m || (m.from !== req.user.id && m.to !== req.user.id)) return res.status(404).json({ error: "not_found" });
  const emoji = String(req.body?.emoji || "❤️").slice(0, 8);
  m.reactions = m.reactions || {};
  if (m.reactions[req.user.id] === emoji) delete m.reactions[req.user.id]; else m.reactions[req.user.id] = emoji;
  save();
  const other = m.from === req.user.id ? m.to : m.from;
  io.to("u:" + other).emit("msgReaction", { id: m.id, reactions: m.reactions });
  io.to("u:" + req.user.id).emit("msgReaction", { id: m.id, reactions: m.reactions });
  res.json({ ok: true, reactions: m.reactions });
});
app.post("/api/messages/:id/star", auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id && (x.from === req.user.id || x.to === req.user.id));
  if (!m) return res.status(404).json({ error: "not_found" });
  req.user.starred = req.user.starred || [];
  const i = req.user.starred.indexOf(m.id);
  if (i >= 0) req.user.starred.splice(i, 1); else req.user.starred.push(m.id);
  save(); res.json({ ok: true, starred: i < 0 });
});
app.get("/api/messages/starred", auth, (req, res) => {
  const ids = req.user.starred || [];
  res.json({ messages: db.messages.filter(m => ids.includes(m.id)).slice(-50).reverse() });
});
app.get("/api/by-id/:accountId", auth, (req, res) => {
  const u = Object.values(db.users).find(x => ensureAccountId(x).toLowerCase() === String(req.params.accountId || "").toLowerCase());
  if (!u) return res.status(404).json({ error: "not_found" });
  res.json({ user: publicUser(u, req.user) });
});

// Offensive-language filter (Arabic/Darija/French/English): blocked everywhere, offenses hurt the rating
const BAD_WORDS = ["كس", "زب", "قحبة", "شرموطة", "عاهرة", "منيك", "نيك", "طيز", "خرا", "زبي", "كسك", "قحب", "ولد القحبة", "ابن القحبة", "منيوك", "متناك", "زنا", "دعارة", "نيكك", "احا", "متناكة", "شرموط", "قواد", "عاهره", "مومس", "fuck", "shit", "bitch", "whore", "slut", "dick", "pussy", "asshole", "bastard", "nigger", "faggot", "putain", "merde", "salope", "connard", "enculé", "nique", "pute", "bordel", "couille", "zebi", "kahba", "9ahba", "zab", "nik", "tiz", "khra", "weld l9ahba"];
function normalizeText(s) {
  return String(s || "").toLowerCase().replace(/[ً-ٰٟ]/g, "").replace(/ـ/g, "").replace(/0/g, "o").replace(/1/g, "i").replace(/3/g, "a").replace(/5/g, "kh").replace(/[^a-z0-9\u0600-\u06FF ]/g, " ");
}
// Sexual innuendo and incitement to violence are banned in words, images and video alike
const SEXUAL_WORDS = ["جنس", "جنسي", "إغراء", "مثير", "سكس", "بورن", "إباحي", "اباحي", "عري", "عاري", "شهوة", "رغبة جنسية", "sexe", "sexuel", "porno", "érotique", "erotique", "nue", "sex", "sexy", "porn", "erotic", "nude", "naked", "horny", "nsfw", "xxx"];
const VIOLENCE_WORDS = ["اقتل", "قتل", "اذبح", "ذبح", "دمّر", "دمر", "فجّر", "فجر", "انتقم", "حرق", "احرق", "عنف", "إرهاب", "ارهاب", "داعش", "قاعدة", "tuer", "massacre", "brûler", "bruler", "violence", "terror", "kill", "murder", "bomb", "behead", "slaughter", "destroy them"];
// Tagging is allowed via @username or @account-ID (ouss-00...); external account links stay banned
function tagOrAccountShare(text) {
  const t = String(text || "");
  if (/(t\.me\/|wa\.me\/|instagram\.com\/|facebook\.com\/|snapchat\.com\/|tiktok\.com\/@)/i.test(t)) return true;
  return false;
}
function resolveMentions(text) {
  const out = new Set();
  const t = String(text || "");
  for (const m of t.match(/@([a-zA-Z0-9_-]{3,30})/g) || []) {
    const name = m.slice(1);
    const byName = Object.values(db.users).find(u => u.username.toLowerCase() === name.toLowerCase());
    if (byName) { out.add(byName.id); continue; }
    const byId = Object.values(db.users).find(u => ensureAccountId(u).toLowerCase() === name.toLowerCase());
    if (byId) out.add(byId.id);
  }
  return [...out];
}
function notifyMentions(fromId, text, kind) {
  for (const uid of resolveMentions(text)) {
    if (uid === fromId) continue;
    const target = db.users[uid];
    if (target?.blocked?.includes(fromId)) continue;
    io.to("u:" + uid).emit("mention", { from: fromId, kind, at: Date.now() });
    pushTo(uid, "إشارة إليك", "@" + fromId + " أشار إليك في " + kind, "/");
  }
}
function hasOffense(text) {
  const n = " " + normalizeText(text) + " ";
  return [...BAD_WORDS, ...SEXUAL_WORDS, ...VIOLENCE_WORDS].some(w => n.includes(" " + normalizeText(w) + " ") || n.includes(normalizeText(w)));
}
function offenseCheck(user, text) {
  if (!hasOffense(text)) return false;
  user.offenses = (user.offenses || 0) + 1;
  user.mutedUntil = user.offenses >= 3 ? Date.now() + 3600000 : user.mutedUntil;
  audit("offense", user.id + " #" + user.offenses);
  save();
  return true;
}
app.post("/api/contacts/add", auth, (req, res) => {
  // Unverified accounts may not send invitations (contact adds / QR invites)
  if (!halfVerified(req.user)) return res.status(403).json({ error: "verification_required", note: "إرسال الدعوات للنصف الموثق فأعلى — أكّد بريدك ورقم هاتفك معًا" });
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
  const pinned = req.user.pinnedChats || [];
  res.json({ chats: Object.entries(peers).map(([id, m]) => ({ user: db.users[id] ? publicUser(db.users[id]) : { id, name: id }, last: m.kind === "image" ? "🖼️ صورة" : m.kind === "voice" ? "🎤 رسالة صوتية" : m.text, at: m.at, pinned: pinned.includes(id), unread: db.messages.filter(x => x.from === id && x.to === req.user.id && !x.read).length })).sort((a, b) => (b.pinned - a.pinned) || (b.at - a.at)) });
});
app.get("/api/messages/:peer", auth, (req, res) => {
  const peer = req.params.peer;
  const hours = Math.max(req.user.chatPrefs?.[peer]?.disappearHours || 0, db.users[peer]?.chatPrefs?.[req.user.id]?.disappearHours || 0);
  const cutoff = hours ? Date.now() - hours * 3600000 : 0;
  res.json({ messages: db.messages.filter(m => ((m.from === req.user.id && m.to === peer) || (m.from === peer && m.to === req.user.id)) && m.at >= cutoff).slice(-200),
    prefs: req.user.chatPrefs?.[peer] || {} });
});

const MOMENT_CATEGORIES = ["commercial", "entertainment", "news"];
function haversineKm(a, b) {
  const R = 6371, dLat = (b.lat - a.lat) * Math.PI / 180, dLng = (b.lng - a.lng) * Math.PI / 180;
  const s = Math.sin(dLat / 2) ** 2 + Math.cos(a.lat * Math.PI / 180) * Math.cos(b.lat * Math.PI / 180) * Math.sin(dLng / 2) ** 2;
  return Math.round(2 * R * Math.asin(Math.sqrt(s)) * 10) / 10;
}
app.post("/api/location", auth, (req, res) => {
  const lat = Number(req.body?.lat), lng = Number(req.body?.lng);
  if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < 18 || lat > 37.5 || lng < -9 || lng > 12) return res.status(400).json({ error: "invalid_location" });
  if (!privacyOf(req.user).locationShare) return res.json({ ok: true, skipped: true });
  req.user.lastLocation = { lat, lng, at: Date.now() }; save();
  res.json({ ok: true });
});
app.get("/api/moments", auth, (req, res) => {
  // Following/contacts never boost visibility — the author's rating decides the order.
  // Contacts-only posts stay private to contacts; public posts compete on rating alone.
  const visible = new Set([req.user.id, ...req.user.contacts, ...Object.values(db.users).filter(u => privacyOf(u).postsAudience === "public").map(u => u.id)]);
  const cat = MOMENT_CATEGORIES.includes(req.query.category) ? req.query.category : null;
  const viewerLoc = req.user.lastLocation || req.user.business?.location || null;
  const ranked = db.moments.filter(m => visible.has(m.from) && !(req.user.blocked || []).includes(m.from) && !(db.users[m.from]?.blocked || []).includes(req.user.id) && (m.status !== "pending" || m.from === req.user.id) && (!m.publishAt || m.publishAt <= Date.now() || m.from === req.user.id) && (!cat || (m.category || "entertainment") === cat)).map(m => {
    const author = db.users[m.from];
    const trustPercent = author ? trustView(author).percent : 5;
    const ageHours = Math.max(0, (Date.now() - m.at) / 3600000);
    const freshness = Math.max(0, 10 - ageHours * 0.5);
    // Rating is the ranking: trust percent dominates; likes are a whisper, following adds nothing
    let rank = trustPercent * 10 + Math.min((m.likes?.length || 0), 20) * 0.1 - (m.dislikes?.length || 0) * 0.5 + freshness;
    const distanceKm = viewerLoc && m.location ? haversineKm(viewerLoc, m.location) : null;
    return { m, rank, trustPercent, distanceKm };
  });
  if (cat === "commercial" && viewerLoc) {
    // Nearest offers first; rating breaks ties within the same area band
    ranked.sort((a, b) => (a.distanceKm ?? 1e9) - (b.distanceKm ?? 1e9) || b.rank - a.rank);
  } else {
    ranked.sort((a, b) => b.rank - a.rank);
  }
  res.json({ moments: ranked.slice(0, 50).map(({ m, trustPercent, distanceKm }, i) => {
    const sellerInv = m.productCode ? (db.inventory?.[m.from]?.[m.productCode]) : null;
    return { ...m, distanceKm, featured: i < 3 && trustPercent >= 70, authorPercent: trustPercent, productName: sellerInv ? sellerInv.name : null, productImage: sellerInv ? sellerInv.image : null, currentPrice: sellerInv ? sellerInv.price : null, stock: sellerInv ? sellerInv.stock : null, user: db.users[m.from] ? publicUser(db.users[m.from]) : { name: m.from } };
  }) });
});
// ===== OussFeed Pro: algorithmic social network ("لأجلك") =====
// Multi-stage pipeline: candidate generation → feature scoring → diversity re-rank →
// exploration injection → pagination. RP (author reputation) stays dominant per the owner's
// rule; following never boosts. Signals: interest graph (likes/comments/shares with decay),
// affinity (transactions + messages), engagement velocity, author consistency, recency decay,
// commercial proximity, negative feedback (not-interested / mutes / dislikes), trend boost.
const FEED_W = { rp: 10, interest: 1, affinity: 1, recency: 1, quality: 1, velocity: 1, proximity: 1, trend: 1, consistency: 1 };
function feedPrefs(viewer) {
  viewer.feedPrefs = viewer.feedPrefs || { mutedAuthors: [], mutedCats: [], notInterested: [], topics: [] };
  if (!Array.isArray(viewer.feedPrefs.topics)) viewer.feedPrefs.topics = [];
  return viewer.feedPrefs;
}
// Cold-start topics a new user can pick to seed the algorithm before any engagement history.
const FEED_TOPICS = ["رياضة", "تقنية", "طبخ", "سيارات", "عقارات", "وظائف", "دراسة", "فن", "أزياء", "سفر", "صحة", "أعمال"];
function topicBoost(viewer, m) {
  const topics = feedPrefs(viewer).topics;
  if (!topics.length) return 0;
  const text = String(m.text || "");
  let hit = 0;
  for (const t of topics) { if (text.includes("#" + t) || text.includes(t)) hit++; }
  return Math.min(50, hit * 25);
}
function interestGraph(viewer) {
  const now = Date.now(); const cats = {}; const authors = {};
  for (const x of db.moments) {
    const decay = Math.max(0.2, 1 - (now - x.at) / (30 * 86400000)); // 30-day decay
    const cat = x.category || "entertainment";
    let w = 0;
    if ((x.likes || []).includes(viewer.id)) w += 10;
    const dwellMs = viewer.dwell?.[x.id] || 0;
    if (dwellMs >= 3000) w += Math.min(14, dwellMs / 1000); // watch time is a primary signal
    else if (dwellMs > 0 && dwellMs < 800) w -= 3; // quick skip = weak negative
    if ((x.comments || []).some(c => c.from === viewer.id)) w += 10;
    if ((x.shares || []).includes(viewer.id)) w += 8;
    if ((x.dislikes || []).includes(viewer.id)) w -= 12;
    if (w) { cats[cat] = (cats[cat] || 0) + w * decay; authors[x.from] = (authors[x.from] || 0) + w * decay; }
  }
  return { cats, authors };
}
function trendingTags() {
  const now = Date.now(); const tags = {};
  for (const m of db.moments) {
    const ageH = (now - m.at) / 3600000; if (ageH > 72) continue;
    const vel = (m.likes?.length || 0) + (m.comments?.length || 0) * 2 + (m.shares?.length || 0) * 2;
    for (const t of (String(m.text || "").match(/#[\p{L}\p{N}_]+/gu) || [])) {
      tags[t] = (tags[t] || 0) + 1 + vel * Math.max(0.1, 1 - ageH / 72);
    }
  }
  return Object.entries(tags).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([tag, heat]) => ({ tag, heat: Math.round(heat) }));
}
function algoScore(viewer, m, graph, trends) {
  const author = db.users[m.from];
  const rp = author ? trustView(author).percent : 5;
  const ageH = Math.max(0, (Date.now() - m.at) / 3600000);
  const recency = Math.max(0, 60 - ageH * 2);
  const cat = m.category || "entertainment";
  const interest = Math.max(-80, Math.min(120, (graph.cats[cat] || 0) + (graph.authors[m.from] || 0) * 0.5));
  let affinity = 0;
  if (m.from !== viewer.id) {
    affinity += Math.min(40, db.messages.filter(x => (x.from === viewer.id && x.to === m.from) || (x.from === m.from && x.to === viewer.id)).length * 2);
    affinity += Math.min(60, db.orders.filter(o => o.status === "delivered" && ((o.buyer === viewer.id && o.seller === m.from) || (o.seller === viewer.id && o.buyer === m.from))).length * 20);
  }
  const likes = m.likes?.length || 0, comments = m.comments?.length || 0, shares = m.shares?.length || 0, dislikes = m.dislikes?.length || 0;
  const quality = Math.min(likes, 30) * 1.5 + Math.min(comments, 20) * 3 + Math.min(shares, 15) * 4 - dislikes * 6;
  const velocity = ageH > 0 ? Math.min(80, ((likes + comments * 2 + shares * 2) / Math.max(ageH, 0.5)) * 4) : 0;
  // author consistency: regular posting cadence over 14 days
  const authorPosts = db.moments.filter(x => x.from === m.from && (Date.now() - x.at) < 14 * 86400000).length;
  const consistency = Math.min(30, authorPosts * 3);
  let proximity = 0;
  const viewerLoc = viewer.lastLocation || viewer.business?.location || null;
  if (cat === "commercial" && viewerLoc && m.location) {
    const d = haversineKm(viewerLoc, m.location);
    proximity = d <= 5 ? 50 : d <= 20 ? 30 : d <= 50 ? 15 : 0;
  }
  let trend = 0;
  for (const t of (String(m.text || "").match(/#[\p{L}\p{N}_]+/gu) || [])) {
    const hit = trends.find(x => x.tag === t); if (hit) trend = Math.max(trend, Math.min(40, hit.heat));
  }
  const topics = topicBoost(viewer, m);
  const score = rp * FEED_W.rp + interest * FEED_W.interest + affinity * FEED_W.affinity + recency * FEED_W.recency + quality * FEED_W.quality + velocity * FEED_W.velocity + proximity * FEED_W.proximity + trend * FEED_W.trend + consistency * FEED_W.consistency + topics;
  return { score, rp, reasons: [] }; // algorithm stays hidden
}
app.post("/api/feed/dwell", auth, (req, res) => {
  const items = Array.isArray(req.body?.items) ? req.body.items.slice(0, 50) : [];
  req.user.dwell ||= {};
  for (const it of items) {
    const id = String(it?.id || ""); const ms = Math.min(120000, Math.max(0, Number(it?.ms) || 0));
    if (id && ms) { const before = req.user.dwell[id] || 0; req.user.dwell[id] = Math.min(180000, before + ms);
      if (before < 3000 && req.user.dwell[id] >= 3000) { const post = db.moments.find(x => x.id === id); if (post && post.from !== req.user.id) post.views = (post.views || 0) + 1; } }
  }
  const keys = Object.keys(req.user.dwell);
  if (keys.length > 500) for (const k of keys.slice(0, keys.length - 500)) delete req.user.dwell[k];
  save(); res.json({ ok: true });
});
app.get("/api/feed", auth, (req, res) => {
  const viewer = req.user;
  const prefs = feedPrefs(viewer);
  const graph = interestGraph(viewer);
  const trends = trendingTags();
  const visible = new Set([viewer.id, ...viewer.contacts, ...Object.values(db.users).filter(u => privacyOf(u).postsAudience === "public").map(u => u.id)]);
  const pool = db.moments.filter(m => visible.has(m.from)
    && !(viewer.blocked || []).includes(m.from) && !(db.users[m.from]?.blocked || []).includes(viewer.id)
    && (m.status !== "pending" || m.from === viewer.id)
    && (!m.publishAt || m.publishAt <= Date.now())
    && !prefs.mutedAuthors.includes(m.from)
    && !prefs.mutedCats.includes(m.category || "entertainment")
    && !prefs.notInterested.includes(m.id));
  const scored = pool.map(m => ({ m, ...algoScore(viewer, m, graph, trends) })).sort((a, b) => b.score - a.score);
  // diversity re-rank: max 2 per author, max 3 consecutive same category
  const perAuthor = {}; const ranked = []; let lastCat = null, catRun = 0;
  for (const s of scored) {
    const n = perAuthor[s.m.from] || 0; if (n >= 2) continue;
    const cat = s.m.category || "entertainment";
    if (cat === lastCat && catRun >= 3) continue;
    catRun = cat === lastCat ? catRun + 1 : 1; lastCat = cat;
    perAuthor[s.m.from] = n + 1; ranked.push(s);
  }
  // exploration: 1 fresh low-RP post near the top so new voices surface
  const explore = scored.find(s => !ranked.includes(s) && (Date.now() - s.m.at) < 86400000 && s.rp < 50);
  if (explore) ranked.splice(Math.min(5, ranked.length), 0, explore);
  // pagination
  const page = Math.max(0, parseInt(req.query.page || "0", 10) || 0);
  const PAGE = 15;
  const slice = ranked.slice(page * PAGE, page * PAGE + PAGE);
  res.json({
    feed: slice.map(({ m, score, rp, reasons }) => {
      const sellerInv = m.productCode ? (db.inventory?.[m.from]?.[m.productCode]) : null;
      return { ...m, authorPercent: rp, productName: sellerInv ? sellerInv.name : null, productImage: sellerInv ? sellerInv.image : null, currentPrice: sellerInv ? sellerInv.price : null, stock: sellerInv ? sellerInv.stock : null, user: db.users[m.from] ? publicUser(db.users[m.from]) : { name: m.from } };
    }),
    page, hasMore: ranked.length > (page + 1) * PAGE, total: ranked.length, trends,
    topics: FEED_TOPICS,
    needsOnboarding: false,
    prefs: { mutedAuthors: prefs.mutedAuthors.length, mutedCats: prefs.mutedCats, topics: prefs.topics },
  });
});
app.post("/api/feed/feedback", auth, (req, res) => {
  const prefs = feedPrefs(req.user);
  const { action, postId, authorId, category } = req.body || {};
  if (action === "not_interested" && postId) { if (!prefs.notInterested.includes(postId)) prefs.notInterested.push(postId); }
  else if (action === "mute_author" && authorId) { if (!prefs.mutedAuthors.includes(authorId)) prefs.mutedAuthors.push(authorId); }
  else if (action === "mute_category" && category) { if (!prefs.mutedCats.includes(category)) prefs.mutedCats.push(category); }
  else if (action === "unmute_author" && authorId) prefs.mutedAuthors = prefs.mutedAuthors.filter(x => x !== authorId);
  else if (action === "unmute_category" && category) prefs.mutedCats = prefs.mutedCats.filter(x => x !== category);
  else return res.status(400).json({ error: "bad_action" });
  save(); res.json({ ok: true });
});
app.get("/api/feed/suggestions", auth, (req, res) => {
  const viewer = req.user;
  const mine = new Set([viewer.id, ...viewer.contacts]);
  const myContacts = new Set(viewer.contacts);
  const suggestions = Object.values(db.users)
    .filter(u => !mine.has(u.id) && privacyOf(u).postsAudience === "public" && !(viewer.blocked || []).includes(u.id))
    .map(u => {
      const mutual = (u.contacts || []).filter(c => myContacts.has(c)).length;
      const rp = trustView(u).percent;
      const tx = db.orders.filter(o => o.status === "delivered" && ((o.buyer === viewer.id && o.seller === u.id) || (o.seller === viewer.id && o.buyer === u.id))).length;
      return { user: publicUser(u), rp, mutual, score: rp * 2 + mutual * 25 + tx * 30 };
    })
    .sort((a, b) => b.score - a.score).slice(0, 8);
  res.json({ suggestions });
});
app.get("/api/feed/trending", auth, (req, res) => res.json({ trends: trendingTags() }));
app.post("/api/feed/interests", auth, (req, res) => {
  const prefs = feedPrefs(req.user);
  const wanted = Array.isArray(req.body?.topics) ? req.body.topics : [];
  prefs.topics = [...new Set(wanted.map(t => String(t).replace(/^#/, "").trim()).filter(t => FEED_TOPICS.includes(t)))].slice(0, 8);
  save(); res.json({ ok: true, topics: prefs.topics });
});

// ===== Channels (قنوات): one-way broadcast, ranked by RP + followers =====
function channelsDb() { db.channels = db.channels || []; return db.channels; }
function channelView(c, viewer) {
  const owner = db.users[c.owner];
  return { id: c.id, name: c.name, desc: c.desc || "", owner: c.owner, ownerName: owner ? owner.name : c.owner,
    ownerVerified: owner ? verifLevel(owner) === "full" : false, ownerOfficial: !!(owner && owner.official),
    rp: owner ? trustView(owner).percent : 5, followers: c.followers.length,
    following: viewer ? c.followers.includes(viewer.id) : false, mine: viewer ? c.owner === viewer.id : false,
    posts: (c.posts || []).slice(-30).reverse(), createdAt: c.createdAt };
}
app.get("/api/channels", auth, (req, res) => {
  const list = channelsDb().map(c => channelView(c, req.user))
    .sort((a, b) => (b.following - a.following) || (b.rp * 10 + b.followers * 5) - (a.rp * 10 + a.followers * 5));
  res.json({ channels: list });
});
app.post("/api/channels", auth, (req, res) => {
  if (!halfVerified(req.user)) return res.status(403).json({ error: "half_verification_first", note: "إنشاء قناة للنصف الموثق فأعلى" });
  if (channelsDb().some(c => c.owner === req.user.id)) return res.status(400).json({ error: "one_channel_only", note: "قناة واحدة لكل حساب" });
  const name = String(req.body?.name || "").trim().slice(0, 60);
  if (name.length < 3) return res.status(400).json({ error: "name_too_short" });
  if (hasOffense(name + " " + String(req.body?.desc || ""))) { offenseCheck(req.user, name); return res.status(400).json({ error: "content_blocked" }); }
  const c = { id: "ch-" + Math.random().toString(36).slice(2, 10), owner: req.user.id, name,
    desc: String(req.body?.desc || "").trim().slice(0, 200), followers: [req.user.id], posts: [], createdAt: Date.now() };
  channelsDb().push(c); save();
  res.json({ channel: channelView(c, req.user) });
});
app.post("/api/channels/:id/follow", auth, (req, res) => {
  const c = channelsDb().find(x => x.id === req.params.id);
  if (!c) return res.status(404).json({ error: "not_found" });
  const i = c.followers.indexOf(req.user.id);
  if (i >= 0) c.followers.splice(i, 1); else c.followers.push(req.user.id);
  save(); res.json({ channel: channelView(c, req.user) });
});
app.post("/api/channels/:id/post", auth, (req, res) => {
  const c = channelsDb().find(x => x.id === req.params.id);
  if (!c) return res.status(404).json({ error: "not_found" });
  if (c.owner !== req.user.id) return res.status(403).json({ error: "owner_only" });
  const text = String(req.body?.text || "").trim().slice(0, 2000);
  if (!text && !req.body?.image && !req.body?.audio) return res.status(400).json({ error: "empty", note: "اكتب شيئًا أو أرفق صورة أو سجّل صوتك" });
  if (hasOffense(text)) { offenseCheck(req.user, text); return res.status(400).json({ error: "content_blocked" }); }
  const post = { id: "cp-" + Math.random().toString(36).slice(2, 10), text, at: Date.now(), views: 0, likes: [] };
  c.posts.push(post); save();
  for (const f of c.followers) { if (f !== req.user.id) io.to("u:" + f).emit("channelPost", { channel: c.name, text: text.slice(0, 80) }); pushTo(f, "📣 " + c.name, text.slice(0, 80), "/"); }
  res.json({ channel: channelView(c, req.user) });
});
app.post("/api/channels/:id/posts/:postId/like", auth, (req, res) => {
  const c = channelsDb().find(x => x.id === req.params.id);
  const post = c && (c.posts || []).find(p => p.id === req.params.postId);
  if (!post) return res.status(404).json({ error: "not_found" });
  const i = post.likes.indexOf(req.user.id);
  if (i >= 0) post.likes.splice(i, 1); else post.likes.push(req.user.id);
  save(); res.json({ likes: post.likes.length });
});


// ---- Stories: 24-hour photo/text updates ----
// Audience: "all" (default) or "close" (author's close-friends list only).
function storyVisibleTo(st, viewer) {
  const author = db.users[st.from]; if (!author) return false;
  if (st.from === viewer.id) return true;
  if ((viewer.blocked || []).includes(st.from) || (author.blocked || []).includes(viewer.id)) return false;
  if (st.audience === "close") return (author.closeFriends || []).includes(viewer.id);
  return true;
}
app.get("/api/stories", auth, (req, res) => {
  const cutoff = Date.now() - 24 * 3600 * 1000;
  db.stories = (db.stories || []).filter(st => st.at > cutoff);
  const byUser = {};
  for (const st of db.stories) {
    if (!storyVisibleTo(st, req.user)) continue;
    const u = db.users[st.from]; if (!u) continue;
    const mine = st.from === req.user.id;
    (byUser[st.from] ||= { user: { id: u.id, username: u.username, name: u.name, avatar: u.avatar || "🙂", photo: u.photo || null, verified: u.verif?.id === "approved", official: !!u.official }, items: [] })
      .items.push({ id: st.id, text: st.text || "", image: st.image || null, bg: st.bg || null, at: st.at, audience: st.audience || "all", seen: (st.views || []).includes(req.user.id), liked: (st.likes || []).includes(req.user.id), myReaction: (st.reactions || {})[req.user.id] || null, views: mine ? (st.views || []).length : undefined, likes: mine ? (st.likes || []).length : undefined });
  }
  const groups = Object.values(byUser).sort((a, b) => (a.user.id === req.user.id ? -1 : b.user.id === req.user.id ? 1 : Math.max(...b.items.map(i => i.at)) - Math.max(...a.items.map(i => i.at))));
  res.json({ groups });
});
// Close friends: the private list behind "close" stories
app.get("/api/close-friends", auth, (req, res) => {
  const close = new Set(req.user.closeFriends || []);
  const candIds = new Set([...(req.user.contacts || []), ...(req.user.following || []), ...(req.user.followers || [])]);
  const candidates = [...candIds].filter(id => db.users[id]).map(id => ({ user: publicUser(db.users[id], req.user), close: close.has(id) }));
  res.json({ candidates, count: close.size });
});
app.post("/api/close-friends/:id", auth, (req, res) => {
  const target = db.users[req.params.id];
  if (!target || target.id === req.user.id) return res.status(404).json({ error: "not_found" });
  req.user.closeFriends ||= [];
  const i = req.user.closeFriends.indexOf(target.id);
  if (i >= 0) req.user.closeFriends.splice(i, 1); else req.user.closeFriends.push(target.id);
  save(); res.json({ ok: true, close: i < 0, count: req.user.closeFriends.length });
});
app.post("/api/stories", express.json({ limit: "40mb" }), auth, (req, res) => {
  const text = String(req.body?.text || "").slice(0, 200);
  if (!text && !req.body?.image) return res.status(400).json({ error: "empty", note: "أضف صورة أو نصًا لقصتك" });
  if (offenseCheck(req.user, text)) return res.status(400).json({ error: "offensive_language", note: "الألفاظ المسيئة محظورة في OussChat" });
  const st = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, text, at: Date.now(), views: [], likes: [], reactions: {}, audience: req.body?.audience === "close" ? "close" : "all" };
  if (["sea","sunset","forest","rose","night","sand","violet","mint"].includes(req.body?.bg)) st.bg = req.body.bg;
  if (req.body?.image) {
    const img = String(req.body.image).match(/^data:image\/(jpeg|png|webp|gif);base64,([A-Za-z0-9+/=]+)$/);
    if (!img) return res.status(400).json({ error: "bad_image", note: "صيغة الصورة غير مدعومة" });
    const buf = Buffer.from(img[2], "base64");
    if (buf.length > 30 * 1024 * 1024) return res.status(400).json({ error: "image_too_large", note: "الصورة ضخمة جدًا" });
    const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
    const file = "story-" + crypto.randomBytes(8).toString("hex") + "." + img[1].replace("jpeg", "jpg");
    fs.writeFileSync(path.join(dir, file), buf);
    st.image = file;
  }
  (db.stories ||= []).push(st); save();
  res.json({ ok: true, story: st });
});
app.post("/api/stories/:id/view", auth, (req, res) => {
  const st = (db.stories || []).find(x => x.id === req.params.id);
  if (st && storyVisibleTo(st, req.user) && st.from !== req.user.id && !(st.views ||= []).includes(req.user.id)) { st.views.push(req.user.id); save(); }
  res.json({ ok: true });
});
app.delete("/api/stories/:id", auth, (req, res) => {
  const i = (db.stories || []).findIndex(x => x.id === req.params.id);
  if (i < 0) return res.status(404).json({ error: "not_found" });
  if (db.stories[i].from !== req.user.id) return res.status(403).json({ error: "not_yours" });
  db.stories.splice(i, 1); save(); res.json({ ok: true });
});
// Owner-only audience sheet: who viewed, liked and reacted
app.get("/api/stories/:id/viewers", auth, (req, res) => {
  const st = (db.stories || []).find(x => x.id === req.params.id);
  if (!st) return res.status(404).json({ error: "not_found" });
  if (st.from !== req.user.id) return res.status(403).json({ error: "not_yours" });
  const brief = id => db.users[id] ? { id, name: db.users[id].name, username: db.users[id].username, avatar: db.users[id].avatar || "🙂", photo: db.users[id].photo || null } : { id, name: id };
  res.json({ viewers: (st.views || []).map(brief), likers: (st.likes || []).map(brief), reactions: Object.entries(st.reactions || {}).map(([id, emoji]) => ({ user: brief(id), emoji })) });
});
app.post("/api/stories/:id/react", auth, (req, res) => {
  const st = (db.stories || []).find(x => x.id === req.params.id);
  if (!st || !storyVisibleTo(st, req.user)) return res.status(404).json({ error: "not_found" });
  const emoji = ["❤️", "😂", "🔥", "👏", "😮", "😢"].includes(req.body?.emoji) ? req.body.emoji : null;
  if (!emoji) return res.status(400).json({ error: "bad_reaction" });
  st.reactions ||= {};
  if (st.reactions[req.user.id] === emoji) delete st.reactions[req.user.id];
  else { st.reactions[req.user.id] = emoji; if (st.from !== req.user.id) notify(st.from, "story_reaction", req.user.name + " تفاعل مع قصتك " + emoji, st.id); }
  save(); res.json({ ok: true, myReaction: st.reactions[req.user.id] || null });
});
// Reply to a story lands in the private chat, under the same acceptance rules as messaging
app.post("/api/stories/:id/reply", auth, (req, res) => {
  const st = (db.stories || []).find(x => x.id === req.params.id);
  if (!st || !storyVisibleTo(st, req.user)) return res.status(404).json({ error: "not_found" });
  const target = db.users[st.from];
  if (!target || target.id === req.user.id) return res.status(400).json({ error: "bad_target" });
  const text = String(req.body?.text || "").trim().slice(0, 1000);
  if (!text) return res.status(400).json({ error: "empty", note: "اكتب ردًا على القصة" });
  if (req.user.mutedUntil && req.user.mutedUntil > Date.now()) return res.status(403).json({ error: "muted", note: "أنت مقيّد مؤقتًا بسبب ألفاظ مسيئة" });
  if ((req.user.blocked || []).includes(target.id) || (target.blocked || []).includes(req.user.id)) return res.status(403).json({ error: "user_blocked", note: "الحظر مفعّل بينكما" });
  if (tagOrAccountShare(text, target.id)) return res.status(400).json({ error: "tag_or_share_banned", note: "مشاركة حسابات المنصات الخارجية ممنوعة" });
  db.msgRequests = db.msgRequests || [];
  const mutual = (target.contacts || []).includes(req.user.id) && (req.user.contacts || []).includes(target.id);
  const reqRec = db.msgRequests.find(r => (r.from === req.user.id && r.to === target.id) || (r.from === target.id && r.to === req.user.id));
  const accepted = mutual || reqRec?.status === "accepted" || db.messages.some(m => m.from === target.id && m.to === req.user.id);
  if (!accepted) {
    if (reqRec?.status === "declined") return res.status(403).json({ error: "request_declined", note: "رفض الطرف الآخر طلب المراسلة" });
    if (db.messages.some(m => m.from === req.user.id && m.to === target.id)) return res.status(403).json({ error: "awaiting_acceptance", note: "أرسلت رسالة الطلب — انتظر قبول الطرف الآخر قبل إرسال المزيد" });
  }
  if (offenseCheck(req.user, text)) return res.status(400).json({ error: "offensive_language", note: "الألفاظ المسيئة محظورة في OussChat" });
  if (!accepted && !reqRec) { db.msgRequests.push({ id: crypto.randomBytes(6).toString("hex"), from: req.user.id, to: target.id, status: "pending", at: Date.now() }); try { io.to("u:" + target.id).emit("msgRequest", { from: req.user.id, fromName: req.user.name }); } catch {} }
  const msg = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, to: target.id, kind: "text", text, media: null, mediaUrl: null, viewOnce: false, viewed: false, replyTo: null, storyRef: { storyId: st.id, text: (st.text || "").slice(0, 80), image: st.image || null }, read: false, edited: false, at: Date.now() };
  db.messages.push(msg);
  notify(target.id, "story_reply", req.user.name + " رد على قصتك: " + text.slice(0, 60), st.id);
  save();
  try { io.to("u:" + target.id).emit("message", msg); } catch {}
  try { pushTo(target.id, req.user.name, "↩️ رد على قصتك: " + text.slice(0, 80)); } catch {}
  res.json({ ok: true, messageId: msg.id, request: !accepted });
});

app.post("/api/moments", express.json({ limit: "40mb" }), auth, (req, res) => {
  const text = String(req.body?.text || "").slice(0, 500);
  if (!text && !req.body?.image) return res.status(400).json({ error: "empty", note: "اكتب شيئًا أو أرفق صورة" });
  if (req.user.mutedUntil && req.user.mutedUntil > Date.now()) return res.status(403).json({ error: "muted", note: "أنت مقيّد مؤقتًا بسبب ألفاظ مسيئة" });
  if (offenseCheck(req.user, text)) return res.status(400).json({ error: "offensive_language", note: "الألفاظ المسيئة محظورة في OussChat" });
  if (tagOrAccountShare(text)) return res.status(400).json({ error: "tag_or_share_banned", note: "روابط حسابات المنصات الخارجية ممنوعة" });
  // Posting is open to every signed-in account (owner removed the verification condition 2026-12-18)
  const category = MOMENT_CATEGORIES.includes(req.body?.category) ? req.body.category : "entertainment";
  // Pop-up ads are strictly banned: commercial posts may not carry external links or popup/redirect bait
  if (category === "commercial" && /(https?:\/\/|www\.|bit\.ly|t\.me\/|wa\.me)/i.test(text)) return res.status(400).json({ error: "popup_ads_banned", note: "الإعلانات المنبثقة والروابط الخارجية ممنوعة منعًا باتًا في OussChat" });
  if (category === "commercial" && bannedGood(text)) return res.status(403).json({ error: "banned_goods", note: "هذه السلعة محظورة بموجب القانون الجزائري" });
  // Advertising pages/posts are forbidden without approval of the app admin or a moderator
  const m = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, text, category, likes: [], at: Date.now(), status: category === "commercial" ? "pending" : "approved", productCode: String(req.body?.productCode || "").trim().slice(0, 40) || null };
  const POST_BGS = ["sea", "sunset", "forest", "rose", "night", "sand", "violet", "mint"];
  if (POST_BGS.includes(req.body?.bg)) m.bg = req.body.bg;
  if (category !== "commercial" && req.body?.image) {
    const img = String(req.body.image).match(/^data:image\/(jpeg|png|webp|gif);base64,([A-Za-z0-9+/=]+)$/);
    if (!img) return res.status(400).json({ error: "bad_image", note: "صيغة الصورة غير مدعومة" });
    const buf = Buffer.from(img[2], "base64");
    if (buf.length > 30 * 1024 * 1024) return res.status(400).json({ error: "image_too_large", note: "الصورة ضخمة جدًا" });
    const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
    const file = "post-" + crypto.randomBytes(8).toString("hex") + "." + img[1].replace("jpeg", "jpg");
    fs.writeFileSync(path.join(dir, file), buf);
    m.image = file;
  }
  for (const mention of (text.match(/@([\p{L}\p{N}_.-]+)/gu) || [])) {
    const target = Object.values(db.users).find(u => u.username === mention.slice(1));
    if (target && target.id !== req.user.id) notify(target.id, "mention", req.user.name + " ذكرك في منشور", m.id);
  }
  if (req.body?.audio) {
    const aud = String(req.body.audio).match(/^data:audio\/(webm|ogg|mp4|mpeg);base64,([A-Za-z0-9+/=]+)$/);
    if (!aud) return res.status(400).json({ error: "bad_audio", note: "صيغة الصوت غير مدعومة" });
    const buf = Buffer.from(aud[2], "base64");
    if (buf.length > 15 * 1024 * 1024) return res.status(400).json({ error: "audio_too_large", note: "التسجيل طويل جدًا" });
    const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
    const file = "voice-" + crypto.randomBytes(8).toString("hex") + "." + aud[1].replace("mpeg", "mp3");
    fs.writeFileSync(path.join(dir, file), buf);
    m.audio = file;
  }
  if (req.body?.feeling) m.feeling = String(req.body.feeling).slice(0, 40);
  if (req.body?.poll?.question && Array.isArray(req.body.poll.options)) {
    const options = req.body.poll.options.map(o => String(o).trim().slice(0, 60)).filter(Boolean).slice(0, 4);
    if (options.length >= 2) m.poll = { question: String(req.body.poll.question).slice(0, 140), options: options.map(text => ({ text, votes: [] })) };
  }
  if (Array.isArray(req.body?.images) && req.body.images.length) {
    m.images = [];
    for (const raw of req.body.images.slice(0, 6)) {
      const img = String(raw).match(/^data:image\/(jpeg|png|webp|gif);base64,([A-Za-z0-9+/=]+)$/);
      if (!img) continue;
      const buf = Buffer.from(img[2], "base64");
      if (buf.length > 30 * 1024 * 1024) continue;
      const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
      const file = "post-" + crypto.randomBytes(8).toString("hex") + "." + img[1].replace("jpeg", "jpg");
      fs.writeFileSync(path.join(dir, file), buf);
      m.images.push(file);
    }
    if (m.images.length && !m.image) m.image = m.images[0];
  }
  if (category === "commercial") {
    // Strict commercial rules: verified seller identity + product photo + clear map point in Algeria
    if (req.user.verif?.id !== "approved") return res.status(403).json({ error: "seller_id_required", note: "النشر التجاري يتطلب توثيق الهوية" });
    // Shops sell by product code from the storekeeper inventory; freelance accounts are free of categories and codes — they offer services at a declared price
    const isFreelance = req.user.business?.type === "freelance";
    if (isFreelance) {
      const price = Math.round(Number(req.body?.price) || 0);
      if (!price || price < 100) return res.status(400).json({ error: "price_required", note: "حدّد سعر خدمتك (100 دج على الأقل)" });
      m.price = price; m.service = true;
    } else {
      if (!m.productCode) return res.status(400).json({ error: "product_code_required", note: "الشراء والبيع يكونان بالرمز — أضف رمز السلعة من مخزونك" });
      if (!db.inventory?.[req.user.username]?.[m.productCode]) return res.status(400).json({ error: "code_not_in_inventory", note: "الرمز غير موجود في مخزونك — أدخل السلعة أولًا عند أمين المخزن" });
    }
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
  const publishAt = Number(req.body?.publishAt) || 0;
  if (publishAt > Date.now() + 60000 && publishAt < Date.now() + 30 * 86400000 && category !== "commercial") { m.publishAt = publishAt; m.at = publishAt; }
  db.moments.push(m); save(); if (m.status === "approved" && !m.publishAt) notifyMentions(req.user.id, text, "منشور"); res.json({ ok: true, moment: m, scheduled: !!m.publishAt });
});
app.get("/api/moments/scheduled", auth, (req, res) => {
  const list = db.moments.filter(m => m.from === req.user.id && m.publishAt && m.publishAt > Date.now()).sort((a, b) => a.publishAt - b.publishAt)
    .map(m => ({ id: m.id, text: m.text, publishAt: m.publishAt, category: m.category }));
  res.json({ scheduled: list });
});
app.post("/api/moments/:id/publish-now", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id && x.from === req.user.id);
  if (!m) return res.status(404).json({ error: "not_found" });
  if (m.publishAt) { m.publishAt = null; m.at = Date.now(); save(); notifyMentions(req.user.id, m.text || "", "منشور"); }
  res.json({ ok: true });
});
app.post("/api/moments/:id/dislike", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: "not_found" });
  m.dislikes = m.dislikes || [];
  if (m.dislikes.includes(req.user.id)) m.dislikes = m.dislikes.filter(id => id !== req.user.id);
  else { m.dislikes.push(req.user.id); m.likes = (m.likes || []).filter(id => id !== req.user.id); }
  save(); res.json({ ok: true, dislikes: m.dislikes.length, likes: m.likes.length });
});

// ---- Social core: comments, saves, follows, notifications, profiles ----
function notify(toId, kind, text, refId) {
  if (!toId || toId === undefined) return;
  const u = db.users[toId]; if (!u) return;
  (u.notifications ||= []).unshift({ id: crypto.randomBytes(5).toString("hex"), kind, text, refId: refId || null, at: Date.now(), read: false });
  u.notifications = u.notifications.slice(0, 100);
}
app.post("/api/moments/:id/comments", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: "not_found" });
  const text = String(req.body?.text || "").trim().slice(0, 300);
  if (!text) return res.status(400).json({ error: "empty", note: "اكتب تعليقًا" });
  if (offenseCheck(req.user, text)) return res.status(400).json({ error: "offensive_language", note: "الألفاظ المسيئة محظورة في OussChat" });
  const c = { id: crypto.randomBytes(5).toString("hex"), from: req.user.id, text, at: Date.now(), likes: [] };
  (m.comments ||= []).push(c);
  if (m.from !== req.user.id) notify(m.from, "comment", req.user.name + " علّق على منشورك: " + text.slice(0, 60), m.id);
  save();
  res.json({ ok: true, comment: { ...c, user: publicUser(req.user, req.user) }, count: m.comments.length });
});
app.get("/api/moments/:id/comments", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: "not_found" });
  res.json({ comments: (m.comments || []).map(c => ({ ...c, user: db.users[c.from] ? publicUser(db.users[c.from], req.user) : { name: c.from } })) });
});
app.post("/api/moments/:id/save", auth, (req, res) => {
  req.user.savedPosts ||= [];
  const i = req.user.savedPosts.indexOf(req.params.id);
  if (i >= 0) req.user.savedPosts.splice(i, 1); else req.user.savedPosts.unshift(req.params.id);
  save(); res.json({ ok: true, saved: i < 0 });
});
app.get("/api/saved", auth, (req, res) => {
  const ids = req.user.savedPosts || [];
  res.json({ posts: ids.map(id => db.moments.find(m => m.id === id)).filter(Boolean).map(m => ({ ...m, authorPercent: db.users[m.from] ? trustView(db.users[m.from]).percent : 5, user: db.users[m.from] ? publicUser(db.users[m.from], req.user) : { name: m.from } })) });
});
app.post("/api/users/:id/follow", auth, (req, res) => {
  const target = db.users[req.params.id];
  if (!target || target.id === req.user.id) return res.status(404).json({ error: "not_found" });
  req.user.following ||= []; target.followers ||= [];
  const i = req.user.following.indexOf(target.id);
  if (i >= 0) { req.user.following.splice(i, 1); target.followers = target.followers.filter(id => id !== req.user.id); }
  else { req.user.following.push(target.id); target.followers.push(req.user.id); notify(target.id, "follow", req.user.name + " بدأ بمتابعتك", req.user.id); }
  save(); res.json({ ok: true, following: i < 0, followers: target.followers.length });
});
app.get("/api/profile/:id", auth, (req, res) => {
  const u = db.users[req.params.id] || Object.values(db.users).find(x => x.username === req.params.id);
  if (!u) return res.status(404).json({ error: "not_found" });
  const posts = db.moments.filter(m => m.from === u.id && m.status !== "pending" && (!m.publishAt || m.publishAt <= Date.now() || u.id === req.user.id)).sort((a, b) => (b.pinned?1:0) - (a.pinned?1:0) || b.at - a.at);
  res.json({ user: { ...publicUser(u, req.user), rp: trustView(u).percent, followers: (u.followers || []).length, following: (u.following || []).length, postsCount: posts.length, isFollowing: (req.user.following || []).includes(u.id), isMe: u.id === req.user.id },
    posts: posts.map(m => ({ ...m, authorPercent: trustView(u).percent, user: publicUser(u, req.user) })) });
});
app.get("/api/notifications", auth, (req, res) => {
  const list = req.user.notifications || [];
  res.json({ notifications: list, unread: list.filter(n => !n.read).length });
});
app.post("/api/notifications/read", auth, (req, res) => {
  (req.user.notifications || []).forEach(n => n.read = true); save(); res.json({ ok: true });
});


// ---- More social: edit/delete own posts, story likes, suggestions ----
app.delete("/api/moments/:id", auth, (req, res) => {
  const i = db.moments.findIndex(x => x.id === req.params.id);
  if (i < 0) return res.status(404).json({ error: "not_found" });
  if (db.moments[i].from !== req.user.id && !req.user.official) return res.status(403).json({ error: "not_yours" });
  db.moments.splice(i, 1); save(); res.json({ ok: true });
});
app.patch("/api/moments/:id", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: "not_found" });
  if (m.from !== req.user.id) return res.status(403).json({ error: "not_yours" });
  const text = String(req.body?.text || "").slice(0, 500);
  if (offenseCheck(req.user, text)) return res.status(400).json({ error: "offensive_language", note: "الألفاظ المسيئة محظورة" });
  m.text = text; m.editedAt = Date.now(); save(); res.json({ ok: true });
});
app.post("/api/stories/:id/like", auth, (req, res) => {
  const st = (db.stories || []).find(x => x.id === req.params.id);
  if (!st || !storyVisibleTo(st, req.user)) return res.status(404).json({ error: "not_found" });
  st.likes ||= [];
  const i = st.likes.indexOf(req.user.id);
  if (i >= 0) st.likes.splice(i, 1);
  else { st.likes.push(req.user.id); if (st.from !== req.user.id) notify(st.from, "like", req.user.name + " أعجب بقصتك ❤️", st.id); }
  save(); res.json({ ok: true, liked: i < 0, likes: st.likes.length });
});
app.get("/api/suggestions/people", auth, (req, res) => {
  const following = new Set(req.user.following || []);
  const people = Object.values(db.users)
    .filter(u => u.id !== req.user.id && !following.has(u.id) && !(req.user.blocked || []).includes(u.id))
    .map(u => ({ ...publicUser(u, req.user), rp: trustView(u).percent, followers: (u.followers || []).length }))
    .sort((a, b) => b.rp - a.rp).slice(0, 10);
  res.json({ people });
});


app.post("/api/moments/:id/vote", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m?.poll) return res.status(404).json({ error: "no_poll" });
  const idx = Number(req.body?.option);
  if (!m.poll.options[idx]) return res.status(400).json({ error: "bad_option" });
  m.poll.options.forEach(o => o.votes = o.votes.filter(id => id !== req.user.id));
  m.poll.options[idx].votes.push(req.user.id);
  save();
  res.json({ ok: true, poll: m.poll });
});

// ---- Events ----
app.get("/api/events", auth, (req, res) => {
  const list = (db.events || []).filter(e => e.at > Date.now() - 86400000).sort((a,b)=>a.at-b.at)
    .map(e => ({ ...e, going: e.attendees.includes(req.user.id), user: db.users[e.from] ? publicUser(db.users[e.from], req.user) : { name: e.from } }));
  res.json({ events: list });
});
app.post("/api/events", auth, (req, res) => {
  const title = String(req.body?.title || "").trim().slice(0, 80);
  const at = Number(req.body?.at) || 0;
  if (!title || at < Date.now()) return res.status(400).json({ error: "bad_event", note: "عنوان وتاريخ مستقبلي مطلوبان" });
  if (offenseCheck(req.user, title)) return res.status(400).json({ error: "offensive_language" });
  const e = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, title, place: String(req.body?.place || "").slice(0, 80), at, attendees: [req.user.id], createdAt: Date.now() };
  (db.events ||= []).push(e); save(); res.json({ ok: true, event: e });
});
app.post("/api/events/:id/rsvp", auth, (req, res) => {
  const e = (db.events || []).find(x => x.id === req.params.id);
  if (!e) return res.status(404).json({ error: "not_found" });
  const i = e.attendees.indexOf(req.user.id);
  if (i >= 0) e.attendees.splice(i, 1);
  else { e.attendees.push(req.user.id); if (e.from !== req.user.id) notify(e.from, "event", req.user.name + " سيحضر: " + e.title, e.id); }
  save(); res.json({ ok: true, going: i < 0, count: e.attendees.length });
});

app.post("/api/moments/:id/pin", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m || m.from !== req.user.id) return res.status(404).json({ error: "not_found" });
  db.moments.forEach(x => { if (x.from === req.user.id) x.pinned = false; });
  m.pinned = true; save(); res.json({ ok: true });
});

// ---- ICE servers for calls & audio rooms (STUN always; TURN when the owner configures env) ----
app.get("/api/ice", auth, (req, res) => {
  const iceServers = [{ urls: ["stun:stun.l.google.com:19302", "stun:stun1.l.google.com:19302", "stun:stun2.l.google.com:19302"] }];
  const turnUrls = String(process.env.TURN_URLS || "").split(",").map(x => x.trim()).filter(Boolean);
  const turn = turnUrls.length > 0 && !!process.env.TURN_USERNAME && !!process.env.TURN_CREDENTIAL;
  if (turn) iceServers.push({ urls: turnUrls, username: process.env.TURN_USERNAME, credential: process.env.TURN_CREDENTIAL });
  res.json({ iceServers, turn });
});

// ---- Live audio rooms (WebRTC mesh: speakers send, listeners receive; text chat alongside) ----
const ROOM_MAX_SPEAKERS = 8;
const ROOM_REACTIONS = ["❤️", "😂", "🔥", "👏", "😮", "😢", "👍"];
function roomEnsure(r) {
  r.speakers ||= [r.host]; r.hands ||= []; r.reactions ||= [];
  if (!r.speakers.includes(r.host)) r.speakers.unshift(r.host);
  return r;
}
function roomView(r, viewer) {
  roomEnsure(r);
  const pub = (id) => db.users[id] ? { ...publicUser(db.users[id], viewer), isHost: id === r.host } : { id, name: id, isHost: id === r.host };
  const role = r.host === viewer.id ? "host" : r.speakers.includes(viewer.id) ? "speaker" : r.hands.includes(viewer.id) ? "hand" : "listener";
  return { id: r.id, title: r.title, live: r.live, host: r.host, startedAt: r.startedAt,
    listeners: r.listeners.length, role, myHand: r.hands.includes(viewer.id),
    speakers: r.speakers.map(pub), hands: r.hands.map(pub),
    audience: r.listeners.slice(0, 60).map(pub),
    reactions: r.reactions.slice(-24).map(x => ({ ...x, user: pub(x.from) })),
    messages: r.messages.slice(-60).map(m => ({ ...m, user: pub(m.from) })) };
}
function roomEmit(r, ev, payload) { try { io.to("room:" + r.id).emit(ev, payload); } catch {} }
app.get("/api/rooms", auth, (req, res) => {
  const list = (db.rooms || []).filter(r => r.live).map(r => { roomEnsure(r); return { id: r.id, title: r.title, host: db.users[r.host] ? publicUser(db.users[r.host], req.user) : { name: r.host }, listeners: r.listeners.length, speakers: r.speakers.length, startedAt: r.startedAt }; });
  res.json({ rooms: list });
});
app.post("/api/rooms", auth, (req, res) => {
  const title = String(req.body?.title || "").trim().slice(0, 80);
  if (!title) return res.status(400).json({ error: "empty", note: "عنوان الغرفة مطلوب" });
  if (offenseCheck(req.user, title)) return res.status(400).json({ error: "offensive_language" });
  (db.rooms ||= []).forEach(r => { if (r.host === req.user.id) r.live = false; });
  const room = { id: crypto.randomBytes(6).toString("hex"), host: req.user.id, title, live: true, listeners: [req.user.id], speakers: [req.user.id], hands: [], reactions: [], messages: [], startedAt: Date.now() };
  db.rooms.push(room); save(); res.json({ ok: true, room: { id: room.id, title } });
});
app.post("/api/rooms/:id/end", auth, (req, res) => {
  const r = (db.rooms || []).find(x => x.id === req.params.id);
  if (!r || r.host !== req.user.id) return res.status(404).json({ error: "not_found" });
  r.live = false; save(); roomEmit(r, "room:ended", { roomId: r.id }); res.json({ ok: true });
});
app.get("/api/rooms/:id", auth, (req, res) => {
  const r = (db.rooms || []).find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  roomEnsure(r);
  if (r.live && !r.listeners.includes(req.user.id)) { r.listeners.push(req.user.id); save(); roomEmit(r, "room:state", { roomId: r.id }); }
  res.json({ room: roomView(r, req.user) });
});
app.post("/api/rooms/:id/hand", auth, (req, res) => {
  const r = (db.rooms || []).find(x => x.id === req.params.id && x.live);
  if (!r) return res.status(404).json({ error: "not_live", note: "الغرفة انتهت" });
  roomEnsure(r);
  if (r.speakers.includes(req.user.id)) return res.json({ ok: true, role: r.host === req.user.id ? "host" : "speaker", myHand: false });
  const raise = req.body?.raise !== false;
  r.hands = r.hands.filter(id => id !== req.user.id);
  if (raise) r.hands.push(req.user.id);
  if (!r.listeners.includes(req.user.id)) r.listeners.push(req.user.id);
  save(); roomEmit(r, "room:state", { roomId: r.id });
  res.json({ ok: true, role: raise ? "hand" : "listener", myHand: raise });
});
app.post("/api/rooms/:id/speaker", auth, (req, res) => {
  const r = (db.rooms || []).find(x => x.id === req.params.id && x.live);
  if (!r) return res.status(404).json({ error: "not_live", note: "الغرفة انتهت" });
  if (r.host !== req.user.id) return res.status(403).json({ error: "host_only", note: "صاحب الغرفة فقط يدير المتحدثين" });
  roomEnsure(r);
  const userId = String(req.body?.userId || "");
  if (!db.users[userId] || !r.listeners.includes(userId)) return res.status(404).json({ error: "not_in_room", note: "هذا الشخص ليس في الغرفة" });
  if (req.body?.allow === false) {
    if (userId === r.host) return res.status(400).json({ error: "host_speaker", note: "صاحب الغرفة متحدث دائمًا" });
    r.speakers = r.speakers.filter(id => id !== userId);
  } else {
    if (!r.speakers.includes(userId) && r.speakers.length >= ROOM_MAX_SPEAKERS) return res.status(400).json({ error: "speakers_full", note: "المنصة ممتلئة (8 متحدثين)" });
    if (!r.speakers.includes(userId)) r.speakers.push(userId);
    r.hands = r.hands.filter(id => id !== userId);
    notify(userId, "room_speaker", "🎙️ دعاك صاحب الغرفة «" + r.title + "» للحديث — صرت متحدثًا", r.id);
  }
  save(); roomEmit(r, "room:state", { roomId: r.id });
  res.json({ ok: true, speakers: r.speakers.length });
});
app.post("/api/rooms/:id/leave", auth, (req, res) => {
  const r = (db.rooms || []).find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  roomEnsure(r);
  if (r.host === req.user.id) { r.live = false; save(); roomEmit(r, "room:ended", { roomId: r.id }); return res.json({ ok: true, ended: true }); }
  r.listeners = r.listeners.filter(id => id !== req.user.id);
  r.speakers = r.speakers.filter(id => id !== req.user.id);
  r.hands = r.hands.filter(id => id !== req.user.id);
  save(); roomEmit(r, "room:state", { roomId: r.id }); roomEmit(r, "room:peer-left", { roomId: r.id, userId: req.user.id });
  res.json({ ok: true, ended: false });
});
app.post("/api/rooms/:id/react", auth, (req, res) => {
  const r = (db.rooms || []).find(x => x.id === req.params.id && x.live);
  if (!r) return res.status(404).json({ error: "not_live", note: "الغرفة انتهت" });
  const emoji = String(req.body?.emoji || "");
  if (!ROOM_REACTIONS.includes(emoji)) return res.status(400).json({ error: "bad_reaction" });
  roomEnsure(r);
  const last = r.reactions.filter(x => x.from === req.user.id).pop();
  if (last && Date.now() - last.at < 1200) return res.status(429).json({ error: "too_fast" });
  r.reactions.push({ id: crypto.randomBytes(5).toString("hex"), from: req.user.id, emoji, at: Date.now() });
  r.reactions = r.reactions.slice(-60);
  save(); roomEmit(r, "room:state", { roomId: r.id });
  res.json({ ok: true });
});
app.post("/api/rooms/:id/messages", auth, (req, res) => {
  const r = (db.rooms || []).find(x => x.id === req.params.id && x.live);
  if (!r) return res.status(404).json({ error: "not_live", note: "الغرفة انتهت" });
  const text = String(req.body?.text || "").trim().slice(0, 300);
  if (!text) return res.status(400).json({ error: "empty" });
  if (offenseCheck(req.user, text)) return res.status(400).json({ error: "offensive_language", note: "الألفاظ المسيئة محظورة" });
  r.messages.push({ id: crypto.randomBytes(5).toString("hex"), from: req.user.id, text, at: Date.now() });
  save(); roomEmit(r, "room:state", { roomId: r.id }); res.json({ ok: true });
});

// ---- Creator insights, memories, data export ----
app.get("/api/insights", auth, (req, res) => {
  const mine = db.moments.filter(m => m.from === req.user.id);
  const reels = (db.reels || []).filter(r => r.from === req.user.id);
  res.json({ insights: {
    posts: mine.length, reels: reels.length,
    likes: mine.reduce((n,m)=>n+(m.likes||[]).length,0) + reels.reduce((n,r)=>n+(r.likes||[]).length,0),
    comments: mine.reduce((n,m)=>n+(m.comments||[]).length,0),
    views: mine.reduce((n,m)=>n+(m.views||0),0) + reels.reduce((n,r)=>n+(r.views||0),0),
    followers: (req.user.followers||[]).length, following: (req.user.following||[]).length,
    topPost: mine.slice().sort((a,b)=>((b.likes||[]).length+(b.views||0)) - ((a.likes||[]).length+(a.views||0)))[0] || null,
  }});
});
app.get("/api/memories", auth, (req, res) => {
  const now = new Date();
  const list = db.moments.filter(m => m.from === req.user.id && Date.now() - m.at > 86400000)
    .map(m => ({ ...m, user: publicUser(req.user, req.user) }));
  res.json({ memories: list.slice(0, 10) });
});
app.get("/api/export", auth, (req, res) => {
  const u = req.user;
  res.json({ exportedAt: new Date().toISOString(),
    profile: { username: u.username, name: u.name, email: u.email || null, createdAt: u.createdAt },
    posts: db.moments.filter(m => m.from === u.id).map(m => ({ text: m.text, at: m.at, likes: (m.likes||[]).length })),
    followers: (u.followers||[]).length, following: (u.following||[]).length,
    contacts: u.contacts || [] });
});
app.post("/api/moments/:id/like", auth, (req, res) => {
  const m = db.moments.find(x => x.id === req.params.id);
  if (!m) return res.status(404).json({ error: "not_found" });
  if (m.likes.includes(req.user.id)) m.likes = m.likes.filter(id => id !== req.user.id);
  else { m.likes.push(req.user.id); m.dislikes = (m.dislikes || []).filter(id => id !== req.user.id); if (m.from !== req.user.id) notify(m.from, "like", req.user.name + " أعجب بمنشورك ❤️", m.id); }
  save(); res.json({ ok: true, likes: m.likes.length, dislikes: (m.dislikes || []).length });
});

// --- Transaction records: every completed buy/sell is documented and saved ---
db.transactions = db.transactions || [];
function recordTransaction(type, buyer, seller, details) {
  const tx = { id: "TX-" + Date.now().toString(36).toUpperCase() + "-" + crypto.randomBytes(3).toString("hex").toUpperCase(),
    type, buyer, seller, ...details, at: Date.now(), documented: true };
  db.transactions.push(tx); audit("transaction", tx.id); return tx;
}
app.get("/api/transactions", auth, (req, res) => {
  res.json({ transactions: db.transactions.filter(t => t.buyer === req.user.id || t.seller === req.user.id).slice(-50).reverse() });
});
app.get("/api/transactions/:id", auth, (req, res) => {
  const t = db.transactions.find(x => x.id === req.params.id && (x.buyer === req.user.id || x.seller === req.user.id));
  if (!t) return res.status(404).json({ error: "not_found" });
  res.json({ transaction: t });
});

// --- Inventory (أمين المخزن): per commercial account — incoming / outgoing / sold by product code ---
db.inventory = db.inventory || {}; // username -> { code: {code,name,price,stock,in,out,sold} }
db.movements = db.movements || [];
function invOf(u) { db.inventory[u.username] = db.inventory[u.username] || {}; return db.inventory[u.username]; }
function recordMove(u, code, type, qty, note) {
  db.movements.push({ id: crypto.randomBytes(6).toString("hex"), user: u.username, code, type, qty, note: String(note || "").slice(0, 80), at: Date.now() });
}
function shopOnly(req, res) {
  if (!req.user.business || req.user.business.status !== "approved") { res.status(403).json({ error: "business_required", note: "أمين المخزن لحسابات التجار الموثقة فقط" }); return false; }
  if (req.user.business.type === "freelance") { res.status(403).json({ error: "storekeeper_shops_only", note: "نظام أمين المخزن خاص بحسابات المحلات الموثقة — الأعمال الحرة بلا مخزن ولا فئات" }); return false; }
  return true;
}
app.post("/api/inventory/add", auth, (req, res) => {
  if (!shopOnly(req, res)) return;
  const code = String(req.body?.code || "").trim().slice(0, 40);
  const name = String(req.body?.name || "").trim().slice(0, 80);
  const price = Math.round(Number(req.body?.price) || 0);
  const qty = Math.floor(Number(req.body?.qty) || 0);
  if (!code || !name || price < 0 || qty <= 0) return res.status(400).json({ error: "invalid_product" });
  if (hasOffense(name)) return res.status(400).json({ error: "offensive_language" });
  if (bannedGood(name)) return res.status(403).json({ error: "banned_goods", note: "هذه السلعة محظورة بموجب القانون الجزائري" });
  // Product categories follow the merchant's declared activity
  const allowedCats = ACTIVITIES[req.user.business.activity] || [];
  const cat = String(req.body?.category || "").trim();
  if (cat && allowedCats.length && !allowedCats.includes(cat)) return res.status(400).json({ error: "category_not_in_activity", note: `فئات نشاطك (${req.user.business.activity}): ${allowedCats.join("، ")}`, categories: allowedCats });
  const inv = invOf(req.user);
  const p = inv[code] || { code, name, price, stock: 0, in: 0, out: 0, sold: 0 };
  p.name = name; if (price) p.price = price;
  const cost = Math.round(Number(req.body?.cost) || 0);
  if (cost > 0) p.cost = cost;
  p.category = String(req.body?.category || p.category || "عام").slice(0, 30);
  // Product size so delivery capacity can be checked against the courier's declared storage
  const weightKg = Number(req.body?.weightKg), volumeLiters = Number(req.body?.volumeLiters);
  if (weightKg > 0) p.weightKg = Math.round(weightKg * 10) / 10;
  if (volumeLiters > 0) p.volumeLiters = Math.round(volumeLiters * 10) / 10;
  const img = String(req.body?.image || "").match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/);
  if (img) {
    const buf = Buffer.from(img[2], "base64");
    if (buf.length <= 2 * 1024 * 1024) {
      const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
      const file = "prod-" + crypto.randomBytes(8).toString("hex") + "." + img[1].replace("jpeg", "jpg");
      fs.writeFileSync(path.join(dir, file), buf); p.image = file;
    }
  }
  p.stock += qty; p.in += qty; inv[code] = p;
  recordMove(req.user, code, "in", qty, "إدخال مخزون");
  save(); res.json({ ok: true, product: p });
});
app.post("/api/inventory/sell", auth, (req, res) => {
  if (!shopOnly(req, res)) return;
  const code = String(req.body?.code || "").trim();
  const qty = Math.floor(Number(req.body?.qty) || 0);
  const inv = invOf(req.user); const p = inv[code];
  if (!p) return res.status(404).json({ error: "product_not_found", note: "رمز السلعة غير موجود في مخزنك" });
  if (qty <= 0) return res.status(400).json({ error: "invalid_qty" });
  if (qty > p.stock) return res.status(400).json({ error: "insufficient_stock", stock: p.stock });
  p.stock -= qty; p.sold += qty;
  recordMove(req.user, code, "sold", qty, String(req.body?.note || "بيع"));
  const tx = recordTransaction("direct_sale", String(req.body?.buyer || "زبون مباشر").slice(0, 40), req.user.id, { productCode: code, productName: p.name, qty, amount: qty * p.price, currency: "DZD" });
  save(); res.json({ ok: true, product: p, revenue: qty * p.price, transaction: tx });
});
app.post("/api/inventory/out", auth, (req, res) => {
  if (!shopOnly(req, res)) return;
  const code = String(req.body?.code || "").trim();
  const qty = Math.floor(Number(req.body?.qty) || 0);
  const inv = invOf(req.user); const p = inv[code];
  if (!p) return res.status(404).json({ error: "product_not_found" });
  if (qty <= 0 || qty > p.stock) return res.status(400).json({ error: "insufficient_stock", stock: p.stock });
  p.stock -= qty; p.out += qty;
  recordMove(req.user, code, "out", qty, String(req.body?.note || "صادر"));
  save(); res.json({ ok: true, product: p });
});
app.post("/api/inventory/price", auth, (req, res) => {
  if (!shopOnly(req, res)) return;
  const code = String(req.body?.code || "").trim();
  const price = Math.round(Number(req.body?.price) || 0);
  const inv = invOf(req.user); const p = inv[code];
  if (!p) return res.status(404).json({ error: "product_not_found" });
  if (price <= 0) return res.status(400).json({ error: "invalid_price" });
  p.priceHistory = p.priceHistory || [];
  p.priceHistory.push({ from: p.price, to: price, at: Date.now() });
  p.price = price;
  recordMove(req.user, code, "price", price, "تعديل سعر حسب السوق");
  save(); res.json({ ok: true, product: p });
});
app.get("/api/catalog/:username", auth, (req, res) => {
  const seller = db.users[req.params.username];
  if (!seller?.business || seller.business.status !== "approved") return res.status(404).json({ error: "no_catalog" });
  const q = String(req.query.q || "").toLowerCase();
  const cat = String(req.query.category || "");
  let items = Object.values(db.inventory?.[seller.username] || {}).filter(p => p.stock > 0)
    .filter(p => (!q || p.name.toLowerCase().includes(q) || p.code.includes(q)) && (!cat || (p.category || "عام") === cat))
    .map(p => ({ code: p.code, name: p.name, price: p.price, stock: p.stock, image: p.image || null, sold: p.sold, category: p.category || "عام" }));
  const sort = String(req.query.sort || "popular");
  if (sort === "price-asc") items.sort((a, b) => a.price - b.price);
  else if (sort === "price-desc") items.sort((a, b) => b.price - a.price);
  else items.sort((a, b) => b.sold - a.sold);
  const categories = [...new Set(Object.values(db.inventory?.[seller.username] || {}).map(p => p.category || "عام"))];
  res.json({ seller: publicUser(seller, req.user), business: { name: seller.business.name, type: seller.business.type || "shop", wilaya: seller.business.wilaya, location: seller.business.location || null }, items, categories });
});
// --- Commercial space: ad space for verified shops (ads link directly to the shop) ---
db.ads = db.ads || [];
app.post("/api/ads", express.json({ limit: "12mb" }), auth, (req, res) => {
  const u = req.user;
  if (u.business?.type !== "shop" || u.business?.status !== "approved" || u.verif?.id !== "approved") return res.status(403).json({ error: "verified_shops_only", note: "المساحة الإعلانية للمتاجر الموثقة فقط" });
  const text = String(req.body?.text || "").trim().slice(0, 300);
  if (!text) return res.status(400).json({ error: "text_required" });
  const ad = { id: crypto.randomBytes(6).toString("hex"), from: u.id, text, media: null, status: "pending", at: Date.now() };
  if (req.body?.imageData) { const m = String(req.body.imageData).match(/^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/); if (!m) return res.status(400).json({ error: "bad_image" }); const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true }); ad.media = crypto.randomBytes(8).toString("hex") + "." + m[1].replace("jpeg", "jpg"); fs.writeFileSync(path.join(dir, ad.media), Buffer.from(m[2], "base64")); }
  db.ads.push(ad); save();
  res.json({ ok: true, ad: { id: ad.id, status: ad.status }, note: "أُرسل الإعلان لمراجعة المشرفين" });
});
app.get("/api/ads", auth, (req, res) => {
  const ads = db.ads.filter(a => a.status === "approved").sort((a, b) => b.at - a.at).slice(0, 50).map(a => {
    const u = db.users[a.from];
    return { id: a.id, from: a.from, text: a.text, media: a.media, at: a.at, shopName: u?.business?.name || u?.name || a.from, shopLink: a.from, trust: u ? trustView(u).percent : null };
  });
  res.json({ ads });
});
app.post("/api/admin/ads/decide", (req, res) => {
  if (!adminOk(req)) return res.status(403).json({ error: "forbidden" });
  const ad = db.ads.find(a => a.id === req.body?.id); if (!ad) return res.status(404).json({ error: "not_found" });
  ad.status = req.body?.approve ? "approved" : "rejected"; save(); audit(req, "ad_decide", ad.id + " " + ad.status);
  res.json({ ok: true, status: ad.status });
});
app.get("/api/shop/:username", auth, (req, res) => {
  const seller = db.users[req.params.username];
  if (!seller?.business || seller.business.status !== "approved") return res.status(404).json({ error: "no_shop" });
  const delivered = db.orders.filter(o => o.seller === seller.id && o.status === "delivered").length;
  const trust = computeTrust(seller);
  const trustedShop = seller.business.type === "shop" && trust.percent >= 80 && delivered >= 3;
  const items = Object.values(db.inventory?.[seller.username] || {}).filter(p => p.stock > 0)
    .map(p => ({ code: p.code, name: p.name, price: p.price, stock: p.stock, image: p.image || null, sold: p.sold, category: p.category || "عام" }))
    .sort((a, b) => b.sold - a.sold);
  const posts = db.moments.filter(m => m.from === seller.id && m.category === "commercial" && m.status !== "pending").slice(-10).reverse()
    .map(m => ({ id: m.id, text: m.text, image: m.image || null, likes: m.likes.length, at: m.at }));
  const reviews = (db.ratings || []).filter(r => r.to === seller.id).slice(-10).reverse()
    .map(r => ({ from: r.from, stars: r.stars, at: r.at }));
  res.json({ seller: publicUser(seller, req.user), trustedShop,
    business: { name: seller.business.name, type: seller.business.type || "shop", activity: seller.business.activity, wilaya: seller.business.wilaya, bio: seller.business.bio || "", skills: seller.business.skills || [], rate: seller.business.rate || "", location: seller.business.location || null, since: seller.business.since || null },
    stats: { delivered, products: items.length, trustPercent: trust.percent, tier: trust.tier, rating: ratingSummary(seller.id) },
    items, posts, reviews });
});
app.get("/api/inventory/report", auth, (req, res) => {
  if (!shopOnly(req, res)) return;
  // Storekeeper accounting: sales + profit per period, top products, low-stock alerts
  const inv = invOf(req.user);
  const moves = db.movements.filter(m => m.user === req.user.username && m.type === "sold");
  const now = Date.now();
  const periods = { today: now - 86400000, week: now - 7 * 86400000, month: now - 30 * 86400000 };
  const report = {};
  for (const [name, since] of Object.entries(periods)) {
    const ms = moves.filter(m => m.at >= since);
    let revenue = 0, profit = 0, units = 0;
    for (const m of ms) {
      const p = inv[m.code]; if (!p) continue;
      revenue += m.qty * p.price; profit += m.qty * (p.price - (p.cost || 0)); units += m.qty;
    }
    report[name] = { units, revenue, profit };
  }
  const top = Object.values(inv).sort((a, b) => b.sold - a.sold).slice(0, 5).map(p => ({ code: p.code, name: p.name, sold: p.sold, revenue: p.sold * p.price, profit: p.sold * (p.price - (p.cost || 0)) }));
  const lowStock = Object.values(inv).filter(p => p.stock <= 3).map(p => ({ code: p.code, name: p.name, stock: p.stock }));
  res.json({ report, top, lowStock });
});
app.get("/api/inventory", auth, (req, res) => {
  if (!shopOnly(req, res)) return;
  const inv = invOf(req.user);
  const items = Object.values(inv);
  const totals = items.reduce((t, p) => ({ in: t.in + p.in, out: t.out + p.out, sold: t.sold + p.sold, stock: t.stock + p.stock, stockValue: t.stockValue + p.stock * p.price, soldValue: t.soldValue + p.sold * p.price }), { in: 0, out: 0, sold: 0, stock: 0, stockValue: 0, soldValue: 0 });
  const moves = db.movements.filter(m => m.user === req.user.username).slice(-50).reverse();
  res.json({ items, totals, movements: moves });
});

// --- Moderation: ad posts need admin/moderator approval ---
function modOnly(req, res, next) {
  const given = String(req.headers["x-admin-key"] || "");
  const expected = process.env.ADMIN_KEY || "";
  const isAdmin = expected && given.length === expected.length && crypto.timingSafeEqual(Buffer.from(given), Buffer.from(expected));
  if (isAdmin) return next();
  const u = verifyToken(String(req.headers.authorization || "").replace("Bearer ", ""));
  if (u?.role === "moderator") { req.user = u; return next(); }
  return res.status(403).json({ error: "moderator_only" });
}
app.post("/api/admin/moderators", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u) return res.status(404).json({ error: "not_found" });
  u.role = req.body?.revoke ? undefined : "moderator";
  audit("moderator_" + (u.role ? "appoint" : "revoke"), u.id); save();
  res.json({ ok: true, username: u.username, role: u.role || null });
});
app.get("/api/mod/pending", modOnly, (req, res) => {
  res.json({
    pending: db.moments.filter(m => m.status === "pending").map(m => ({ ...m, user: db.users[m.from] ? publicUser(db.users[m.from]) : { name: m.from } })),
    pendingReels: (db.reels || []).filter(r => r.status === "pending").map(r => ({ ...r, user: db.users[r.from] ? publicUser(db.users[r.from]) : { name: r.from } }))
  });
});
app.post("/api/mod/decide", modOnly, (req, res) => {
  const id = String(req.body?.id || "");
  const m = db.moments.find(x => x.id === id && x.status === "pending");
  if (m) {
    m.status = req.body?.approve ? "approved" : "rejected";
    if (m.status === "rejected") db.moments = db.moments.filter(x => x.id !== m.id);
    audit("ad_" + m.status, m.from); save();
    return res.json({ ok: true, status: m.status });
  }
  const r = (db.reels || []).find(x => x.id === id && x.status === "pending");
  if (!r) return res.status(404).json({ error: "not_found" });
  r.status = req.body?.approve ? "approved" : "rejected";
  if (r.status === "rejected") db.reels = db.reels.filter(x => x.id !== r.id);
  audit("reel_" + r.status, r.from); save();
  res.json({ ok: true, status: r.status });
});

// --- Reports: a confirmed (valid) report lowers the reported user's rating ---
db.reports = db.reports || [];
app.post("/api/reports", auth, rateLimit(60000, 10), (req, res) => {
  const targetType = req.body?.targetType === "user" ? "user" : "post";
  const targetId = String(req.body?.targetId || "");
  const reason = String(req.body?.reason || "").slice(0, 200);
  if (!reason) return res.status(400).json({ error: "reason_required" });
  let reportedUser = null;
  if (targetType === "post") {
    const m = db.moments.find(x => x.id === targetId);
    if (!m) return res.status(404).json({ error: "not_found" });
    reportedUser = m.from;
  } else {
    if (!db.users[targetId]) return res.status(404).json({ error: "not_found" });
    reportedUser = targetId;
  }
  if (reportedUser === req.user.id) return res.status(400).json({ error: "self_report" });
  if (db.reports.some(r => r.from === req.user.id && r.targetType === targetType && r.targetId === targetId && r.status === "pending")) return res.status(409).json({ error: "already_reported" });
  const r = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, targetType, targetId, reportedUser, reason, status: "pending", at: Date.now() };
  db.reports.push(r); audit("report_filed", req.user.id + "->" + reportedUser); save();
  res.json({ ok: true, report: r });
});
app.get("/api/admin/reports", adminOnly, (req, res) => {
  res.json({ reports: db.reports.filter(r => r.status === "pending") });
});
app.post("/api/admin/reports/decide", adminOnly, (req, res) => {
  const r = db.reports.find(x => x.id === String(req.body?.id || "") && x.status === "pending");
  if (!r) return res.status(404).json({ error: "not_found" });
  r.status = req.body?.confirm ? "confirmed" : "rejected";
  let punishment = null;
  if (r.status === "confirmed") {
    if (r.targetType === "post") db.moments = db.moments.filter(m => m.id !== r.targetId); // confirmed report removes the post
    // Accumulated confirmed reports trigger bans: 3 strikes → 7-day suspension, 5 → permanent ban
    const strikes = db.reports.filter(x => x.status === "confirmed" && x.reportedUser === r.reportedUser).length;
    const u = db.users[r.reportedUser];
    if (u && strikes >= 5) {
      u.banned = true; punishment = "permanent_ban"; audit("ban_permanent", u.id);
      // Conclusive evidence (5 admin-confirmed reports): publish the banned account on the public wall
      const reasons = [...new Set((db.reports || []).filter(r => r.status === "confirmed" && r.reportedUser === u.id).map(r => String(r.reason || "").slice(0, 60)))].slice(0, 3);
      db.bannedWall = db.bannedWall || [];
      if (!db.bannedWall.some(w => w.username === u.username)) db.bannedWall.push({ username: u.username, name: u.name, at: Date.now(), strikes, reasons });
      audit("banned_wall_publish", u.id);
    }
    else if (u && strikes >= 3) { u.bannedUntil = Date.now() + 7 * 86400000; punishment = "suspended_7d"; audit("ban_7d", u.id); }
  }
  audit("report_" + r.status, r.reportedUser); save();
  res.json({ ok: true, status: r.status, punishment });
});
// Ban appeals: a ban is lifted only under conditions set by the admin (to be defined later); until then each appeal is reviewed case-by-case
db.appeals = db.appeals || [];
app.post("/api/appeal", rateLimit(60000, 3), (req, res) => {
  const { username, password, text } = req.body || {};
  const u = db.users[String(username || "")];
  if (!u || !crypto.timingSafeEqual(Buffer.from(hash(password || "", u.salt)), Buffer.from(u.pwHash))) return res.status(401).json({ error: "bad_credentials" });
  if (!banState(u)) return res.status(400).json({ error: "not_banned" });
  if (db.appeals.some(a => a.username === u.username && a.status === "pending")) return res.status(409).json({ error: "appeal_pending" });
  const a = { id: crypto.randomBytes(6).toString("hex"), username: u.username, text: String(text || "").slice(0, 500), status: "pending", at: Date.now() };
  db.appeals.push(a); audit("appeal_filed", u.id); save();
  res.json({ ok: true, note: "استُلم طعنك — يُراجَع وفق شروط رفع الحظر" });
});
app.get("/api/admin/appeals", adminOnly, (req, res) => res.json({ appeals: db.appeals.filter(a => a.status === "pending") }));
app.post("/api/admin/appeals/decide", adminOnly, (req, res) => {
  const a = db.appeals.find(x => x.id === String(req.body?.id || "") && x.status === "pending");
  if (!a) return res.status(404).json({ error: "not_found" });
  a.status = req.body?.approve ? "approved" : "rejected";
  a.conditions = String(req.body?.conditions || "").slice(0, 300); // unban conditions recorded by admin
  if (a.status === "approved") { const u = db.users[a.username]; if (u) { u.banned = false; u.bannedUntil = 0; } db.bannedWall = (db.bannedWall || []).filter(w => w.username !== a.username); }
  audit("appeal_" + a.status, a.username); save();
  res.json({ ok: true, status: a.status });
});
app.post("/api/admin/unban", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u) return res.status(404).json({ error: "not_found" });
  u.banned = false; u.bannedUntil = 0; db.bannedWall = (db.bannedWall || []).filter(w => w.username !== u.username); audit("unban", u.id); save();
  res.json({ ok: true });
});

// Ad interaction tracking: unique viewers + order clicks on commercial posts feed the rating
app.post("/api/ads/track", auth, rateLimit(60000, 60), (req, res) => {
  const m = db.moments.find(x => x.id === String(req.body?.postId || "") && x.category === "commercial");
  if (!m) return res.status(404).json({ error: "not_found" });
  if (m.from === req.user.id) return res.json({ ok: true, self: true });
  m.adViewers = m.adViewers || [];
  if (!m.adViewers.includes(req.user.id)) m.adViewers.push(req.user.id);
  if (req.body?.click) m.adClicks = (m.adClicks || 0) + 1;
  save(); res.json({ ok: true });
});

// View-once media: recipient opens once, server destroys the file
app.post("/api/messages/:id/view-once", auth, (req, res) => {
  const m = db.messages.find(x => x.id === req.params.id && x.to === req.user.id && x.viewOnce);
  if (!m) return res.status(404).json({ error: "not_found" });
  if (m.viewed) return res.status(410).json({ error: "already_viewed" });
  m.viewed = true;
  const file = m.media; m.media = null; save();
  res.json({ ok: true, file });
  if (file) setTimeout(() => { try { fs.unlinkSync(path.join(DATA_DIR, "media", file)); } catch {} }, 30000);
});

// --- Commercial (business) accounts ---
app.get("/api/activities", (req, res) => res.json({ activities: ACTIVITIES }));
app.get("/api/push/key", (req, res) => res.json({ publicKey: vapidKeys.publicKey }));
// Media upload for video clips (and larger media): returns a file reference to attach to a message
app.post("/api/media/upload", auth, express.json({ limit: "70mb" }), (req, res) => {
  const m = String(req.body?.dataUrl || "").match(/^data:(video\/(mp4|webm|quicktime)|image\/(jpeg|png|webp|gif)|audio\/(webm|ogg|mp4));base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return res.status(400).json({ error: "unsupported_media" });
  const buf = Buffer.from(m[5], "base64");
  const isVideo = m[1].startsWith("video/");
  if (buf.length > (isVideo ? 50 : 10) * 1024 * 1024) return res.status(413).json({ error: "too_large", note: isVideo ? "مقطع الفيديو أكبر من 50MB" : "الملف أكبر من 10MB" });
  const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
  const ext = m[1].split("/")[1].replace("jpeg", "jpg").replace("quicktime", "mov");
  const file = "up-" + crypto.randomBytes(8).toString("hex") + "." + ext;
  fs.writeFileSync(path.join(dir, file), buf);
  res.json({ ok: true, file, kind: isVideo ? "video" : m[1].startsWith("audio/") ? "voice" : "image" });
});
app.post("/api/push/subscribe", auth, (req, res) => {
  const sub = req.body?.subscription;
  if (!sub?.endpoint) return res.status(400).json({ error: "invalid_subscription" });
  req.user.pushSubs = req.user.pushSubs || [];
  if (!req.user.pushSubs.some(s => s.endpoint === sub.endpoint)) req.user.pushSubs.push(sub);
  req.user.pushSubs = req.user.pushSubs.slice(-5);
  save(); res.json({ ok: true });
});
// Public wall of banned accounts: only accounts banned on conclusive, admin-confirmed evidence.
// Factual entries only (username, date, confirmed-violation count, general reasons) — no personal data.
app.get("/api/banned-wall", (req, res) => res.json({ banned: [...(db.bannedWall || [])].sort((a, b) => b.at - a.at).slice(0, 100) }));
// Profile likes: liking an account's page carries real (modest) rating weight — unlike post likes
app.post("/api/profile-like", auth, (req, res) => {
  const target = db.users[String(req.body?.username || "")];
  if (!target || target.id === req.user.id) return res.status(400).json({ error: "invalid_target" });
  target.profileLikes = target.profileLikes || []; target.profileDislikes = target.profileDislikes || [];
  const like = req.body?.like !== false;
  const mine = like ? target.profileLikes : target.profileDislikes;
  const other = like ? target.profileDislikes : target.profileLikes;
  const i = mine.indexOf(req.user.id);
  if (i >= 0) mine.splice(i, 1); else { mine.push(req.user.id); const j = other.indexOf(req.user.id); if (j >= 0) other.splice(j, 1); }
  save(); res.json({ ok: true, likes: target.profileLikes.length, dislikes: target.profileDislikes.length, liked: target.profileLikes.includes(req.user.id), disliked: target.profileDislikes.includes(req.user.id) });
});
app.get("/api/profile-like/:username", auth, (req, res) => {
  const target = db.users[String(req.params.username || "")];
  if (!target) return res.status(404).json({ error: "not_found" });
  res.json({ likes: (target.profileLikes || []).length, dislikes: (target.profileDislikes || []).length, liked: (target.profileLikes || []).includes(req.user.id), disliked: (target.profileDislikes || []).includes(req.user.id) });
});
// Reels: short vertical videos in their own space, ranked by the hidden trust rating + engagement
app.post("/api/reels", auth, (req, res) => {
  if (!halfVerified(req.user)) return res.status(403).json({ error: "verification_required", note: "وثّق بريدك وهاتفك أولًا لنشر الريلز" });
  const file = String(req.body?.mediaFile || "");
  if (!/^up-[a-f0-9]+\.(mp4|webm|mov)$/.test(file) || !fs.existsSync(path.join(DATA_DIR, "media", file))) return res.status(400).json({ error: "video_required" });
  const caption = String(req.body?.caption || "").slice(0, 200);
  if (caption && offenseCheck(req.user, caption)) return res.status(400).json({ error: "offensive_language" });
  if (caption && tagOrAccountShare(caption)) return res.status(400).json({ error: "tag_or_share_banned", note: "روابط حسابات المنصات الخارجية ممنوعة" });
  db.reels = db.reels || [];
  // Video pre-moderation: reels from accounts without full ID verification wait for moderator review
  const reel = { id: crypto.randomBytes(6).toString("hex"), from: req.user.id, media: file, caption, likes: [], dislikes: [], views: 0, viewers: [], at: Date.now(), status: req.user.verif?.id === "approved" ? "approved" : "pending" };
  db.reels.push(reel); audit("reel_post", req.user.id); save(); if (reel.status === "approved" && caption) notifyMentions(req.user.id, caption, "ريلز");
  res.json({ ok: true, reel });
});
app.get("/api/reels", auth, (req, res) => {
  const ranked = (db.reels || []).filter(r => (r.status !== "pending" || r.from === req.user.id) && !(req.user.blocked || []).includes(r.from)).map(r => {
    const author = db.users[r.from];
    const trust = author ? trustView(author).percent : 5;
    const ageHours = Math.max(0, (Date.now() - r.at) / 3600000);
    const rank = trust * 10 + Math.min(r.likes.length, 20) * 0.1 - r.dislikes.length * 0.5 + Math.max(0, 10 - ageHours * 0.5); // rating orders Reels too — following adds nothing
    return { ...r, rank, authorPercent: trust, user: author ? publicUser(author, req.user) : { name: r.from }, liked: r.likes.includes(req.user.id), disliked: r.dislikes.includes(req.user.id) };
  }).sort((a, b) => b.rank - a.rank).slice(0, 30);
  res.json({ reels: ranked });
});
app.post("/api/reels/:id/react", auth, (req, res) => {
  const r = (db.reels || []).find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  const like = !!req.body?.like;
  r.likes = r.likes.filter(x => x !== req.user.id); r.dislikes = r.dislikes.filter(x => x !== req.user.id);
  (like ? r.likes : r.dislikes).push(req.user.id);
  if (like && r.from !== req.user.id) notify(r.from, "like", req.user.name + " أعجب بالريلز ❤️", r.id);
  save(); res.json({ ok: true, likes: r.likes.length, dislikes: r.dislikes.length });
});

app.post("/api/reels/:id/comments", auth, (req, res) => {
  const r = (db.reels || []).find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  const text = String(req.body?.text || "").trim().slice(0, 300);
  if (!text) return res.status(400).json({ error: "empty" });
  if (offenseCheck(req.user, text)) return res.status(400).json({ error: "offensive_language", note: "الألفاظ المسيئة محظورة" });
  const c = { id: crypto.randomBytes(5).toString("hex"), from: req.user.id, text, at: Date.now() };
  (r.comments ||= []).push(c);
  if (r.from !== req.user.id) notify(r.from, "comment", req.user.name + " علّق على الريلز: " + text.slice(0, 60), r.id);
  save(); res.json({ ok: true, count: r.comments.length, comment: { ...c, user: publicUser(req.user, req.user) } });
});
app.get("/api/reels/:id/comments", auth, (req, res) => {
  const r = (db.reels || []).find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  res.json({ comments: (r.comments || []).map(c => ({ ...c, user: db.users[c.from] ? publicUser(db.users[c.from], req.user) : { name: c.from } })) });
});
app.post("/api/reels/:id/view", auth, (req, res) => {
  const r = (db.reels || []).find(x => x.id === req.params.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  if (!r.viewers.includes(req.user.id)) { r.viewers.push(req.user.id); r.views++; save(); }
  res.json({ ok: true, views: r.views });
});
// User blocking: accounts may block each other. A block backed by evidence of abuse (confirmed reports
// or profanity offenses against the blocked user) costs nothing; random blocks without evidence
// lower the blocker's rating (−10 each, cap −50) — blocking must not become a weapon.
app.post("/api/block", auth, (req, res) => {
  const target = String(req.body?.username || "");
  if (!db.users[target] || target === req.user.id) return res.status(400).json({ error: "invalid_target" });
  req.user.blocked = req.user.blocked || [];
  if (!req.user.blocked.includes(target)) req.user.blocked.push(target);
  req.user.contacts = req.user.contacts.filter(c => c !== target);
  audit("user_block", req.user.id + "->" + target); save();
  res.json({ ok: true, blocked: req.user.blocked });
});
app.post("/api/unblock", auth, (req, res) => {
  const target = String(req.body?.username || "");
  req.user.blocked = (req.user.blocked || []).filter(x => x !== target);
  audit("user_unblock", req.user.id + "->" + target); save();
  res.json({ ok: true, blocked: req.user.blocked });
});
app.get("/api/blocked", auth, (req, res) => res.json({ blocked: (req.user.blocked || []).map(id => db.users[id] ? publicUser(db.users[id], req.user) : { id }) }));
// Message requests: accept opens the conversation (mutual contact); decline stops the sender
app.get("/api/msg-requests", auth, (req, res) => res.json({ requests: (db.msgRequests || []).filter(r => r.to === req.user.id && r.status === "pending").map(r => ({ id: r.id, from: r.from, at: r.at, user: db.users[r.from] ? publicUser(db.users[r.from], req.user) : { id: r.from } })) }));
app.post("/api/msg-requests/:id/decide", auth, (req, res) => {
  const r = (db.msgRequests || []).find(x => x.id === req.params.id && x.to === req.user.id);
  if (!r) return res.status(404).json({ error: "not_found" });
  const sender = db.users[r.from];
  if (req.body?.accept) {
    r.status = "accepted";
    if (sender) { if (!req.user.contacts.includes(sender.id)) req.user.contacts.push(sender.id); if (!sender.contacts.includes(req.user.id)) sender.contacts.push(req.user.id); }
    audit("msg_request_accepted", r.from + "->" + r.to);
    io.to("u:" + r.from).emit("msgRequestAccepted", { by: req.user.id });
  } else {
    r.status = "declined";
    audit("msg_request_declined", r.from + "->" + r.to);
  }
  save(); res.json({ ok: true, status: r.status });
});
app.get("/banned", (req, res) => {
  const rows = [...(db.bannedWall || [])].sort((a, b) => b.at - a.at).map(w => `<div class="card"><b>@${String(w.username).replace(/[<>&"]/g, "")}</b> — ${String(w.name || "").replace(/[<>&"]/g, "")}<br><span class="muted">حُظر نهائيًا في ${new Date(w.at).toLocaleDateString("ar-DZ")} بعد ${w.strikes} بلاغات مؤكدة بالأدلة${w.reasons?.length ? " · الأسباب: " + w.reasons.map(r => String(r).replace(/[<>&"]/g, "")).join("، ") : ""}</span></div>`).join("") || '<div class="card">لا حسابات محظورة بعد — بيئة نظيفة ✅</div>';
  res.type("html").send(`<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>الحسابات المحظورة — OussChat</title><style>body{font-family:system-ui;background:#e0f2fe;color:#0c4a6e;padding:20px;line-height:1.9}h1{color:#b91c1c}.card{background:#f0f9ff;border-radius:14px;padding:14px;margin:10px 0}.muted{color:#64748b;font-size:14px}</style></head><body>
<h1>🚫 الحسابات المحظورة</h1><p>تُنشر هنا الحسابات المحظورة نهائيًا بعد إمساك دليل دامغ عليها (بلاغات مؤكدة من المسؤولين)، حمايةً لبقية المستخدمين. من قُبل طعنه يُحذف من القائمة.</p>${rows}<p><a href="/">عودة إلى التطبيق</a></p></body></html>`);
});
// Admin: list + download encrypted database backups (for migration to private storage later)
app.get("/api/admin/backups", adminOnly, (req, res) => {
  const dir = path.join(DATA_DIR, "backups");
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter(f => f.startsWith("backup-")).sort().reverse() : [];
  res.json({ backups: files.map(f => ({ file: f, size: fs.statSync(path.join(dir, f)).size })) });
});
app.get("/api/admin/backups/:file", adminOnly, (req, res) => {
  const name = path.basename(String(req.params.file || ""));
  if (!/^backup-\d{4}-\d{2}-\d{2}\.json\.enc$/.test(name)) return res.status(400).json({ error: "invalid_file" });
  const p = path.join(DATA_DIR, "backups", name);
  if (!fs.existsSync(p)) return res.status(404).json({ error: "not_found" });
  audit("backup_download", name);
  res.setHeader("Cache-Control", "private, no-store");
  res.download(p, name);
});
app.get("/privacy", (req, res) => {
  res.type("html").send(`<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>سياسة الخصوصية — OussChat</title><style>body{font-family:system-ui;background:#e0f2fe;color:#0c4a6e;padding:20px;line-height:1.9;max-width:820px;margin:auto}h1{color:#0284c7}.card{background:#f0f9ff;border-radius:14px;padding:16px;margin:12px 0}h3{margin-top:0}</style></head><body>
<h1>سياسة خصوصية OussChat</h1>
<p>آخر تحديث: ديسمبر 2026. تحترم OussChat خصوصيتك وتعالج معطياتك الشخصية وفق القانون الجزائري 18-07 المتعلق بحماية الأشخاص الطبيعيين في مجال معالجة المعطيات ذات الطابع الشخصي.</p>
<div class="card"><h3>1. المعلومات التي نجمعها</h3><p><b>معلومات الحساب:</b> اسم المستخدم، الاسم الظاهر، البريد الإلكتروني، رقم الهاتف، صورة الملف الشخصي، وتاريخ الميلاد عند التوثيق. <b>معلومات التوثيق:</b> صورة بطاقة الهوية وصورة صاحبها (مشفّرة، للمراجعة الإدارية فقط)، والسجل التجاري للمتاجر. <b>المحتوى:</b> الرسائل والوسائط والمنشورات والريلز التي تنشئها. <b>المعاملات:</b> بيانات المحفظة والطلبات والتوصيل وسجل الصفقات. <b>الموقع:</b> يُجمع فقط عند استعمال خدمات التوصيل أو العروض القريبة وبموافقتك. <b>البيانات التقنية:</b> نوع الجهاز وعنوان IP وسجلات الأمان لمنع الاحتيال.</p></div>
<div class="card"><h3>2. كيف نستعمل معلوماتك</h3><p>لتشغيل الخدمة وتحسينها: المراسلة والمكالمات، التوثيق ومكافحة الحسابات الوهمية، التجارة والتوصيل وتسوية المحفظة، حساب تقييم RP وترتيب الخلاصة الخوارزمية حسب اهتماماتك، الإشعارات، والأمان ومنع الإساءة. لا نبيع معطياتك الشخصية أبدًا.</p></div>
<div class="card"><h3>3. مشاركة المعلومات</h3><p>نشارك فقط ما يلزم: مع الطرف الآخر في المحادثة أو الصفقة (كالاسم والصورة ورقم الطلب)، ومع مزودي البنية التحتية (الاستضافة وقاعدة البيانات) بموجب التزامات سرية، وعند طلب قانوني من السلطات الجزائرية المختصة. تسجيل الدخول بجوجل يشارك معنا الاسم والبريد والصورة فقط.</p></div>
<div class="card"><h3>4. الاحتفاظ بالبيانات</h3><p>نحتفظ ببياناتك طالما حسابك نشط. عند حذف الحساب تُحذف بياناتك الشخصية خلال مدة معقولة، مع الاحتفاظ بسجلات المعاملات التي يفرضها القانون. النسخ الاحتياطية مشفّرة وتُحذف دوريًا.</p></div>
<div class="card"><h3>5. الأمان</h3><p>كلمات المرور مجزأة بخوارزمية قوية، صور الهوية مشفّرة AES-256-GCM ولا يطلع عليها إلا المسؤولون لغرض التوثيق، الجلسات قابلة للإلغاء ومرتبطة بجهاز واحد، والمصادقة الثنائية والبصمة متاحتان، مع حدود لمحاولات الدخول وسجل تدقيق إداري.</p></div>
<div class="card"><h3>6. حقوقك</h3><p>وفق القانون 18-07: لك حق الاطلاع على معطياتك، تصحيحها، الاعتراض على معالجتها، وطلب حذف حسابك وبياناتك. يمكنك أيضًا التحكم في ظهورك من إعدادات الخصوصية داخل التطبيق (من يرى صورتك وتقييمك ومنشوراتك)، مع بقاء الحسابات التجارية ظاهرة لزبائنها.</p></div>
<div class="card"><h3>7. القاصرون</h3><p>من هم دون 18 سنة يستعملون حسابات عادية فقط، دون حسابات تجارية أو شراء، ويُقرأ تاريخ الميلاد من بطاقة الهوية عند التوثيق الكامل.</p></div>
<div class="card"><h3>8. التعديلات والتواصل</h3><p>قد نحدّث هذه السياسة، وسنعلمك داخل التطبيق قبل سريان التغييرات الجوهرية. للأسئلة حول الخصوصية تواصل مع إدارة التطبيق عبر حساب الدعم الرسمي داخل OussChat.</p></div>
<p><a href="/">عودة إلى التطبيق</a> · <a href="/terms">شروط الاستخدام</a></p></body></html>`);
});
// Algerian law governs the app: terms of use under Algerian legislation
app.get("/terms", (req, res) => {
  res.type("html").send(`<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>شروط الاستخدام — OussChat</title><style>body{font-family:system-ui;background:#e0f2fe;color:#0c4a6e;padding:20px;line-height:1.9}h1{color:#0284c7}.card{background:#f0f9ff;border-radius:14px;padding:16px;margin:12px 0}</style></head><body>
<h1>شروط استخدام OussChat</h1>
<div class="card"><h3>القانون السائد</h3><p>يخضع تطبيق OussChat وجميع معاملاته للقانون الجزائري وحده، وتختص المحاكم الجزائرية بأي نزاع. يُطبَّق خصوصًا: قانون التجارة الإلكترونية 18-05، قانون حماية المستهلك وقمع الغش 09-03، قانون حماية المعطيات الشخصية 18-07، والقانون 25-10 المتعلق بالأصول الافتراضية.</p></div>
<div class="card"><h3>التجارة</h3><p>يظهر كل تاجر بفئات سلع نشاطه التجاري المعلن فقط. تُمنع السلع المحظورة قانونًا (الكحول، المخدرات، الأسلحة، السلع المقلدة، الأصول الافتراضية). المحلات الموثقة تعمل برقم سجل تجاري صحيح، والأسعار بالدينار الجزائري، ويحق للمستهلك الإرجاع والتعويض وفق القانون 09-03.</p></div>
<div class="card"><h3>الحسابات والتوثيق</h3><p>التطبيق مخصص للمقيمين في الجزائر. النصف الموثق يتطلب تأكيد البريد ورقم الهاتف معًا، والتوثيق الكامل يتطلب صورة بطاقة الهوية وصورة صاحبها بمراجعة المسؤولين. تُحفظ صور الهوية مشفرة ولا تُستعمل إلا للتوثيق وفق القانون 18-07.</p></div>
<div class="card"><h3>المحفظة والدفع</h3><p>المحفظة بالدينار الجزائري وتُسوّى عبر بريدي موب/CCP بتأكيد إداري. الدفع النقدي عند الاستلام خيار بين الأطراف على مسؤوليتهم الكاملة بعد إقرارهم بذلك.</p></div>
<div class="card"><h3>المحتوى والسلوك</h3><p>تُمنع الألفاظ المسيئة والمحتوى المخالف للنظام العام والآداب وفق القانون الجزائري. البلاغات المؤكدة تؤثر على التقييم وتؤدي إلى الإيقاف أو الحظر مع حق الطعن.</p></div>
<p><a href="/">عودة إلى التطبيق</a></p></body></html>`);
});

// Merchant activities under Algerian commercial practice: each activity defines the product categories it may sell
const ACTIVITIES = {
  "مواد غذائية": ["مواد غذائية", "مشروبات", "حلويات", "خضر وفواكه", "لحوم", "منتجات تقليدية"],
  "ملابس ونسيج": ["ملابس رجالية", "ملابس نسائية", "ملابس أطفال", "أحذية", "أقمشة", "إكسسوارات"],
  "إلكترونيات": ["هواتف", "حواسيب", "أجهزة منزلية", "ملحقات", "ألعاب إلكترونية"],
  "أثاث وديكور": ["أثاث", "ديكور", "مفروشات", "إنارة", "أواني"],
  "صحة وجمال": ["عناية بالبشرة", "عطور", "مكياج", "عناية بالشعر", "مكملات غذائية"],
  "فلاحة وتربية": ["بذور", "أسمدة", "أعلاف", "معدات فلاحية", "منتجات فلاحية"],
  "بناء وحرف": ["مواد بناء", "أدوات", "دهانات", "نجارة", "حدادة", "سباكة وكهرباء"],
  "خدمات": ["صيانة", "تنظيف", "نقل", "تعليم وتكوين", "تصميم", "برمجة"],
  "سيارات وقطع غيار": ["قطع غيار", "إكسسوارات سيارات", "زيوت", "بطاريات"],
  "كتب ومكتبات": ["كتب", "أدوات مكتبية", "مستلزمات مدرسية", "ألعاب تعليمية"],
  "رياضة": ["معدات رياضية", "ملابس رياضية", "دراجات", "تخييم"]
};
// Goods banned under Algerian law (Law 18-05 e-commerce, consumer protection, Law 25-10 virtual assets)
const BANNED_GOODS = ["خمر", "خمور", "كحول", "نبيذ", "بيرة", "مخدر", "حشيش", "كوكايين", "سلاح", "مسدس", "بندقية", "ذخيرة", "متفجر", "مزور", "مقلد فاخر", "عملات رقمية", "بيتكوين", "crypto", "bitcoin", "usdt", "alcool", "drogue", "arme"];
function bannedGood(text) { const t = String(text || "").toLowerCase(); return BANNED_GOODS.some(w => t.includes(w)); }

// Age gate: minors (under 18) may hold regular accounts only — no commercial/company accounts, no ordering
function ageOf(u) {
  if (!u?.dob) return null;
  const d = new Date(u.dob); if (isNaN(d)) return null;
  const now = new Date(); let age = now.getFullYear() - d.getFullYear();
  if (now.getMonth() < d.getMonth() || (now.getMonth() === d.getMonth() && now.getDate() < d.getDate())) age--;
  return age;
}
function adultGate(u) {
  const age = ageOf(u);
  if (age === null) return { ok: false, error: "age_required", note: "أدخل تاريخ ميلادك أولًا في ملفك" };
  if (age < 18) return { ok: false, error: "minor_restricted", note: "من هم دون 18 سنة: حسابات عادية فقط — لا حسابات تجارية ولا طلبات شراء" };
  return { ok: true };
}
app.post("/api/profile/dob", auth, (req, res) => {
  const dob = String(req.body?.dob || "");
  const d = new Date(dob);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dob) || isNaN(d) || d > new Date() || d.getFullYear() < 1920) return res.status(400).json({ error: "invalid_dob" });
  if (req.user.dob) return res.status(409).json({ error: "dob_locked", note: "تاريخ الميلاد مسجّل ولا يُعدَّل إلا بمراجعة المسؤولين" });
  req.user.dob = dob; req.user.dobSource = "self_declared"; audit("dob_set", req.user.id); save();
  res.json({ ok: true, age: ageOf(req.user), minor: ageOf(req.user) < 18 });
});

app.post("/api/business/upgrade", auth, rateLimit(60000, 3), (req, res) => {
  const gate = adultGate(req.user);
  if (!gate.ok) return res.status(403).json({ error: gate.error, note: gate.note });
  if (req.user.business) return res.status(409).json({ error: "already_business", note: "حساب تجاري واحد فقط لكل مستخدم" });
  if (req.user.verif?.id !== "approved") return res.status(403).json({ error: "id_required", note: "الحساب التجاري يتطلب توثيق الهوية أولًا" });
  const type = req.body?.type === "freelance" ? "freelance" : "shop"; // نوعان: أعمال حرة أو متجر
  const name = String(req.body?.businessName || "").trim().slice(0, 60);
  const activity = String(req.body?.activity || "").trim().slice(0, 40);
  const wilaya = String(req.body?.wilaya || "").trim().slice(0, 30);
  const lat = Number(req.body?.lat), lng = Number(req.body?.lng);
  if (!name || !activity || !wilaya) return res.status(400).json({ error: "missing_fields", note: "الاسم والنشاط والولاية إلزامية" });
  if (type === "shop" && !ACTIVITIES[activity]) return res.status(400).json({ error: "invalid_activity", note: "اختر نشاطًا من القائمة المعتمدة", activities: Object.keys(ACTIVITIES) }); // freelance activity is free-form
  if (type === "shop" && (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < 18 || lat > 37.5 || lng < -9 || lng > 12)) return res.status(400).json({ error: "location_required", note: "المتجر يتطلب موقعًا على الخريطة" });
  const skills = (Array.isArray(req.body?.skills) ? req.body.skills : String(req.body?.skills || "").split(",")).map(s => String(s).trim().slice(0, 30)).filter(Boolean).slice(0, 10);
  if (type === "freelance" && !skills.length) return res.status(400).json({ error: "skills_required", note: "الأعمال الحرة تتطلب مهارات معلنة" });
  if (Object.values(db.users).some(u => u.business?.name?.toLowerCase() === name.toLowerCase())) return res.status(409).json({ error: "name_taken" });
  // Shops verify by commercial register number (رقم السجل التجاري); freelance needs no register — ID card suffices
  const rc = String(req.body?.rcNumber || "").trim().toUpperCase();
  const rcPattern = /^\d{2}\/\d{2}-\d{5,9}[A-Z]?\d{0,2}$/; // e.g. 16/00-1234567B23
  if (type === "shop" && !rcPattern.test(rc)) return res.status(400).json({ error: "rc_required", note: "أدخل رقم سجل تجاري صحيحًا (مثال: 16/00-1234567B23)" });
  if (type === "shop" && Object.values(db.users).some(u => u.business?.rc === rc)) return res.status(409).json({ error: "rc_taken", note: "هذا الرقم مسجل لحساب آخر" });
  req.user.business = { type, name, activity, wilaya, skills, rc: type === "shop" ? rc : null, status: type === "freelance" ? "approved" : "pending", bio: String(req.body?.bio || "").slice(0, 300), rate: String(req.body?.rate || "").slice(0, 40),
    location: Number.isFinite(lat) && Number.isFinite(lng) ? { lat: Math.round(lat * 1e6) / 1e6, lng: Math.round(lng * 1e6) / 1e6 } : null, since: Date.now() };
  audit("business_upgrade", req.user.id); save();
  res.json({ ok: true, status: req.user.business.status, note: type === "shop" ? "يُراجَع رقم السجل التجاري قبل الاعتماد" : "اعتمد حساب الأعمال الحرة", user: publicUser(req.user) });
});
app.post("/api/admin/business/decide", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u?.business) return res.status(404).json({ error: "not_business" });
  u.business.status = req.body?.approve ? "approved" : "rejected";
  audit("business_" + u.business.status, u.id); save();
  res.json({ ok: true, status: u.business.status });
});
app.get("/api/admin/business/pending", adminOnly, (req, res) => {
  res.json({ pending: Object.values(db.users).filter(u => u.business?.status === "pending").map(u => ({ username: u.username, business: u.business })) });
});
app.get("/api/business/directory", auth, (req, res) => {
  const q = String(req.query.q || "").toLowerCase();
  const type = ["freelance", "shop"].includes(req.query.type) ? req.query.type : null;
  const list = Object.values(db.users).filter(u => u.business && u.business.status === "approved" && (!type || (u.business.type || "shop") === type) && (!q || u.business.name.toLowerCase().includes(q) || u.business.activity.toLowerCase().includes(q) || u.business.wilaya.toLowerCase().includes(q) || (u.business.skills || []).some(s => s.toLowerCase().includes(q))))
    .map(u => { const t = trustView(u); const delivered = (db.orders || []).filter(o => o.seller === u.id && o.status === "delivered").length;
      return { user: publicUser(u), business: u.business, trust: t, deliveredOrders: delivered, trustedShop: (u.business.type || "shop") === "shop" && t.percent >= 80 && delivered >= 3, posts: db.moments.filter(m => m.from === u.id && m.category === "commercial").length }; });
  list.sort((a, b) => b.trust.stars - a.trust.stars);
  res.json({ businesses: list.slice(0, 50) });
});
app.get("/api/business/:username", auth, (req, res) => {
  const u = db.users[String(req.params.username || "")];
  if (!u?.business) return res.status(404).json({ error: "not_business" });
  res.json({ user: publicUser(u), business: u.business, trust: trustView(u), posts: db.moments.filter(m => m.from === u.id && m.category === "commercial").slice(-20).reverse() });
});

// --- Groups: one group per account (as creator) ---
db.groups = db.groups || [];
db.groupMessages = db.groupMessages || [];
app.post("/api/groups", auth, rateLimit(60000, 5), (req, res) => {
  if (!halfVerified(req.user)) return res.status(403).json({ error: "verification_required", note: "إنشاء المجموعات للنصف الموثق فأعلى — أكّد بريدك ورقم هاتفك معًا" });
  if (db.groups.some(g => g.owner === req.user.id)) return res.status(409).json({ error: "one_group_only", note: "لا يُسمح بأكثر من مجموعة واحدة لكل حساب" });
  const name = String(req.body?.name || "").trim().slice(0, 40);
  if (!name) return res.status(400).json({ error: "name_required" });
  const members = [...new Set((Array.isArray(req.body?.members) ? req.body.members : []).filter(id => req.user.contacts.includes(id)))].slice(0, 50);
  const g = { id: crypto.randomBytes(6).toString("hex"), name, owner: req.user.id, members: [req.user.id, ...members], createdAt: Date.now() };
  db.groups.push(g); audit("group_create", req.user.id); save();
  for (const [, s] of io.sockets.sockets) if (g.members.includes(s.user?.id)) s.join("g:" + g.id);
  res.json({ ok: true, group: g });
});
app.get("/api/groups", auth, (req, res) => {
  res.json({ groups: db.groups.filter(g => g.members.includes(req.user.id)).map(g => { const gm = db.groupMessages.filter(m => m.group === g.id); const last = gm[gm.length - 1]; return { ...g, memberUsers: g.members.map(id => db.users[id] && publicUser(db.users[id])).filter(Boolean), lastMessage: last ? last.text : "", lastAt: last ? last.at : g.createdAt }; }) });
});
app.post("/api/groups/:id/members", auth, (req, res) => {
  if (!halfVerified(req.user)) return res.status(403).json({ error: "verification_required", note: "دعوة الأعضاء للنصف الموثق فأعلى — أكّد بريدك ورقم هاتفك معًا" });
  const g = db.groups.find(x => x.id === req.params.id && x.owner === req.user.id);
  if (!g) return res.status(403).json({ error: "owner_only" });
  const target = String(req.body?.username || "");
  if (!req.user.contacts.includes(target)) return res.status(400).json({ error: "contacts_only" });
  if (!g.members.includes(target)) g.members.push(target);
  save();
  for (const [, s] of io.sockets.sockets) if (s.user?.id === target) s.join("g:" + g.id);
  res.json({ ok: true, group: g });
});
app.post("/api/groups/:id/leave", auth, (req, res) => {
  const g = db.groups.find(x => x.id === req.params.id && x.members.includes(req.user.id));
  if (!g) return res.status(404).json({ error: "not_found" });
  if (g.owner === req.user.id) return res.status(400).json({ error: "owner_cannot_leave", note: "المالك يحذف المجموعة بدل المغادرة" });
  g.members = g.members.filter(id => id !== req.user.id); save();
  res.json({ ok: true });
});
app.delete("/api/groups/:id", auth, (req, res) => {
  const idx = db.groups.findIndex(x => x.id === req.params.id && x.owner === req.user.id);
  if (idx < 0) return res.status(403).json({ error: "owner_only" });
  const [g] = db.groups.splice(idx, 1);
  db.groupMessages = db.groupMessages.filter(m => m.group !== g.id);
  audit("group_delete", req.user.id); save();
  res.json({ ok: true });
});
app.get("/api/groups/:id/messages", auth, (req, res) => {
  const g = db.groups.find(x => x.id === req.params.id && x.members.includes(req.user.id));
  if (!g) return res.status(403).json({ error: "not_member" });
  res.json({ messages: db.groupMessages.filter(m => m.group === g.id).slice(-200) });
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
  for (const g of db.groups.filter(g => g.members.includes(socket.user.id))) socket.join("g:" + g.id);
  socket.on("groupSend", ({ groupId, text }) => {
    const g = db.groups.find(x => x.id === String(groupId || "") && x.members.includes(socket.user.id));
    if (!g) return;
    const now = Date.now();
    socket.msgTimes = (socket.msgTimes || []).filter(t => now - t < 10000);
    if (socket.msgTimes.length >= 30) return;
    socket.msgTimes.push(now);
    const clean = String(text || "").slice(0, 2000);
    if (!clean) return;
    if (socket.user.mutedUntil && socket.user.mutedUntil > Date.now()) return fail("muted", "أنت مقيّد مؤقتًا بسبب ألفاظ مسيئة");
    if (offenseCheck(socket.user, clean)) return fail("offensive_language", "الألفاظ المسيئة محظورة في OussChat");
    if (tagOrAccountShare(clean)) { socket.emit("blocked", { error: "tag_or_share_banned", note: "روابط حسابات المنصات الخارجية ممنوعة" }); return; }
    const msg = { id: crypto.randomBytes(6).toString("hex"), group: g.id, from: socket.user.id, text: clean, at: Date.now() };
    db.groupMessages.push(msg); save();
    io.to("g:" + g.id).emit("groupMessage", msg);
    notifyMentions(socket.user.id, clean, "مجموعة");
  });
  online.add(socket.user.id);
  io.emit("presence", { user: socket.user.id, online: true });
  // --- Calls (WebRTC): regular accounts need the callee's consent; for commercial accounts the order decides ---
  function callAllowed(fromId, toId) {
    const f = db.users[fromId], t = db.users[toId];
    if (f?.blocked?.includes(toId) || t?.blocked?.includes(fromId)) return { ok: false, reason: "blocked" };
    const from = db.users[fromId], to = db.users[toId];
    if (!from || !to || fromId === toId) return { ok: false, reason: "invalid" };
    if (privacyOf(to).allowCalls === "nobody") return { ok: false, reason: "calls_off" };
    // Commercial: an active order between buyer and seller opens the call channel
    const activeOrder = (db.orders || []).some(o => ["pending_seller", "shipped", "out_for_delivery", "awaiting_buyer"].includes(o.status) && ((o.buyer === fromId && o.seller === toId) || (o.buyer === toId && o.seller === fromId)));
    if (activeOrder) return { ok: true, basis: "order" };
    if (to.business?.status === "approved" || from.business?.status === "approved") return { ok: false, reason: "order_required" };
    const contacts = to.contacts.includes(fromId) || from.contacts.includes(toId);
    if (!contacts) return { ok: false, reason: "contacts_only" };
    return { ok: true, basis: "consent" };
  }
  socket.on("call:invite", ({ to, kind }) => {
    const target = db.users[String(to || "")];
    const gate = callAllowed(socket.user.id, target?.id);
    if (!gate.ok) { socket.emit("call:denied", { reason: gate.reason, note: gate.reason === "order_required" ? "المكالمات التجارية يحددها الطلب — لا طلب نشط بينكما" : gate.reason === "calls_off" ? "هذا الحساب أوقف المكالمات" : "المكالمات بين جهات الاتصال فقط وبموافقة الطرف الآخر" }); return; }
    if (!online.has(target.id)) { socket.emit("call:denied", { reason: "offline", note: "الطرف الآخر غير متصل" }); return; }
    io.to("u:" + target.id).emit("call:incoming", { from: socket.user.id, fromName: socket.user.name, kind: kind === "video" ? "video" : "audio", basis: gate.basis });
    pushTo(target.id, "📞 مكالمة واردة", socket.user.name + " يتصل بك");
    socket.emit("call:ringing", { to: target.id });
  });
  socket.on("call:accept", ({ to }) => io.to("u:" + String(to || "")).emit("call:accepted", { from: socket.user.id }));
  socket.on("call:reject", ({ to }) => io.to("u:" + String(to || "")).emit("call:rejected", { from: socket.user.id }));
  socket.on("call:signal", ({ to, data }) => {
    if (!callAllowed(socket.user.id, String(to || "")).ok) return;
    io.to("u:" + String(to)).emit("call:signal", { from: socket.user.id, data });
  });
  socket.on("call:end", ({ to }) => io.to("u:" + String(to || "")).emit("call:ended", { from: socket.user.id }));
  // --- Audio rooms: WebRTC mesh signaling (speakers send audio, listeners receive) ---
  socket.roomsJoined = new Set();
  function liveRoom(roomId) { const r = (db.rooms || []).find(x => x.id === String(roomId || "") && x.live); if (r) roomEnsure(r); return r || null; }
  socket.on("room:join", ({ roomId }) => {
    const r = liveRoom(roomId); if (!r) return;
    if (!r.listeners.includes(socket.user.id)) { r.listeners.push(socket.user.id); save(); }
    socket.join("room:" + r.id); socket.roomsJoined.add(r.id);
    socket.to("room:" + r.id).emit("room:peer-joined", { roomId: r.id, userId: socket.user.id, speaker: r.speakers.includes(socket.user.id) });
    socket.emit("room:state", { roomId: r.id });
  });
  socket.on("room:signal", ({ roomId, to, data }) => {
    const r = liveRoom(roomId); if (!r) return;
    const targetId = String(to || "");
    if (!r.listeners.includes(socket.user.id) || !r.listeners.includes(targetId)) return;
    if (!r.speakers.includes(socket.user.id) && !r.speakers.includes(targetId)) return; // audio flows only to/from speakers
    io.to("u:" + targetId).emit("room:signal", { roomId: r.id, from: socket.user.id, data });
  });
  socket.on("room:leave", ({ roomId }) => {
    const r = liveRoom(roomId); if (!r) return;
    socket.leave("room:" + r.id); socket.roomsJoined.delete(r.id);
    socket.to("room:" + r.id).emit("room:peer-left", { roomId: r.id, userId: socket.user.id });
  });
  socket.on("disconnect", () => { online.delete(socket.user.id); socket.user.lastSeenAt = Date.now(); save(); io.emit("presence", { user: socket.user.id, online: false }); for (const rid of (socket.roomsJoined || [])) socket.to("room:" + rid).emit("room:peer-left", { roomId: rid, userId: socket.user.id }); });
  socket.on("send", ({ to, text, kind, media, mediaFile: preUploaded, mediaUrl, replyTo, viewOnce, clientId }, ack) => {
    const fail = (error, note) => { socket.emit("blocked", { error, note, clientId }); if (typeof ack === "function") ack({ ok: false, error, note }); };
    const now = Date.now();
    socket.msgTimes = (socket.msgTimes || []).filter(t => now - t < 10000);
    if (socket.msgTimes.length >= 30) return fail("flood", "أرسلت بسرعة كبيرة — انتظر لحظة");
    socket.msgTimes.push(now);
    const target = db.users[String(to || "")];
    if (!target) return fail("not_found", "المستلم غير موجود");
    if (socket.user.mutedUntil && socket.user.mutedUntil > Date.now()) return fail("muted", "أنت مقيّد مؤقتًا بسبب ألفاظ مسيئة");
    if (socket.user.blocked?.includes(target.id) || target.blocked?.includes(socket.user.id)) return fail("user_blocked", "الحظر مفعّل بينكما");
    if (text && tagOrAccountShare(text, target.id)) return fail("tag_or_share_banned", "مشاركة حسابات المنصات الخارجية ممنوعة");
    // Message requests: messaging must be accepted by the other party. Until acceptance,
    // the sender may send exactly ONE message (the request) — no more.
    db.msgRequests = db.msgRequests || [];
    const mutual = target.id === socket.user.id || (target.contacts.includes(socket.user.id) && socket.user.contacts.includes(target.id));
    const reqRec = db.msgRequests.find(r => (r.from === socket.user.id && r.to === target.id) || (r.from === target.id && r.to === socket.user.id));
    const accepted = mutual || reqRec?.status === "accepted" || db.messages.some(m => m.from === target.id && m.to === socket.user.id);
    if (!accepted) {
      if (reqRec?.status === "declined") return fail("request_declined", "رفض الطرف الآخر طلب المراسلة");
      const alreadySent = db.messages.some(m => m.from === socket.user.id && m.to === target.id);
      if (alreadySent) return fail("awaiting_acceptance", "أرسلت رسالة الطلب — انتظر قبول الطرف الآخر قبل إرسال المزيد");
      if (!reqRec) { db.msgRequests.push({ id: crypto.randomBytes(6).toString("hex"), from: socket.user.id, to: target.id, status: "pending", at: Date.now() }); save(); io.to("u:" + target.id).emit("msgRequest", { from: socket.user.id, fromName: socket.user.name }); }
    }
    if (text && offenseCheck(socket.user, text)) return fail("offensive_language", "الألفاظ المسيئة محظورة في OussChat");
    const k = ["text", "image", "voice", "video", "sticker"].includes(kind) ? kind : "text";
    const clean = String(text || "").slice(0, 2000);
    let mediaFile = null;
    if (k !== "text" && preUploaded && /^up-[a-f0-9]+\.[a-z0-9]+$/.test(String(preUploaded)) && fs.existsSync(path.join(DATA_DIR, "media", String(preUploaded)))) {
      mediaFile = String(preUploaded); // pre-uploaded via /api/media/upload (video clips up to 10MB)
    } else if (k !== "text") {
      const m = String(media || "").match(/^data:(image\/(jpeg|png|webp|gif)|audio\/(webm|ogg|mp4));base64,([A-Za-z0-9+/=]+)$/);
      if (!m) return fail("bad_media", "صيغة الوسائط غير مدعومة");
      const buf = Buffer.from(m[4], "base64");
      if (buf.length > 2 * 1024 * 1024) return fail("too_large", "الملف أكبر من الحد المسموح");
      const dir = path.join(DATA_DIR, "media"); fs.mkdirSync(dir, { recursive: true });
      const ext = m[1].split("/")[1].replace("jpeg", "jpg");
      mediaFile = crypto.randomBytes(8).toString("hex") + "." + ext;
      fs.writeFileSync(path.join(dir, mediaFile), buf);
    } else if (!clean) return fail("empty", "الرسالة فارغة");
    // GIFs from trusted GIF libraries (GIPHY/Tenor CDNs only), sent at full quality
    let gifUrl = null;
    if (k === "image" && mediaUrl && /^https:\/\/[a-z0-9.-]+\.(giphy\.com|tenor\.com)\//i.test(String(mediaUrl))) gifUrl = String(mediaUrl).slice(0, 500);
    const msg = { id: crypto.randomBytes(6).toString("hex"), from: socket.user.id, to: target.id, kind: k, text: clean, media: mediaFile, mediaUrl: gifUrl, viewOnce: k === "image" && !!viewOnce && !gifUrl, viewed: false, replyTo: replyTo || null, read: false, edited: false, at: Date.now() };
    msg.clientId = clientId || null;
    db.messages.push(msg); save();
    if (target.id !== socket.user.id) io.to("u:" + target.id).emit("message", msg);
    if (msg.text) notifyMentions(socket.user.id, msg.text, "رسالة");
    socket.emit("message", msg);
    if (typeof ack === "function") ack({ ok: true, id: msg.id });
    pushTo(target.id, socket.user.name, k === "text" ? clean : k === "image" ? "📷 صورة" : k === "video" ? "🎬 مقطع فيديو" : "🎤 رسالة صوتية");
  });
  socket.on("read", ({ peer }) => {
    let changed = false;
    for (const m of db.messages) if (m.from === peer && m.to === socket.user.id && !m.read) { m.read = true; changed = true; }
    if (changed) { save(); if (privacyOf(socket.user).readReceipts) io.to("u:" + String(peer || "")).emit("read", { by: socket.user.id }); }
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
  socket.on("typing", ({ to }) => { if (privacyOf(socket.user).showTyping) io.to("u:" + String(to || "")).emit("typing", { from: socket.user.id }); });
});

// Media requires a valid session (no public hotlinking of user content)
app.get("/api/media/:file", (req, res) => {
  const token = String(req.headers.authorization || "").replace("Bearer ", "") || String(req.query.t || "");
  const viewer = verifyToken(token);
  if (!viewer) return res.status(401).send("unauthorized");
  const f = path.basename(String(req.params.file || ""));
  // Delivery proof photos are private tracking material: seller, buyer, and the assigned courier only
  if (f.startsWith("proof-")) {
    const o = db.orders.find(x => x.pickupPhoto === f || x.deliveryPhoto === f);
    if (!o || ![o.buyer, o.seller, o.courier].includes(viewer.id)) return res.status(403).send("tracking_private");
  }
  const p = path.join(DATA_DIR, "media", f);
  if (!fs.existsSync(p)) return res.status(404).send("not_found");
  res.setHeader("Cache-Control", "private, max-age=3600");
  res.sendFile(p);
});

// Brand protection: OussChat identity, official badge, security contact
app.get("/.well-known/security.txt", (req, res) => {
  res.type("text/plain").send("Contact: mailto:security@ousschat.app\nPreferred-Languages: ar, en\nPolicy: OussChat brand and accounts are protected; report impersonation via in-app reports.\n");
});
app.get("/api/brand", (req, res) => res.json({ brand: "OussChat", trademark: "OussChat™ — علامة محمية، انتحالها ممنوع", official: true }));
app.post("/api/admin/official", adminOnly, (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u) return res.status(404).json({ error: "not_found" });
  u.official = !req.body?.revoke;
  audit("official_" + (u.official ? "grant" : "revoke"), u.id); save();
  res.json({ ok: true, username: u.username, official: u.official });
});
app.get("/api/presence", auth, (req, res) => {
  const visible = [...online].filter(id => {
    const u = db.users[id]; if (!u) return false;
    const p = privacyOf(u);
    if (id === req.user.id) return true;
    if (p.online === "private") return false;
    if (p.online === "contacts") return req.user.contacts.includes(id) || u.contacts.includes(req.user.id);
    return true;
  });
  // Last seen, respecting each user's privacy choice
  const lastSeen = {};
  for (const id of req.user.contacts) {
    const u = db.users[id]; if (!u?.lastSeenAt) continue;
    const p = privacyOf(u);
    if (p.lastSeen === "private") continue;
    lastSeen[id] = u.lastSeenAt;
  }
  res.json({ online: visible, lastSeen });
});

// --- Biometrics (WebAuthn passkeys: fingerprint / face) for registration and login ---
const waChallenges = new Map(); // challenge -> {username, at}
function waChallenge(username) {
  const c = crypto.randomBytes(32).toString("base64url");
  waChallenges.set(c, { username, at: Date.now() });
  for (const [k, v] of waChallenges) if (Date.now() - v.at > 300000) waChallenges.delete(k);
  return c;
}
// Minimal CBOR decoder (maps, arrays, ints, byte/text strings, booleans, null)
function cborDecode(buf, off = 0) {
  const ib = buf[off]; const major = ib >> 5; let ai = ib & 31; off++;
  const readLen = () => {
    if (ai < 24) return ai;
    if (ai === 24) return buf[off++];
    if (ai === 25) { const v = buf.readUInt16BE(off); off += 2; return v; }
    if (ai === 26) { const v = buf.readUInt32BE(off); off += 4; return v; }
    if (ai === 27) { const v = Number(buf.readBigUInt64BE(off)); off += 8; return v; }
    throw new Error("cbor_len");
  };
  if (major === 0) return [readLen(), off];
  if (major === 1) return [-1 - readLen(), off];
  if (major === 2) { const n = readLen(); return [buf.subarray(off, off + n), off + n]; }
  if (major === 3) { const n = readLen(); return [buf.subarray(off, off + n).toString("utf8"), off + n]; }
  if (major === 4) { const n = readLen(); const arr = []; for (let i = 0; i < n; i++) { const [v, o2] = cborDecode(buf, off); arr.push(v); off = o2; } return [arr, off]; }
  if (major === 5) { const n = readLen(); const map = new Map(); for (let i = 0; i < n; i++) { const [k, o2] = cborDecode(buf, off); const [v, o3] = cborDecode(buf, o2); map.set(k, v); off = o3; } return [map, off]; }
  if (major === 7) { if (ai === 20) return [false, off]; if (ai === 21) return [true, off]; if (ai === 22) return [null, off]; }
  throw new Error("cbor_major");
}
function coseToPublicKey(cose) {
  const kty = cose.get(1), alg = cose.get(3);
  if (kty === 2) { // EC2
    const x = cose.get(-2), y = cose.get(-3);
    return { alg: alg === -7 ? "ES256" : "ES384", key: crypto.createPublicKey({ key: { kty: "EC", crv: alg === -7 ? "P-256" : "P-384", x: x.toString("base64url"), y: y.toString("base64url") }, format: "jwk" }) };
  }
  if (kty === 3) { // RSA
    const n = cose.get(-1), e = cose.get(-2);
    return { alg: "RS256", key: crypto.createPublicKey({ key: { kty: "RSA", n: n.toString("base64url"), e: e.toString("base64url") }, format: "jwk" }) };
  }
  throw new Error("cose_kty");
}
function waVerifyClientData(clientDataJSON, expectedChallenge, req) {
  const cd = JSON.parse(Buffer.from(clientDataJSON, "base64url").toString());
  if (cd.challenge !== expectedChallenge) throw new Error("challenge");
  const host = String(req.headers.host || "");
  if (!String(cd.origin || "").endsWith(host)) throw new Error("origin");
  return cd;
}
app.post("/api/webauthn/register/options", auth, (req, res) => {
  res.json({ challenge: waChallenge(req.user.username), rp: { name: "OussChat" }, user: { id: Buffer.from(req.user.username).toString("base64url"), name: req.user.username, displayName: req.user.name }, pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "preferred" }, timeout: 120000, attestation: "none" });
});
app.post("/api/webauthn/register/verify", auth, (req, res) => {
  try {
    const { id, response } = req.body || {};
    const cd = JSON.parse(Buffer.from(response.clientDataJSON, "base64url").toString());
    const rec = waChallenges.get(cd.challenge);
    if (!rec || rec.username !== req.user.username) return res.status(400).json({ error: "bad_challenge" });
    waChallenges.delete(cd.challenge);
    waVerifyClientData(response.clientDataJSON, cd.challenge, req);
    const [att] = cborDecode(Buffer.from(response.attestationObject, "base64url"));
    const authData = att.get("authData");
    const flags = authData[32];
    if (!(flags & 0x01)) return res.status(400).json({ error: "no_user_presence" });
    let off = 37 + 16; // rpIdHash(32)+flags(1)+signCount(4)+AAGUID(16)
    const credIdLen = authData.readUInt16BE(off); off += 2;
    const credId = authData.subarray(off, off + credIdLen); off += credIdLen;
    const [cose] = cborDecode(authData, off);
    const { alg, key } = coseToPublicKey(cose);
    req.user.passkeys = req.user.passkeys || [];
    req.user.passkeys = req.user.passkeys.filter(p => p.id !== credId.toString("base64url"));
    req.user.passkeys.push({ id: credId.toString("base64url"), alg, jwk: key.export({ format: "jwk" }), signCount: authData.readUInt32BE(33), at: Date.now() });
    audit("passkey_registered", req.user.id); save();
    res.json({ ok: true, note: "فُعّلت البصمة/المقاييس الحيوية لحسابك" });
  } catch (e) { res.status(400).json({ error: "webauthn_failed" }); }
});
app.post("/api/webauthn/login/options", rateLimit(60000, 10), (req, res) => {
  const u = db.users[String(req.body?.username || "")];
  if (!u?.passkeys?.length) return res.status(400).json({ error: "no_passkey", note: "لا بصمة مسجلة لهذا الحساب" });
  res.json({ challenge: waChallenge(u.username), allowCredentials: u.passkeys.map(p => ({ type: "public-key", id: p.id })), userVerification: "required", timeout: 120000 });
});
app.post("/api/webauthn/login/verify", rateLimit(60000, 10), algeriaOnly, (req, res) => {
  try {
    const { id, response } = req.body || {};
    const cd = JSON.parse(Buffer.from(response.clientDataJSON, "base64url").toString());
    const rec = waChallenges.get(cd.challenge);
    if (!rec) return res.status(400).json({ error: "bad_challenge" });
    waChallenges.delete(cd.challenge);
    const u = db.users[rec.username];
    const pk = u?.passkeys?.find(p => p.id === id);
    if (!pk) return res.status(400).json({ error: "unknown_credential" });
    waVerifyClientData(response.clientDataJSON, cd.challenge, req);
    const authData = Buffer.from(response.authenticatorData, "base64url");
    if (!(authData[32] & 0x01)) return res.status(400).json({ error: "no_user_presence" });
    const signCount = authData.readUInt32BE(33);
    if (signCount > 0 && pk.signCount > 0 && signCount <= pk.signCount) return res.status(400).json({ error: "cloned_authenticator" });
    const signed = Buffer.concat([authData, crypto.createHash("sha256").update(Buffer.from(response.clientDataJSON, "base64url")).digest()]);
    const key = crypto.createPublicKey({ key: pk.jwk, format: "jwk" });
    const sig = Buffer.from(response.signature, "base64url");
    const ok = pk.alg === "RS256"
      ? crypto.verify("sha256", signed, { key, padding: crypto.constants.RSA_PKCS1_PADDING }, sig)
      : crypto.verify("sha256", signed, { key, dsaEncoding: "der" }, sig);
    if (!ok) return res.status(401).json({ error: "bad_signature" });
    pk.signCount = signCount;
    const b = banState(u);
    if (b) return res.status(403).json({ error: "banned", ban: b, until: u.bannedUntil || null });
    applyOwner(u);
    u.tokenVersion = (u.tokenVersion || 0) + 1; // one device per account
    for (const [sid, s] of io.sockets.sockets) if (s.user?.id === u.id) { s.emit("session_revoked", { note: "سُجّل الدخول من جهاز آخر — هذا الحساب يعمل على جهاز واحد فقط" }); s.disconnect(true); }
    audit("login_biometric", u.id); save();
    res.json({ token: tokenFor(u), user: publicUser(u) });
  } catch (e) { res.status(400).json({ error: "webauthn_failed" }); }
});

// --- Precise 5-star ratings per person (Bayesian weighted average, anti-manipulation) ---
db.ratings = db.ratings || [];
function ratingSummary(username) {
  const rs = db.ratings.filter(r => r.to === username);
  // Strict Bayesian prior (weight 8): a handful of ratings can never swing the average
  const priorMean = 3.5, priorWeight = 8;
  let sum = priorMean * priorWeight, wsum = priorWeight;
  const dist = { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };
  for (const r of rs) { sum += r.stars * r.weight; wsum += r.weight; dist[r.stars]++; }
  return { average: Math.round((sum / wsum) * 10) / 10, count: rs.length, distribution: dist };
}
function ratingEligibility(fromId, toId) {
  // Strict basis: a real completed transaction BETWEEN these two people
  const orderTx = (db.orders || []).some(o => o.status === "delivered" && ((o.buyer === fromId && o.seller === toId) || (o.buyer === toId && o.seller === fromId)));
  const docTx = (db.transactions || []).some(t => (t.buyer === fromId && t.seller === toId) || (t.buyer === toId && t.seller === fromId));
  const rater = db.users[fromId];
  // Weight scales with the rater's own trust: careful raters count more, fresh accounts barely count
  const raterFactor = rater ? Math.round((0.5 + trustView(rater).stars / 10) * 100) / 100 : 0.5;
  // Transaction-based ratings are the pillar of the whole app: they outweigh everything else
  if (orderTx || docTx) return { eligible: true, weight: Math.round(5 * raterFactor * 100) / 100, basis: "transaction" };
  // Conversation basis is strict: ID-verified rater + at least 50 exchanged messages
  const msgs = db.messages.filter(m => (m.from === fromId && m.to === toId) || (m.from === toId && m.to === fromId)).length;
  if (rater?.verif?.id === "approved" && msgs >= 50) return { eligible: true, weight: Math.round(0.5 * raterFactor * 100) / 100, basis: "conversation" };
  return { eligible: false, weight: 0, basis: "none" };
}
app.post("/api/ratings", auth, rateLimit(60000, 10), (req, res) => {
  const to = db.users[String(req.body?.to || "")];
  const stars = Number(req.body?.stars);
  if (!to || to.id === req.user.id) return res.status(400).json({ error: "invalid_target" });
  if (!Number.isInteger(stars) || stars < 1 || stars > 5) return res.status(400).json({ error: "invalid_stars" });
  const elig = ratingEligibility(req.user.id, to.id);
  if (!elig.eligible) return res.status(403).json({ error: "not_eligible", note: "التقييم صارم: بعد عملية شراء/بيع مكتملة بينكما، أو حساب موثّق الهوية مع 50 رسالة متبادلة" });
  // Anti-manipulation: reciprocal ratings within 7 days count half; max 5 new ratings per day
  let weight = elig.weight;
  const reciprocal = db.ratings.find(r => r.from === to.id && r.to === req.user.id && Date.now() - r.at < 7 * 86400000);
  if (reciprocal) weight = Math.round(weight * 0.5 * 100) / 100;
  const existing = db.ratings.find(r => r.from === req.user.id && r.to === to.id);
  if (!existing) {
    const today = db.ratings.filter(r => r.from === req.user.id && Date.now() - r.at < 86400000).length;
    if (today >= 5) return res.status(429).json({ error: "rating_limit", note: "حد أقصى 5 تقييمات جديدة في اليوم — التقييم يجب أن يكون متأنيًا" });
  }
  if (existing) { existing.stars = stars; existing.weight = weight; existing.at = Date.now(); }
  else db.ratings.push({ from: req.user.id, to: to.id, stars, weight, basis: elig.basis, at: Date.now() });
  save();
  res.json({ ok: true, summary: ratingSummary(to.id) });
});
app.get("/api/ratings/:username", auth, (req, res) => {
  const target = db.users[String(req.params.username || "")];
  if (!target) return res.status(404).json({ error: "not_found" });
  const mine = db.ratings.find(r => r.from === req.user.id && r.to === target.id);
  const trust = trustView(target);
  // Privacy: users may hide their trust percentage and level from others
  const showTrust = target.id === req.user.id || privacyOf(target).showTrust;
  res.json({ summary: ratingSummary(target.id), trust: showTrust ? trust : { percent: null, tier: "خاص", level: null, levelName: "خاص" }, myRating: mine ? mine.stars : null, eligibility: ratingEligibility(req.user.id, target.id) });
});

// Hidden trust engine: the real rating service. Raw score/formula never leave the server;
// users only see stars and a tier derived from verified behaviour.
// Popularity from referrals: ID-verified invitee +15, their first transaction +25 (cap 150)
function popularityOf(u) {
  const refs = u.referrals || [];
  let p = 0;
  for (const r of refs) { if (r.idApproved) p += 15; if (r.firstTx) p += 25; }
  return Math.min(p, 150);
}
app.get("/api/referrals", auth, (req, res) => {
  const refs = req.user.referrals || [];
  res.json({ code: req.user.username, link: "/?ref=" + req.user.username, invited: refs.length,
    verified: refs.filter(r => r.idApproved).length, active: refs.filter(r => r.firstTx).length,
    popularity: popularityOf(req.user),
    list: refs.slice(-20).reverse().map(r => ({ user: r.user, at: r.at, idApproved: !!r.idApproved, firstTx: !!r.firstTx })) });
});
function computeTrust(u) {
  let score = 0;
  const v = u.verif || {};
  if (v.email) score += 50;
  if (v.phone) score += 100;
  if (v.id === "approved") score += 200;
  const doneTx = db.ledger.filter(e => e.user === u.id && e.status === "done" && (e.type.startsWith("transfer") || e.type === "topup_request" || e.type === "withdraw_request")).length;
  score += Math.min(doneTx * 12, 180);
  const rejected = db.ledger.filter(e => e.user === u.id && e.status === "rejected").length;
  score -= rejected * 20;
  const s = ratingSummary(u.id);
  score += (s.average / 5) * 300 * Math.min(s.count / 10, 1); // user ratings — transaction-based ones carry the weight (see ratingSummary)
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
  // RC-verified commercial accounts earn a trust bonus: better rating, better visibility
  // RC-verified shops carry more trust weight than freelance accounts
  if (u.business?.status === "approved") score += u.business.type === "shop" ? 120 : 40;
  // The rating depends on ALL services and interactions:
  const deliveredAsSeller = (db.orders || []).filter(o => o.seller === u.id && o.status === "delivered").length;
  score += Math.min(deliveredAsSeller * 15, 220); // completed sales — the core pillar
  const boughtOk = (db.orders || []).filter(o => o.buyer === u.id && o.status === "delivered").length;
  score += Math.min(boughtOk * 6, 80); // completed purchases — reliable buyer
  const documentedTx = (db.transactions || []).filter(t => t.seller === u.id || t.buyer === u.id).length;
  score += Math.min(documentedTx * 5, 100); // documented buy/sell records
  const myPosts = db.moments.filter(m => m.from === u.id);
  const commercialLikes = myPosts.filter(m => m.category === "commercial").reduce((n, m) => n + (m.likes?.length || 0) - (m.dislikes?.length || 0), 0);
  // Post likes count at a very low rate only (cap 3); profile likes carry real weight (below)
  const funLikes = myPosts.filter(m => m.category !== "commercial").reduce((n, m) => n + (m.likes?.length || 0) - (m.dislikes?.length || 0), 0);
  score += Math.max(-3, Math.min(Math.round((commercialLikes + funLikes) * 0.1), 3));
  // Liking the account page itself matters: verified likers count more, cap 60
  const profileLikeScore = (u.profileLikes || []).reduce((n, id) => { const liker = db.users[id]; if (!liker) return n; return n + (liker.verif?.id === "approved" ? 3 : halfVerified(liker) ? 2 : 1); }, 0);
  score += Math.min(profileLikeScore, 60);
  const profileDislikeScore = (u.profileDislikes || []).reduce((n, id) => { const d = db.users[id]; if (!d) return n; return n + (d.verif?.id === "approved" ? 2 : 1); }, 0);
  score -= Math.min(profileDislikeScore, 40);
  // Referral popularity: verified invitees raise your rating (signup alone earns nothing)
  score += popularityOf(u);
  // publishing activity does not raise the rating
  const adViewers = new Set(myPosts.flatMap(m => m.adViewers || [])).size;
  // ad reach attracts followers toward transactions; it adds no rating points itself
  const adClicks = myPosts.reduce((n, m) => n + (m.adClicks || 0), 0);
  
  // Reels engagement feeds the rating too (all services count)
  const myReels = (db.reels || []).filter(r => r.from === u.id);
  score += Math.min(myReels.reduce((n, r) => n + r.likes.length - r.dislikes.length, 0), 0); // reel likes never raise the rating
  
  const groupMsgs = (db.groupMessages || []).filter(m => m.from === u.id).length;
  
  
  
  // Confirmed reports hurt; accurate reporting helps a little; false reporting hurts
  const strikes = (db.reports || []).filter(r => r.status === "confirmed" && r.reportedUser === u.id).length;
  score -= Math.min(strikes * 80, 320);
  const goodReports = (db.reports || []).filter(r => r.status === "confirmed" && r.from === u.id).length;
  score += Math.min(goodReports * 5, 25);
  const falseReports = (db.reports || []).filter(r => r.status === "rejected" && r.from === u.id).length;
  score -= Math.min(falseReports * 10, 50);
  score -= Math.min((u.offenses || 0) * 20, 100); // offensive language offenses
  // Random blocking without evidence of abuse lowers the blocker's rating; evidence-backed blocks are free
  const randomBlocks = (u.blocked || []).filter(id => {
    const t = db.users[id]; if (!t) return false;
    const evidence = (db.reports || []).some(r => r.status === "confirmed" && r.reportedUser === id) || (t.offenses || 0) > 0;
    return !evidence;
  }).length;
  score -= Math.min(randomBlocks * 10, 50);
  return Math.max(0, Math.min(1000, Math.round(score)));
}
// Account levels: every account carries a level earned slowly with its trust percentage
const LEVELS = [
  { n: 1, name: "جديد", min: 0 }, { n: 2, name: "صاعد", min: 20 }, { n: 3, name: "نشط", min: 40 },
  { n: 4, name: "موثوق", min: 55 }, { n: 5, name: "متمكن", min: 70 }, { n: 6, name: "خبير", min: 80 },
  { n: 7, name: "محترف", min: 90 }, { n: 8, name: "نخبة", min: 95 }, { n: 9, name: "أسطورة", min: 98 },
  { n: 10, name: "ملك الثقة", min: 100 }
];
function levelOf(percent) {
  let cur = LEVELS[0];
  for (const L of LEVELS) if (percent >= L.min) cur = L;
  const next = LEVELS.find(L => L.min > percent) || null;
  return { level: cur.n, levelName: cur.name, nextLevelAt: next ? next.min : null, nextLevelName: next ? next.name : null };
}

function trustView(u) {
  const score = computeTrust(u);
  // Rating is a percentage (0–100%), deliberately strict and deterministic — never random.
  // It rises VERY slowly: at most +2 points per day toward the earned target; drops apply faster.
  let target = Math.max(5, Math.min(100, Math.round(score / 10)));
  const raters = new Set(db.ratings.filter(r => r.to === u.id).map(r => r.from)).size;
  const delivered = (db.orders || []).filter(o => (o.seller === u.id || o.buyer === u.id) && o.status === "delivered").length;
  if (target >= 80 && raters < 5) target = 70;
  if (target >= 95 && !(raters >= 10 && u.verif?.id === "approved" && delivered >= 5)) target = 90;
  // Freelance ratings never rise to the level of commercial-register-verified shops: capped at 80%
  if (u.business?.type === "freelance" && target > 80) target = 80;
  const now = Date.now();
  if (u.trustPercent == null) { u.trustPercent = Math.min(target, 5); u.trustUpdatedAt = now; }
  const days = Math.max(0, (now - (u.trustUpdatedAt || now)) / 86400000);
  let percent = u.trustPercent;
  if (target > percent) percent = Math.min(target, percent + Math.floor(days * 2) + (days >= 0.5 ? 1 : 0));
  else if (target < percent) percent = Math.max(target, percent - Math.max(1, Math.floor(days * 5)));
  if (percent !== u.trustPercent) { u.trustPercent = percent; u.trustUpdatedAt = now; save(); }
  const tier = percent >= 95 ? "ممتاز" : percent >= 80 ? "موثوق جدًا" : percent >= 70 ? "موثوق" : percent >= 60 ? "جيد" : percent >= 40 ? "قيد البناء" : "جديد";
  return { percent, stars: Math.round(percent / 20 * 2) / 2, tier, ...levelOf(percent) };
}

backupDb();
setInterval(backupDb, 6 * 60 * 60 * 1000);
process.on("unhandledRejection", e => console.error("Unhandled rejection:", e?.message || e));
process.on("uncaughtException", e => { console.error("Uncaught exception:", e?.message || e); try { save(); } catch {} });
initPg().finally(() => server.listen(process.env.PORT || 3000, () => console.log("OussChat listening" + (pgReady ? " (PostgreSQL)" : " (file store)"))));
