require("dotenv").config();
const express = require("express");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const multer = require("multer");
const Database = require("better-sqlite3");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const BOT_TOKEN = process.env.BOT_TOKEN || "";
const ADMIN_ID = String(process.env.ADMIN_TELEGRAM_ID || "").trim();
const ROOT = __dirname;
const DATA_DIR = path.join(ROOT, "data");
const UPLOAD_DIR = path.join(ROOT, "uploads");
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

const db = new Database(path.join(DATA_DIR, "newrak.db"));
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS news (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    image TEXT,
    created_at TEXT NOT NULL
  )
`);

app.use(express.json({ limit: "1mb" }));
app.use("/uploads", express.static(UPLOAD_DIR));
app.use(express.static(path.join(ROOT, "public")));

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => {
    const ext = path.extname(file.originalname || "").toLowerCase();
    cb(null, `${Date.now()}-${crypto.randomBytes(6).toString("hex")}${ext}`);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (!["image/jpeg", "image/png", "image/webp", "image/gif"].includes(file.mimetype)) {
      return cb(new Error("Разрешены только JPG, PNG, WEBP и GIF."));
    }
    cb(null, true);
  }
});

function verifyTelegramInitData(initData) {
  if (!BOT_TOKEN || !initData) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash) return null;
  params.delete("hash");
  params.delete("signature");
  const entries = [...params.entries()].sort(([a], [b]) => a.localeCompare(b));
  const dataCheckString = entries.map(([k, v]) => `${k}=${v}`).join("\n");
  const secretKey = crypto.createHmac("sha256", "WebAppData").update(BOT_TOKEN).digest();
  const calculatedHash = crypto.createHmac("sha256", secretKey).update(dataCheckString).digest("hex");
  const a = Buffer.from(calculatedHash, "hex");
  const b = Buffer.from(hash, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  const authDate = Number(params.get("auth_date") || 0);
  if (!authDate || Math.floor(Date.now() / 1000) - authDate > 86400) return null;
  try {
    return JSON.parse(params.get("user") || "null");
  } catch {
    return null;
  }
}

function requireAdmin(req, res, next) {
  if (!ADMIN_ID || ADMIN_ID.includes("PASTE_") || !BOT_TOKEN || BOT_TOKEN.includes("PASTE_")) {
    return res.status(503).json({ error: "Администратор ещё не настроен. Заполните .env." });
  }
  const user = verifyTelegramInitData(req.get("x-telegram-init-data") || "");
  if (!user || String(user.id) !== ADMIN_ID) {
    return res.status(403).json({ error: "Доступ разрешён только администратору NewRak из Telegram." });
  }
  req.telegramUser = user;
  next();
}

app.get("/api/config", (_req, res) => {
  res.json({
    serverName: "NewRak",
    address: "NewRak.aternos.me",
    port: 63201,
    version: "Java 1.21.10",
    users: 9
  });
});

app.get("/api/news", (_req, res) => {
  const rows = db.prepare("SELECT id, title, body, image, created_at FROM news ORDER BY id DESC").all();
  res.json(rows);
});

app.get("/api/admin/status", (req, res) => {
  const user = verifyTelegramInitData(req.get("x-telegram-init-data") || "");
  res.json({ isAdmin: Boolean(user && ADMIN_ID && String(user.id) === ADMIN_ID) });
});

app.post("/api/news", requireAdmin, upload.single("image"), (req, res) => {
  const title = String(req.body.title || "").trim().slice(0, 100);
  const body = String(req.body.body || "").trim().slice(0, 5000);
  if (!title || !body) return res.status(400).json({ error: "Заполни заголовок и текст новости." });
  const image = req.file ? `/uploads/${req.file.filename}` : null;
  const createdAt = new Date().toISOString();
  const result = db.prepare("INSERT INTO news (title, body, image, created_at) VALUES (?, ?, ?, ?)")
    .run(title, body, image, createdAt);
  res.json({ ok: true, id: result.lastInsertRowid });
});

app.put("/api/news/:id", requireAdmin, upload.single("image"), (req, res) => {
  const id = Number(req.params.id);
  const current = db.prepare("SELECT * FROM news WHERE id = ?").get(id);
  if (!current) return res.status(404).json({ error: "Новость не найдена." });
  const title = String(req.body.title || "").trim().slice(0, 100);
  const body = String(req.body.body || "").trim().slice(0, 5000);
  if (!title || !body) return res.status(400).json({ error: "Заполни заголовок и текст новости." });
  const image = req.file ? `/uploads/${req.file.filename}` : current.image;
  db.prepare("UPDATE news SET title = ?, body = ?, image = ? WHERE id = ?").run(title, body, image, id);
  res.json({ ok: true });
});

app.delete("/api/news/:id", requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  const current = db.prepare("SELECT * FROM news WHERE id = ?").get(id);
  if (!current) return res.status(404).json({ error: "Новость не найдена." });
  if (current.image) {
    const filename = path.basename(current.image);
    const imagePath = path.join(UPLOAD_DIR, filename);
    if (fs.existsSync(imagePath)) fs.unlinkSync(imagePath);
  }
  db.prepare("DELETE FROM news WHERE id = ?").run(id);
  res.json({ ok: true });
});

app.get("*", (_req, res) => res.sendFile(path.join(ROOT, "public", "index.html")));

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(400).json({ error: err.message || "Произошла ошибка." });
});

app.listen(PORT, () => console.log(`NewRak app listening on port ${PORT}`));
