const express = require("express");
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { Server } = require("socket.io");

const PORT = process.env.PORT || 3000;
const DATA_FILE = path.join(process.env.DATA_DIR || __dirname, "data.json");
const INVITE = (process.env.INVITE_CODE || "").trim(); // код приглашения для новых аккаунтов
const NAME_RE = /^[\p{L}\p{N}_\- ]{2,20}$/u;

// ---------- Хранение данных ----------
// Если задана переменная DATABASE_URL, всё хранится в базе PostgreSQL (не пропадёт).
// Если нет, то в файле data.json рядом с сервером (подходит для компьютера).
const db = { users: {}, messages: [] };
const fileMeta = {}; // id -> { owner, name, mime, size }
const FILES_DIR = path.join(process.env.DATA_DIR || __dirname, "files");
const MAX_FILE = 5 * 1024 * 1024; // 5 МБ на файл
const MAX_AVATAR = 90000; // ~65 КБ картинки
const INLINE_MIMES = new Set(["image/jpeg", "image/png", "image/gif", "image/webp"]);
const ID_RE = /^[0-9a-f-]{36}$/;
let pool = null;

function logErr(e) {
  console.log("Ошибка базы данных:", e.message);
}

async function initStorage() {
  if (process.env.DATABASE_URL) {
    const { Pool } = require("pg");
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      ssl: { rejectUnauthorized: false },
    });
    await pool.query(
      "CREATE TABLE IF NOT EXISTS users (name text PRIMARY KEY, salt text NOT NULL, hash text NOT NULL, tokens jsonb NOT NULL DEFAULT '[]')"
    );
    await pool.query(
      "CREATE TABLE IF NOT EXISTS messages (id text PRIMARY KEY, sender text NOT NULL, recipient text, body text NOT NULL, created bigint NOT NULL)"
    );
    // новое в версии 4: аватарки и файлы
    await pool.query("ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar text");
    await pool.query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS file jsonb");
    await pool.query(
      "CREATE TABLE IF NOT EXISTS files (id text PRIMARY KEY, owner text NOT NULL, name text NOT NULL, mime text NOT NULL, size integer NOT NULL, data bytea NOT NULL, created bigint NOT NULL)"
    );
    const u = await pool.query("SELECT name, salt, hash, tokens, avatar FROM users");
    u.rows.forEach((r) => {
      db.users[r.name] = { salt: r.salt, hash: r.hash, tokens: r.tokens, avatar: r.avatar || null };
    });
    const m = await pool.query(
      "SELECT id, sender, recipient, body, created, file FROM messages ORDER BY created DESC LIMIT 20000"
    );
    db.messages = m.rows.reverse().map((r) => {
      const msg = { id: r.id, from: r.sender, to: r.recipient, text: r.body, time: Number(r.created) };
      if (r.file) msg.file = r.file;
      return msg;
    });
    const f = await pool.query("SELECT id, owner, name, mime, size FROM files");
    f.rows.forEach((r) => {
      fileMeta[r.id] = { owner: r.owner, name: r.name, mime: r.mime, size: r.size };
    });
    console.log("Данные хранятся в базе PostgreSQL");
  } else {
    try {
      const saved = JSON.parse(fs.readFileSync(DATA_FILE, "utf8"));
      db.users = saved.users || {};
      db.messages = saved.messages || [];
      Object.assign(fileMeta, saved.files || {});
    } catch (e) {}
    fs.mkdirSync(FILES_DIR, { recursive: true });
    console.log("Данные хранятся в файле " + DATA_FILE);
  }
}

let saveTimer = null;
function saveFile() {
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => {
    fs.writeFile(DATA_FILE, JSON.stringify({ users: db.users, messages: db.messages, files: fileMeta }), () => {});
  }, 300);
}

function saveUser(name) {
  const u = db.users[name];
  if (!pool) return saveFile();
  pool
    .query(
      "INSERT INTO users (name, salt, hash, tokens, avatar) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (name) DO UPDATE SET tokens = EXCLUDED.tokens, avatar = EXCLUDED.avatar",
      [name, u.salt, u.hash, JSON.stringify(u.tokens), u.avatar || null]
    )
    .catch(logErr);
}

function saveMessage(m) {
  if (!pool) return saveFile();
  pool
    .query("INSERT INTO messages (id, sender, recipient, body, created, file) VALUES ($1, $2, $3, $4, $5, $6)", [
      m.id, m.from, m.to, m.text, m.time, m.file ? JSON.stringify(m.file) : null,
    ])
    .catch(logErr);
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 32).toString("hex");
}

function findUser(name) {
  const low = name.toLowerCase();
  return Object.keys(db.users).find((n) => n.toLowerCase() === low);
}

// ---------- Защита от подбора паролей ----------
const fails = {}; // ip -> { count, until }
function clientIp(socket) {
  const xf = socket.handshake.headers["x-forwarded-for"];
  return xf ? String(xf).split(",")[0].trim() : socket.handshake.address;
}
function isBlocked(ip) {
  const f = fails[ip];
  return !!f && f.until > Date.now() && f.count >= 8;
}
function registerFail(ip) {
  const f = fails[ip] && fails[ip].until > Date.now() ? fails[ip] : { count: 0, until: Date.now() + 10 * 60 * 1000 };
  f.count++;
  fails[ip] = f;
}

// ---------- Сервер ----------
const app = express();
const server = http.createServer(app);
const io = new Server(server);

app.use(express.static(path.join(__dirname, "public")));
app.get("/health", (req, res) => res.send("ok"));

// Загрузка файла: тело запроса это сам файл. Имя и ключ входа передаются в заголовках.
const uploadLog = {}; // имя -> время последних загрузок
function authHttp(req) {
  let raw = String(req.headers["x-name"] || "");
  try { raw = decodeURIComponent(raw); } catch (e) {}
  const name = findUser(raw);
  const token = String(req.headers["x-token"] || "");
  const user = name && db.users[name];
  return user && user.tokens.includes(token) ? name : null;
}

app.post("/upload", express.raw({ type: () => true, limit: MAX_FILE }), async (req, res) => {
  const owner = authHttp(req);
  if (!owner) return res.status(401).json({ ok: false, error: "Войдите заново" });
  const body = req.body;
  if (!Buffer.isBuffer(body) || !body.length) return res.status(400).json({ ok: false, error: "Файл пустой" });

  const now = Date.now();
  uploadLog[owner] = (uploadLog[owner] || []).filter((t) => now - t < 10 * 60 * 1000);
  if (uploadLog[owner].length >= 30) return res.status(429).json({ ok: false, error: "Слишком много файлов, подождите немного" });
  uploadLog[owner].push(now);

  let name = "file";
  try { name = decodeURIComponent(String(req.headers["x-filename"] || "file")); } catch (e) {}
  name = name.replace(/[\\/\u0000-\u001f"<>:*?|]/g, "_").slice(0, 120) || "file";
  let mime = String(req.headers["content-type"] || "").split(";")[0].trim().toLowerCase().slice(0, 100);
  if (!/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/.test(mime)) mime = "application/octet-stream";

  const id = crypto.randomUUID();
  try {
    if (pool) {
      await pool.query(
        "INSERT INTO files (id, owner, name, mime, size, data, created) VALUES ($1, $2, $3, $4, $5, $6, $7)",
        [id, owner, name, mime, body.length, body, now]
      );
    } else {
      await fs.promises.writeFile(path.join(FILES_DIR, id), body);
    }
    fileMeta[id] = { owner, name, mime, size: body.length };
    if (!pool) saveFile();
    res.json({ ok: true, id });
  } catch (e) {
    logErr(e);
    res.status(500).json({ ok: false, error: "Не удалось сохранить файл" });
  }
});

app.get("/file/:id", async (req, res) => {
  const id = req.params.id;
  const meta = ID_RE.test(id) && fileMeta[id];
  if (!meta) return res.status(404).send("Файл не найден");
  try {
    let data;
    if (pool) {
      const r = await pool.query("SELECT data FROM files WHERE id = $1", [id]);
      if (!r.rows.length) return res.status(404).send("Файл не найден");
      data = r.rows[0].data;
    } else {
      data = await fs.promises.readFile(path.join(FILES_DIR, id));
    }
    const inline = INLINE_MIMES.has(meta.mime);
    res.set({
      "Content-Type": inline ? meta.mime : "application/octet-stream",
      "Content-Disposition": (inline ? "inline" : "attachment") + "; filename*=UTF-8''" + encodeURIComponent(meta.name),
      "X-Content-Type-Options": "nosniff",
      "Content-Security-Policy": "default-src 'none'; sandbox",
      "Cache-Control": "private, max-age=31536000, immutable",
    });
    res.send(data);
  } catch (e) {
    res.status(404).send("Файл не найден");
  }
});

const online = {}; // имя -> сколько открытых вкладок/устройств

function finishLogin(socket, name, token, cb) {
  socket.data.name = name;
  socket.join("auth");
  socket.join("u:" + name);
  online[name] = (online[name] || 0) + 1;
  if (online[name] === 1) io.to("auth").emit("presence", { name, online: true });
  cb({ ok: true, name, token });
}

io.on("connection", (socket) => {
  const ip = clientIp(socket);

  // Вход или регистрация
  socket.on("auth", (data, cb) => {
    if (typeof cb !== "function") return;
    if (socket.data.name) return cb({ ok: false, error: "Вы уже вошли" });
    if (isBlocked(ip)) return cb({ ok: false, error: "Слишком много попыток. Подождите 10 минут." });

    let name = String((data && data.name) || "").trim();
    const password = String((data && data.password) || "");

    if (!NAME_RE.test(name)) {
      return cb({ ok: false, error: "Имя: от 2 до 20 символов, буквы, цифры, пробел, _ или -" });
    }
    if (password.length < 4) {
      return cb({ ok: false, error: "Пароль должен быть не короче 4 символов" });
    }

    const existing = findUser(name);
    let user;
    if (existing) {
      name = existing;
      user = db.users[name];
      const h = Buffer.from(hashPassword(password, user.salt));
      const saved = Buffer.from(user.hash);
      if (h.length !== saved.length || !crypto.timingSafeEqual(h, saved)) {
        registerFail(ip);
        return cb({ ok: false, error: "Неверный пароль" });
      }
    } else {
      if (INVITE && String((data && data.invite) || "").trim() !== INVITE) {
        registerFail(ip);
        return cb({ ok: false, error: "Чтобы создать аккаунт, нужен код приглашения" });
      }
      const salt = crypto.randomBytes(16).toString("hex");
      user = db.users[name] = { salt, hash: hashPassword(password, salt), tokens: [] };
    }

    const token = crypto.randomBytes(24).toString("hex");
    user.tokens = [...user.tokens.slice(-4), token];
    saveUser(name);
    finishLogin(socket, name, token, cb);
  });

  // Автоматический вход по сохранённому ключу
  socket.on("resume", (data, cb) => {
    if (typeof cb !== "function") return;
    if (socket.data.name) return cb({ ok: false });
    const name = data && findUser(String(data.name || ""));
    const user = name && db.users[name];
    const token = data && String(data.token || "");
    if (!user || !user.tokens.includes(token)) return cb({ ok: false });
    finishLogin(socket, name, token, cb);
  });

  // Список людей и история сообщений
  socket.on("init", (cb) => {
    const name = socket.data.name;
    if (!name || typeof cb !== "function") return;
    const users = Object.keys(db.users).map((n) => ({ name: n, online: !!online[n], avatar: db.users[n].avatar || null }));
    const messages = db.messages
      .filter((m) => m.to === null || m.to === name || m.from === name)
      .slice(-1000);
    cb({ users, messages });
  });

  // Отправка сообщения: to = null (общий чат) или имя человека
  socket.on("send", (data) => {
    const from = socket.data.name;
    if (!from || !data) return;
    const text = String(data.text || "").trim().slice(0, 2000);
    const to = data.to ? String(data.to) : null;
    let file = null;
    if (data.file && ID_RE.test(String(data.file.id))) {
      const meta = fileMeta[data.file.id];
      if (meta && meta.owner === from) file = { id: String(data.file.id), name: meta.name, mime: meta.mime, size: meta.size };
    }
    if (!text && !file) return;
    if (to !== null && !db.users[to]) return;

    const now = Date.now();
    socket.data.recent = (socket.data.recent || []).filter((t) => now - t < 10000);
    if (socket.data.recent.length >= 20) return; // не больше 20 сообщений за 10 секунд
    socket.data.recent.push(now);

    const msg = { id: crypto.randomUUID(), from, to, text, time: now };
    if (file) msg.file = file;
    db.messages.push(msg);
    if (db.messages.length > 20000) db.messages.splice(0, db.messages.length - 20000);
    saveMessage(msg);

    if (to === null) io.to("auth").emit("msg", msg);
    else io.to("u:" + to).to("u:" + from).emit("msg", msg);
  });

  // Смена аватарки: картинка приходит уже уменьшенной; null = убрать фото
  socket.on("setAvatar", (img, cb) => {
    const name = socket.data.name;
    if (!name || typeof cb !== "function") return;
    if (img !== null) {
      if (typeof img !== "string" || img.length > MAX_AVATAR || !/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(img)) {
        return cb({ ok: false, error: "Не получилось, выберите другую картинку" });
      }
    }
    db.users[name].avatar = img;
    saveUser(name);
    io.to("auth").emit("avatar", { name, avatar: img });
    cb({ ok: true });
  });

  // «Печатает…»
  socket.on("typing", (to) => {
    const from = socket.data.name;
    if (!from) return;
    if (!to) socket.to("auth").emit("typing", { from, to: null });
    else if (db.users[to]) io.to("u:" + to).emit("typing", { from, to });
  });

  socket.on("logout", (token, cb) => {
    const name = socket.data.name;
    if (name && db.users[name]) {
      db.users[name].tokens = db.users[name].tokens.filter((t) => t !== token);
      saveUser(name);
    }
    if (typeof cb === "function") cb();
  });

  socket.on("disconnect", () => {
    const name = socket.data.name;
    if (!name) return;
    online[name] = (online[name] || 1) - 1;
    if (online[name] <= 0) {
      delete online[name];
      io.to("auth").emit("presence", { name, online: false });
    }
  });
});

server.on("error", (e) => {
  console.log(e.code === "EADDRINUSE" ? "Порт " + PORT + " уже занят: сервер, похоже, уже запущен в другом окне." : e.message);
});

initStorage()
  .then(() => server.listen(PORT, () => console.log("Мессенджер запущен: http://localhost:" + PORT)))
  .catch((e) => {
    console.log("Не удалось запуститься:", e.message);
    process.exit(1);
  });
