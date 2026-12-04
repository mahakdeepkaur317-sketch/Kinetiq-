/**
 * Kinetiq backend
 * Run:  npm init -y && npm i express cors && node server.js
 * Serves your static site (index.html) and a JSON API.
 * Storage is a local db.json file -- swap for MongoDB/Postgres in production.
 */
const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || "change-me-in-production";
const DB_FILE = path.join(__dirname, "db.json");

// ---------- tiny JSON "database" ----------
const empty = { users: [], workflows: [], tasks: [], events: [], contacts: [], waitlist: [] };
let db = fs.existsSync(DB_FILE) ? { ...empty, ...JSON.parse(fs.readFileSync(DB_FILE, "utf8")) } : empty;
const save = () => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
const id = () => crypto.randomBytes(8).toString("hex");

// ---------- auth helpers (HMAC-signed token, no extra deps) ----------
const hash = (pw, salt = crypto.randomBytes(16).toString("hex")) =>
  salt + ":" + crypto.scryptSync(pw, salt, 64).toString("hex");
const verify = (pw, stored) => {
  const [salt, h] = stored.split(":");
  return crypto.timingSafeEqual(Buffer.from(h), Buffer.from(hash(pw, salt).split(":")[1]));
};
const sign = (payload) => {
  const body = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 7 * 864e5 })).toString("base64url");
  return body + "." + crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
};
const auth = (req, res, next) => {
  try {
    const [body, sig] = (req.headers.authorization || "").replace("Bearer ", "").split(".");
    const expected = crypto.createHmac("sha256", SECRET).update(body).digest("base64url");
    if (sig !== expected) throw 0;
    const p = JSON.parse(Buffer.from(body, "base64url"));
    if (p.exp < Date.now()) throw 0;
    req.user = db.users.find((u) => u.id === p.id);
    if (!req.user) throw 0;
    next();
  } catch {
    res.status(401).json({ error: "Unauthorized" });
  }
};
const emailOk = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e || "");
const publicUser = ({ password, ...u }) => u;

// ---------- app ----------
const app = express();
app.use(cors());
app.use(express.json());
app.use(express.static(__dirname)); // serves index.html

app.get("/api/health", (_, res) => res.json({ ok: true, time: new Date() }));

// Auth
app.post("/api/auth/signup", (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !emailOk(email) || (password || "").length < 8)
    return res.status(400).json({ error: "Valid name, email and 8+ char password required" });
  if (db.users.some((u) => u.email === email.toLowerCase()))
    return res.status(409).json({ error: "Email already registered" });
  const user = { id: id(), name, email: email.toLowerCase(), password: hash(password), createdAt: new Date() };
  db.users.push(user);
  save();
  res.status(201).json({ token: sign({ id: user.id }), user: publicUser(user) });
});

app.post("/api/auth/login", (req, res) => {
  const user = db.users.find((u) => u.email === (req.body.email || "").toLowerCase());
  if (!user || !verify(req.body.password || "", user.password))
    return res.status(401).json({ error: "Invalid credentials" });
  res.json({ token: sign({ id: user.id }), user: publicUser(user) });
});

app.get("/api/auth/me", auth, (req, res) => res.json(publicUser(req.user)));

// Public forms: waitlist / demo request & contact
app.post("/api/waitlist", (req, res) => {
  if (!emailOk(req.body.email)) return res.status(400).json({ error: "Valid email required" });
  if (!db.waitlist.some((w) => w.email === req.body.email))
    db.waitlist.push({ id: id(), email: req.body.email, createdAt: new Date() });
  save();
  res.status(201).json({ message: "You're on the list!" });
});

app.post("/api/contact", (req, res) => {
  const { name, email, message } = req.body;
  if (!name || !emailOk(email) || !message)
    return res.status(400).json({ error: "name, email and message required" });
  db.contacts.push({ id: id(), name, email, message, createdAt: new Date() });
  save();
  res.status(201).json({ message: "Thanks! We'll be in touch." });
});

// Generic CRUD for per-user resources: workflows & tasks
const crud = (name, fields) => {
  const base = `/api/${name}`;
  const mine = (req) => db[name].filter((r) => r.owner === req.user.id);
  const pick = (body) => Object.fromEntries(fields.filter((f) => f in body).map((f) => [f, body[f]]));

  app.get(base, auth, (req, res) => res.json(mine(req)));
  app.post(base, auth, (req, res) => {
    if (!req.body.title) return res.status(400).json({ error: "title required" });
    const item = { id: id(), owner: req.user.id, status: "active", createdAt: new Date(), ...pick(req.body) };
    db[name].push(item);
    save();
    res.status(201).json(item);
  });
  app.put(`${base}/:id`, auth, (req, res) => {
    const item = mine(req).find((r) => r.id === req.params.id);
    if (!item) return res.status(404).json({ error: "Not found" });
    Object.assign(item, pick(req.body), { updatedAt: new Date() });
    save();
    res.json(item);
  });
  app.delete(`${base}/:id`, auth, (req, res) => {
    const i = db[name].findIndex((r) => r.id === req.params.id && r.owner === req.user.id);
    if (i < 0) return res.status(404).json({ error: "Not found" });
    db[name].splice(i, 1);
    save();
    res.status(204).end();
  });
};
crud("workflows", ["title", "description", "steps", "status", "trigger"]);
crud("tasks", ["title", "description", "status", "assignee", "dueDate", "priority"]);

// Analytics: track events + summary + live stream
const clients = new Set();
app.post("/api/analytics/track", auth, (req, res) => {
  const ev = { id: id(), owner: req.user.id, type: req.body.type || "event", value: Number(req.body.value) || 1, at: new Date() };
  db.events.push(ev);
  save();
  clients.forEach((c) => c.owner === req.user.id && c.res.write(`data: ${JSON.stringify(ev)}\n\n`));
  res.status(201).json(ev);
});

app.get("/api/analytics/summary", auth, (req, res) => {
  const tasks = db.tasks.filter((t) => t.owner === req.user.id);
  const done = tasks.filter((t) => t.status === "done").length;
  const events = db.events.filter((e) => e.owner === req.user.id);
  const byDay = {};
  events.forEach((e) => {
    const d = new Date(e.at).toISOString().slice(0, 10);
    byDay[d] = (byDay[d] || 0) + e.value;
  });
  res.json({
    workflows: db.workflows.filter((w) => w.owner === req.user.id).length,
    tasks: { total: tasks.length, done, completionRate: tasks.length ? +((done / tasks.length) * 100).toFixed(1) : 0 },
    events: events.length,
    activityByDay: byDay,
  });
});

// Real-time analytics via Server-Sent Events (token in query since EventSource can't set headers)
app.get("/api/analytics/stream", (req, res, next) => {
  req.headers.authorization = "Bearer " + (req.query.token || "");
  auth(req, res, () => {
    res.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
    res.flushHeaders();
    const client = { owner: req.user.id, res };
    clients.add(client);
    req.on("close", () => clients.delete(client));
  });
});

app.use("/api", (_, res) => res.status(404).json({ error: "Not found" }));
app.listen(PORT, () => console.log(`Kinetiq running at http://localhost:${PORT}`));
