import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEVELOPER = "developer";
const DEVELOPER_PASSWORD = "developer";
const SESSION_MS = 8 * 60 * 60 * 1000;
const MAX_BODY = 32_000;
const ACTIVITY_LIMIT = 120;

const root = path.dirname(fileURLToPath(import.meta.url));
const picturePath = path.resolve(root, "picture.png");
const signingKey = crypto.createHash("sha256").update("online-notes-demo-login").digest();

const notesAppKey = process.env.NOTES_APP_KEY || "jwsu44md";
const notesChunkSize = 160;
const notesStoreRoot = "https://keyvalue.immanuel.co/api/KeyVal";

const portText = process.env.PORT;
const parsedPort = Number(portText);
const port = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort < 65536
  ? parsedPort
  : 4173;

const permissionKeys = ["entry", "records", "users", "permissions", "activity"];

function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function same(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  const length = Math.max(left.length, right.length, 1);
  const x = Buffer.alloc(length);
  const y = Buffer.alloc(length);
  left.copy(x);
  right.copy(y);
  return left.length === right.length && crypto.timingSafeEqual(x, y);
}

function clip(value, max) {
  const text = String(value ?? "").trim();
  return text.length <= max ? text : text.slice(0, max);
}

function parseCookies(header) {
  const cookies = {};
  if (!header) return cookies;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index === -1) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = value;
    }
  }
  return cookies;
}

function requestIsSecure(req) {
  if (req.socket?.encrypted) return true;
  const forwarded = req.headers["x-forwarded-proto"];
  const proto = Array.isArray(forwarded) ? forwarded[0] : forwarded;
  return typeof proto === "string" && proto.split(",")[0].trim().toLowerCase() === "https";
}

function cookieValue(name, value, req, maxAge) {
  const secure = requestIsSecure(req) ? "; Secure" : "";
  const age = maxAge == null ? "" : `; Max-Age=${maxAge}`;
  return `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/${age}${secure}`;
}

function clearCookie(name, req) {
  return cookieValue(name, "", req, 0);
}

function signSession(username) {
  const exp = String(Date.now() + SESSION_MS);
  const body = `${username}.${exp}`;
  const sig = crypto.createHmac("sha256", signingKey).update(body).digest("base64url");
  return `${body}.${sig}`;
}

function readSession(token) {
  if (!token) return null;
  const parts = String(token).split(".");
  if (parts.length !== 3) return null;
  const [username, exp, sig] = parts;
  if (!/^[A-Za-z0-9_-]{1,32}$/.test(username)) return null;
  const expected = crypto.createHmac("sha256", signingKey).update(`${username}.${exp}`).digest("base64url");
  const stamp = Number(exp);
  if (!same(sig, expected) || !Number.isFinite(stamp) || stamp <= Date.now()) return null;
  return username;
}

function newCsrf() {
  return crypto.randomBytes(24).toString("base64url");
}

function csrfMatches(cookies, form) {
  const expected = cookies.otc;
  const given = form?.get("csrf")?.toString() ?? "";
  return Boolean(expected) && same(expected, given);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("base64url");
  const hash = crypto.scryptSync(password, salt, 32).toString("base64url");
  return `scrypt$${salt}$${hash}`;
}

function passwordMatches(password, stored) {
  const [kind, salt, hash] = String(stored ?? "").split("$");
  if (kind !== "scrypt" || !salt || !hash) return false;
  const actual = crypto.scryptSync(password, salt, 32).toString("base64url");
  return same(actual, hash);
}

function validId(id) {
  return /^[a-f0-9]{32}$/.test(id);
}

function validUsername(username) {
  return /^[A-Za-z0-9_-]{1,32}$/.test(username) && username !== DEVELOPER;
}

function emptyState() {
  return { notes: [], users: [], activity: [] };
}

function normalizeNotes(value) {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item) => item && typeof item.id === "string" && typeof item.name === "string" && typeof item.note === "string")
    .map((item) => ({ id: item.id, name: item.name, note: item.note }));
}

function normalizeUsers(value) {
  if (!Array.isArray(value)) return [];
  return value
    .filter((user) => user && validUsername(user.username) && typeof user.passwordHash === "string")
    .map((user) => ({
      username: user.username,
      passwordHash: user.passwordHash,
      entry: Boolean(user.entry),
      records: Boolean(user.records),
      users: Boolean(user.users),
      permissions: Boolean(user.permissions),
      activity: Boolean(user.activity),
    }));
}

function normalizeActivity(value) {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item) => item && typeof item.at === "string" && typeof item.person === "string" && typeof item.device === "string" && typeof item.action === "string")
    .slice(0, ACTIVITY_LIMIT)
    .map((item) => ({ at: item.at, person: item.person, device: item.device, action: item.action }));
}

function developerAccount() {
  return {
    username: DEVELOPER,
    entry: true,
    records: true,
    users: true,
    permissions: true,
    activity: true,
  };
}

function can(user, key) {
  if (!user) return false;
  if (user.username === DEVELOPER) return true;
  return Boolean(user[key]);
}

function accountFrom(state, username) {
  if (username === DEVELOPER) return developerAccount();
  return state.users.find((user) => user.username === username) ?? null;
}

let queue = Promise.resolve();
function locked(work) {
  const run = queue.then(work, work);
  queue = run.then(() => {}, () => {});
  return run;
}

function notesStoreError(action, status) {
  const error = new Error(`notes store ${action} failed: ${status}`);
  error.status = 502;
  return error;
}

async function storeFetch(url, options, attempt = 0) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(20000) });
  if ((response.status === 503 || response.status === 429) && attempt < 2) {
    await new Promise((resolve) => setTimeout(resolve, 400));
    return storeFetch(url, options, attempt + 1);
  }
  return response;
}

async function notesGet(name) {
  const response = await storeFetch(`${notesStoreRoot}/GetValue/${notesAppKey}/${encodeURIComponent(name)}`);
  if (!response.ok) throw notesStoreError("read", response.status);
  const text = await response.text();
  if (!text.trim()) return "";
  const parsed = JSON.parse(text);
  return typeof parsed === "string" ? parsed : "";
}

async function notesSet(name, value) {
  if (value.length === 0 || value.length > notesChunkSize) throw new Error("notes chunk is too large");
  const response = await storeFetch(
    `${notesStoreRoot}/UpdateValue/${notesAppKey}/${encodeURIComponent(name)}/${value}`,
    { method: "POST" },
  );
  const body = await response.text();
  if (!response.ok || body.trim() !== "true") throw notesStoreError("write", response.status);
}

async function readStoredJson() {
  const countText = await notesGet("notes-count");
  if (!countText) return null;
  const count = Number(countText);
  if (!Number.isInteger(count) || count < 1 || count > 400) {
    throw new Error("notes store count is invalid");
  }
  let encoded = "";
  for (let index = 0; index < count; index += 1) {
    const part = await notesGet(`notes-${index}`);
    if (!part) throw new Error("notes store chunk is missing");
    encoded += part;
  }
  return JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
}

function stateFromStored(parsed) {
  if (Array.isArray(parsed)) {
    return { notes: normalizeNotes(parsed), users: [], activity: [] };
  }
  if (!parsed || typeof parsed !== "object") return emptyState();
  return {
    notes: normalizeNotes(parsed.notes),
    users: normalizeUsers(parsed.users),
    activity: normalizeActivity(parsed.activity),
  };
}

async function readState() {
  const parsed = await readStoredJson();
  if (parsed == null) return emptyState();
  return stateFromStored(parsed);
}

async function writeState(state) {
  const encoded = Buffer.from(JSON.stringify({
    notes: state.notes,
    users: state.users,
    activity: state.activity.slice(0, ACTIVITY_LIMIT),
  }), "utf8").toString("base64url");
  const chunks = [];
  for (let index = 0; index < encoded.length; index += notesChunkSize) {
    chunks.push(encoded.slice(index, index + notesChunkSize));
  }
  if (chunks.length === 0 || chunks.length > 400) throw new Error("notes store is full");
  for (let index = 0; index < chunks.length; index += 1) {
    await notesSet(`notes-${index}`, chunks[index]);
  }
  await notesSet("notes-count", String(chunks.length));
}

function deviceOf(req) {
  const raw = req.headers["user-agent"];
  const text = Array.isArray(raw) ? raw[0] : raw;
  return clip(text || "unknown", 180) || "unknown";
}

function addActivity(state, person, device, action) {
  state.activity.unshift({
    at: new Date().toISOString(),
    person: clip(person, 80) || "زائر",
    device: clip(device, 180) || "unknown",
    action: clip(action, 160),
  });
  if (state.activity.length > ACTIVITY_LIMIT) state.activity.length = ACTIVITY_LIMIT;
}

async function record(person, device, action) {
  await locked(async () => {
    const state = await readState();
    addActivity(state, person, device, action);
    await writeState(state);
  });
}

function formatWhen(iso) {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return new Intl.DateTimeFormat("ar", {
    timeZone: "Asia/Beirut",
    dateStyle: "short",
    timeStyle: "short",
  }).format(date);
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) {
      const error = new Error("too large");
      error.status = 413;
      throw error;
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function send(res, status, body, headers, cookies) {
  const data = Buffer.from(body);
  const head = {
    "Content-Type": headers.type,
    "Content-Length": data.length,
    "Cache-Control": headers.cache ?? "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; img-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  };
  if (cookies?.length) head["Set-Cookie"] = cookies;
  res.writeHead(status, head);
  res.end(data);
}

function redirect(res, location, cookies) {
  const head = {
    Location: location,
    "Cache-Control": "no-store",
    "Content-Length": 0,
  };
  if (cookies?.length) head["Set-Cookie"] = cookies;
  res.writeHead(303, head);
  res.end();
}

const styles = `
<style>
  * { box-sizing: border-box; }
  html { direction: rtl; }
  body {
    margin: 0;
    min-height: 100vh;
    color: #101828;
    background: #f2f4f7;
    font-family: "Segoe UI", Tahoma, sans-serif;
    font-size: 16px;
    line-height: 1.6;
    text-align: right;
  }
  .login-card, .app-shell { animation: enter 0.4s ease; }
  @keyframes enter { from { opacity: 0; } to { opacity: 1; } }
  body.login-page {
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    background: #e8edf3;
  }
  .site-name {
    margin: 0;
    padding: 16px 24px 0;
    background: #fff;
    font-size: 22px;
    font-weight: 800;
    color: #175cd3;
  }
  body.login-page .site-name {
    padding: 0 0 12px;
    background: transparent;
    text-align: center;
  }
  .login-card {
    width: min(400px, 100%);
    background: #fff;
    border: 1px solid #e4e7ec;
    border-radius: 16px;
    padding: 32px 28px 28px;
    box-shadow: 0 16px 40px rgba(16, 24, 40, 0.08);
  }
  .brand-title { margin: 0; font-size: 15px; font-weight: 700; color: #175cd3; }
  .brand-en {
    margin: 2px 0 0;
    direction: ltr;
    unicode-bidi: isolate;
    text-align: right;
    font-size: 13px;
    color: #667085;
  }
  .login-card h1 { margin: 20px 0 18px; font-size: 28px; line-height: 1.3; font-weight: 700; }
  .mast { background: #fff; border-bottom: 1px solid #e4e7ec; }
  .topbar {
    display: flex;
    direction: rtl;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    min-height: 64px;
    padding: 8px 24px 12px;
  }
  .brand { min-width: 0; }
  .nav { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  .nav a { text-decoration: none; }
  .content {
    width: min(880px, calc(100% - 32px));
    margin: 24px auto 40px;
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .card {
    background: #fff;
    border: 1px solid #e4e7ec;
    border-radius: 12px;
    padding: 20px;
    box-shadow: 0 1px 2px rgba(16, 24, 40, 0.04);
  }
  .banner-card { padding: 8px; }
  .banner {
    display: block;
    width: 100%;
    height: 72px;
    object-fit: cover;
    border-radius: 8px;
  }
  h1 { margin: 0 0 16px; font-size: 20px; font-weight: 700; }
  .field { display: flex; flex-direction: column; align-items: stretch; gap: 6px; margin: 0 0 16px; }
  label { display: block; margin: 0; font-size: 14px; font-weight: 600; color: #344054; }
  input[type="text"], input[type="password"] {
    display: block;
    width: 100%;
    height: 44px;
    margin: 0;
    padding: 0 12px;
    font: inherit;
    color: #101828;
    background: #fff;
    border: 1px solid #d0d5dd;
    border-radius: 8px;
  }
  input:focus { outline: 2px solid #b2ddff; border-color: #84caff; }
  input.invalid { border-color: #f04438; background: #fffafa; }
  .checks { display: flex; flex-direction: column; gap: 8px; margin: 0 0 16px; }
  .check { display: flex; align-items: center; gap: 8px; font-weight: 600; color: #344054; }
  .check input { width: 18px; height: 18px; }
  .btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    height: 40px;
    padding: 0 16px;
    border-radius: 8px;
    border: 1px solid transparent;
    font: inherit;
    font-weight: 600;
    line-height: 1;
    cursor: pointer;
    white-space: nowrap;
    text-decoration: none;
  }
  .btn-primary { background: #175cd3; color: #fff; }
  .btn-primary:hover { background: #1849a9; }
  .btn-block { width: 100%; height: 44px; }
  .btn-ghost { background: #fff; color: #344054; border-color: #d0d5dd; }
  .btn-quiet { background: #fff; color: #175cd3; border-color: #b2ddff; }
  .btn-danger { background: #fff; color: #b42318; border-color: #fecdca; }
  .error, .ok {
    margin: 0 0 12px;
    padding: 8px 10px;
    border-radius: 8px;
    font-weight: 600;
  }
  .error { color: #b42318; background: #fef3f2; border: 1px solid #fecdca; }
  .ok { color: #067647; background: #ecfdf3; border: 1px solid #abefc6; }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 12px 10px; text-align: right; vertical-align: middle; border-bottom: 1px solid #eaecf0; }
  th { font-size: 13px; font-weight: 700; color: #667085; background: #f9fafb; }
  td.actions { white-space: nowrap; }
  td.actions form { display: inline-block; margin-inline-start: 8px; }
  td.device { max-width: 280px; word-break: break-word; color: #475467; font-size: 14px; }
  .user-block { padding-top: 8px; margin-top: 8px; border-top: 1px solid #eaecf0; }
  @media (prefers-reduced-motion: reduce) {
    .login-card, .app-shell { animation: none; }
  }
</style>`;

function hidden(csrf) {
  return `<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">`;
}

function messageBlock(kind, text) {
  if (!text) return "";
  return `<p class="${kind}">${escapeHtml(text)}</p>`;
}

function documentPage(title, bodyClass, inner) {
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(title)}</title>
  ${styles}
</head>
<body class="${bodyClass}">
  ${inner}
</body>
</html>`;
}

function brand() {
  return `<div class="brand">
    <p class="brand-title">الموقع شغال</p>
    <p class="brand-en">The site is online.</p>
  </div>`;
}

function nav(user, csrf) {
  const links = [
    can(user, "entry") ? `<a class="btn btn-ghost" href="/entry">إدخال البيانات</a>` : "",
    can(user, "records") ? `<a class="btn btn-ghost" href="/records">السجلات</a>` : "",
    can(user, "users") ? `<a class="btn btn-ghost" href="/users">المستخدمون</a>` : "",
    can(user, "permissions") ? `<a class="btn btn-ghost" href="/permissions">الصلاحيات</a>` : "",
    can(user, "activity") ? `<a class="btn btn-ghost" href="/activity">سجل النشاط</a>` : "",
  ].join("");
  return `<div class="nav">
    ${links}
    <form method="post" action="/logout">
      ${hidden(csrf)}
      <button class="btn btn-ghost" type="submit">تسجيل الخروج</button>
    </form>
  </div>`;
}

function appPage(title, user, csrf, main) {
  return documentPage(title, "app-page", `
  <div class="app-shell">
    <header class="mast">
      <p class="site-name">Hassan Awwad</p>
      <div class="topbar">
        ${brand()}
        ${nav(user, csrf)}
      </div>
    </header>
    <main class="content">
      <section class="card banner-card">
        <img class="banner" src="/picture.png" alt="">
      </section>
      ${main}
    </main>
  </div>`);
}

function dataRows(notes, actions) {
  if (notes.length === 0) {
    const columns = actions ? 3 : 2;
    return `<tr><td colspan="${columns}">لا توجد بيانات بعد</td></tr>`;
  }
  return notes.map((item) => `<tr>
    <td>${escapeHtml(item.name)}</td>
    <td>${escapeHtml(item.note)}</td>
    ${actions ? `<td class="actions">${actions(item)}</td>` : ""}
  </tr>`).join("");
}

function dataTable(notes, actions) {
  return `<div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>الاسم</th>
          <th>الملاحظة</th>
          ${actions ? "<th>إجراءات</th>" : ""}
        </tr>
      </thead>
      <tbody>${dataRows(notes, actions)}</tbody>
    </table>
  </div>`;
}

function entryForm(csrf, next, name, note, nameError, id = "") {
  return `<form method="post" action="/save" accept-charset="utf-8">
    ${hidden(csrf)}
    <input type="hidden" name="next" value="${escapeHtml(next)}">
    <input type="hidden" name="id" value="${escapeHtml(id)}">
    <div class="field">
      <label for="name">الاسم</label>
      <input id="name" name="name" type="text" maxlength="120" value="${escapeHtml(name)}">
      ${nameError ? `<p class="error">${escapeHtml(nameError)}</p>` : ""}
    </div>
    <div class="field">
      <label for="note">الملاحظة</label>
      <input id="note" name="note" type="text" maxlength="500" value="${escapeHtml(note)}">
    </div>
    <button class="btn btn-primary" type="submit">حفظ</button>
  </form>`;
}

function publicPage(csrf, notes, name, note, nameError, saved, warn) {
  return documentPage("البيانات", "app-page", `
  <div class="app-shell">
    <header class="mast">
      <p class="site-name">Hassan Awwad</p>
      <div class="topbar">
        ${brand()}
        <a class="btn btn-primary" href="/login">دخول</a>
      </div>
    </header>
    <main class="content">
      <section class="card banner-card">
        <img class="banner" src="/picture.png" alt="">
      </section>
      <section class="card">
        <h1>إدخال البيانات</h1>
        ${messageBlock("ok", saved ? "تم الحفظ" : "")}
        ${messageBlock("error", warn)}
        ${entryForm(csrf, "/", name, note, nameError)}
      </section>
      <section class="card">
        <h1>عرض البيانات</h1>
        ${dataTable(notes, null)}
      </section>
    </main>
  </div>`);
}

function loginPage(csrf, wrongPassword, username) {
  return documentPage("تسجيل الدخول", "login-page", `
  <p class="site-name">Hassan Awwad</p>
  <main class="login-card">
    <p class="brand-title">الموقع شغال</p>
    <p class="brand-en">The site is online.</p>
    <h1>تسجيل الدخول</h1>
    <form method="post" action="/login" accept-charset="utf-8">
      ${hidden(csrf)}
      <div class="field">
        <label for="username">اسم المستخدم</label>
        <input id="username" name="username" type="text" maxlength="32" autocomplete="username" value="${escapeHtml(username)}">
      </div>
      <div class="field">
        <label for="password">كلمة المرور</label>
        <input id="password" class="${wrongPassword ? "invalid" : ""}" name="password" type="password" maxlength="64" autocomplete="current-password">
        ${wrongPassword ? `<p class="error">كلمة المرور غير صحيحة</p>` : ""}
      </div>
      <button class="btn btn-primary btn-block" type="submit">دخول</button>
    </form>
    <p><a href="/">العودة إلى البيانات</a></p>
  </main>`);
}

function entryPage(user, csrf, name, note, nameError, saved, warn) {
  return appPage("إدخال البيانات", user, csrf, `
    <section class="card">
      <h1>إدخال البيانات</h1>
      ${messageBlock("ok", saved ? "تم الحفظ" : "")}
      ${messageBlock("error", warn)}
      ${entryForm(csrf, "/entry", name, note, nameError)}
    </section>`);
}

function recordsPage(user, csrf, notes, edit, nameError) {
  const actions = (item) => `<form method="get" action="/records">
      <input type="hidden" name="edit" value="${escapeHtml(item.id)}">
      <button class="btn btn-quiet" type="submit">تعديل</button>
    </form>
    <form method="post" action="/delete">
      ${hidden(csrf)}
      <input type="hidden" name="id" value="${escapeHtml(item.id)}">
      <button class="btn btn-danger" type="submit">حذف</button>
    </form>`;
  const editor = edit ? `<section class="card">
      <h1>تعديل</h1>
      ${entryForm(csrf, "/records", edit.name, edit.note, nameError, edit.id)}
    </section>` : "";
  return appPage("السجلات", user, csrf, `
    ${editor}
    <section class="card">
      <h1>السجلات</h1>
      ${nameError && !edit ? messageBlock("error", nameError) : ""}
      ${dataTable(notes, actions)}
    </section>`);
}

function usersPage(user, csrf, errorText) {
  return appPage("المستخدمون", user, csrf, `
    <section class="card">
      <h1>إنشاء مستخدم</h1>
      <p>المستخدم الجديد يبدأ بإدخال البيانات فقط.</p>
      ${messageBlock("error", errorText)}
      <form method="post" action="/users" accept-charset="utf-8">
        ${hidden(csrf)}
        <div class="field">
          <label for="username">اسم المستخدم</label>
          <input id="username" name="username" type="text" maxlength="32" autocomplete="off">
        </div>
        <div class="field">
          <label for="password">كلمة المرور</label>
          <input id="password" name="password" type="text" maxlength="64" autocomplete="off">
        </div>
        <button class="btn btn-primary" type="submit">إنشاء</button>
      </form>
    </section>`);
}

function permissionChecks(user) {
  const boxes = [
    ["entry", "إدخال البيانات"],
    ["records", "السجلات"],
    ["users", "إنشاء المستخدمين"],
    ["permissions", "الصلاحيات"],
    ["activity", "سجل النشاط"],
  ];
  return `<div class="checks">
    ${boxes.map(([key, label]) => `<label class="check">
      <input type="checkbox" name="${key}" ${user[key] ? "checked" : ""}>
      <span>${label}</span>
    </label>`).join("")}
  </div>`;
}

function permissionsPage(actor, csrf, users) {
  const blocks = users.length === 0
    ? `<p>لا يوجد مستخدمون بعد.</p>`
    : users.map((user) => `<div class="user-block">
      <h1>${escapeHtml(user.username)}</h1>
      <form method="post" action="/permissions" accept-charset="utf-8">
        ${hidden(csrf)}
        <input type="hidden" name="username" value="${escapeHtml(user.username)}">
        ${permissionChecks(user)}
        <button class="btn btn-primary" type="submit">حفظ الصلاحيات</button>
      </form>
    </div>`).join("");
  return appPage("الصلاحيات", actor, csrf, `
    <section class="card">
      <h1>الصلاحيات</h1>
      <p>حساب developer يملك كل الصفحات. غيّر صلاحيات المستخدمين الآخرين من هنا.</p>
      ${blocks}
    </section>`);
}

function activityPage(user, csrf, activity) {
  const rows = activity.length === 0
    ? `<tr><td colspan="4">لا يوجد نشاط بعد</td></tr>`
    : activity.map((item) => `<tr>
      <td>${escapeHtml(formatWhen(item.at))}</td>
      <td>${escapeHtml(item.person)}</td>
      <td class="device">${escapeHtml(item.device)}</td>
      <td>${escapeHtml(item.action)}</td>
    </tr>`).join("");
  return appPage("سجل النشاط", user, csrf, `
    <section class="card">
      <h1>سجل النشاط</h1>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>الوقت</th>
              <th>الشخص</th>
              <th>الجهاز</th>
              <th>الإجراء</th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
    </section>`);
}

function deniedPage(user, csrf, title) {
  return appPage(title, user, csrf, `
    <section class="card">
      <h1>${escapeHtml(title)}</h1>
      <p class="error">لا صلاحية لهذه الصفحة.</p>
    </section>`);
}

function troublePage() {
  return documentPage("تعذر الفتح", "login-page", `
    <p class="site-name">Hassan Awwad</p>
    <main class="login-card">
      <h1>تعذر فتح الصفحة</h1>
      <p>حاول مرة أخرى.</p>
      <a class="btn btn-primary" href="/">البيانات</a>
    </main>`);
}

function html(res, status, body, req, csrf, extraCookies = []) {
  const cookies = [cookieValue("otc", csrf, req, SESSION_MS / 1000), ...extraCookies];
  send(res, status, body, { type: "text/html; charset=utf-8" }, cookies);
}

function ensureCsrf(cookies) {
  return cookies.otc && /^[A-Za-z0-9_-]{20,}$/.test(cookies.otc) ? cookies.otc : newCsrf();
}

async function loadContext(username) {
  const state = await readState();
  return { state, user: username ? accountFrom(state, username) : null };
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname;
    const cookies = parseCookies(req.headers.cookie);
    const method = req.method ?? "GET";
    const username = readSession(cookies.ots);

    if (method === "GET" && pathname === "/health") {
      send(res, 200, "ok", { type: "text/plain; charset=utf-8", cache: "no-store" });
      return;
    }

    if (method === "GET" && pathname === "/picture.png") {
      const file = await fs.readFile(picturePath);
      send(res, 200, file, { type: "image/png", cache: "public, max-age=3600" });
      return;
    }

    if (method === "GET" && (pathname === "/" || pathname === "/save")) {
      const csrf = ensureCsrf(cookies);
      let state = emptyState();
      let warn = "";
      try {
        state = await readState();
      } catch (error) {
        console.error(error);
        warn = "تعذر قراءة البيانات المحفوظة";
      }
      const extra = [];
      if (!cookies.oto && !warn) {
        try {
          await record(username || "زائر", deviceOf(req), "فتح التطبيق");
          extra.push(cookieValue("oto", "1", req));
        } catch (error) {
          console.error(error);
        }
      }
      const saved = url.searchParams.get("saved") === "1";
      html(res, 200, publicPage(csrf, state.notes, "", "", "", saved, warn), req, csrf, extra);
      return;
    }

    if (method === "GET" && pathname === "/login") {
      if (username) {
        redirect(res, "/records");
        return;
      }
      const csrf = ensureCsrf(cookies);
      html(res, 200, loginPage(csrf, false, ""), req, csrf);
      return;
    }

    if (method === "POST" && pathname === "/login") {
      const form = new URLSearchParams(await readBody(req));
      const csrf = ensureCsrf(cookies);
      if (!csrfMatches(cookies, form)) {
        const fresh = newCsrf();
        html(res, 200, loginPage(fresh, false, ""), req, fresh);
        return;
      }
      const name = clip(form.get("username"), 32);
      const password = String(form.get("password") ?? "");
      let account = null;
      if (same(name, DEVELOPER) && same(password, DEVELOPER_PASSWORD)) {
        account = developerAccount();
      } else {
        try {
          const state = await readState();
          const user = state.users.find((item) => item.username === name);
          if (user && passwordMatches(password, user.passwordHash)) account = user;
        } catch (error) {
          console.error(error);
        }
      }
      if (!account) {
        const fresh = newCsrf();
        html(res, 200, loginPage(fresh, true, name), req, fresh);
        return;
      }
      try {
        await record(account.username, deviceOf(req), "تسجيل الدخول");
      } catch (error) {
        console.error(error);
      }
      const next = can(account, "records") ? "/records" : "/entry";
      redirect(res, next, [cookieValue("ots", signSession(account.username), req, SESSION_MS / 1000)]);
      return;
    }

    if (method === "POST" && pathname === "/logout") {
      redirect(res, "/", [clearCookie("ots", req)]);
      return;
    }

    if (method === "POST" && pathname === "/save") {
      const form = new URLSearchParams(await readBody(req));
      const csrf = ensureCsrf(cookies);
      const next = form.get("next")?.toString() === "/entry" || form.get("next")?.toString() === "/records"
        ? form.get("next").toString()
        : "/";
      const id = form.get("id")?.toString() ?? "";
      const name = clip(form.get("name"), 120);
      const note = clip(form.get("note"), 500);
      const showFailure = async (status, message) => {
        let notes = [];
        let user = null;
        try {
          const context = await loadContext(username);
          notes = context.state.notes;
          user = context.user;
        } catch (error) {
          console.error(error);
        }
        if (next === "/" || !user) {
          html(res, status, publicPage(csrf, notes, name, note, message, false, ""), req, csrf);
          return;
        }
        if (next === "/records" && can(user, "records")) {
          const edit = validId(id) ? { id, name, note } : null;
          html(res, status, recordsPage(user, csrf, notes, edit, message), req, csrf);
          return;
        }
        html(res, status, entryPage(user, csrf, name, note, message, false, ""), req, csrf);
      };
      if (!csrfMatches(cookies, form)) {
        await showFailure(200, "أعِد المحاولة");
        return;
      }
      if (name.length === 0) {
        await showFailure(200, "أدخل الاسم");
        return;
      }
      let editing = false;
      try {
        await locked(async () => {
          const state = await readState();
          const user = username ? accountFrom(state, username) : null;
          const existing = validId(id) ? state.notes.find((item) => item.id === id) : undefined;
          if (existing) {
            if (!can(user, "records")) {
              const error = new Error("forbidden");
              error.status = 403;
              throw error;
            }
            existing.name = name;
            existing.note = note;
            editing = true;
            addActivity(state, user.username, deviceOf(req), `تعديل: ${name}`);
          } else {
            state.notes.push({ id: crypto.randomBytes(16).toString("hex"), name, note });
            addActivity(state, user?.username || name, deviceOf(req), `حفظ: ${name}`);
          }
          await writeState(state);
        });
      } catch (error) {
        console.error(error);
        await showFailure(200, error?.status === 403 ? "لا صلاحية لهذه الصفحة." : "تعذر الحفظ");
        return;
      }
      const dest = editing ? "/records" : `${next}?saved=1`;
      redirect(res, dest);
      return;
    }

    if (!username) {
      redirect(res, "/login");
      return;
    }

    let context;
    try {
      context = await loadContext(username);
    } catch (error) {
      console.error(error);
      html(res, 200, troublePage(), req, ensureCsrf(cookies));
      return;
    }
    const { state, user } = context;
    if (!user) {
      redirect(res, "/login", [clearCookie("ots", req)]);
      return;
    }
    const csrf = ensureCsrf(cookies);

    if (method === "GET" && pathname === "/entry") {
      if (!can(user, "entry")) {
        html(res, 200, deniedPage(user, csrf, "إدخال البيانات"), req, csrf);
        return;
      }
      const saved = url.searchParams.get("saved") === "1";
      html(res, 200, entryPage(user, csrf, "", "", "", saved, ""), req, csrf);
      return;
    }

    if (method === "GET" && pathname === "/records") {
      if (!can(user, "records")) {
        html(res, 200, deniedPage(user, csrf, "السجلات"), req, csrf);
        return;
      }
      const editId = url.searchParams.get("edit") ?? "";
      const edit = validId(editId) ? state.notes.find((item) => item.id === editId) : undefined;
      html(res, 200, recordsPage(user, csrf, state.notes, edit, ""), req, csrf);
      return;
    }

    if (method === "POST" && pathname === "/delete") {
      const form = new URLSearchParams(await readBody(req));
      if (!csrfMatches(cookies, form) || !can(user, "records")) {
        html(res, 200, deniedPage(user, csrf, "السجلات"), req, csrf);
        return;
      }
      const id = form.get("id")?.toString() ?? "";
      try {
        await locked(async () => {
          const fresh = await readState();
          const item = fresh.notes.find((note) => note.id === id);
          fresh.notes = fresh.notes.filter((note) => note.id !== id);
          if (item) addActivity(fresh, user.username, deviceOf(req), `حذف: ${item.name}`);
          await writeState(fresh);
        });
      } catch (error) {
        console.error(error);
        html(res, 200, recordsPage(user, csrf, state.notes, null, "تعذر الحذف"), req, csrf);
        return;
      }
      redirect(res, "/records");
      return;
    }

    if (pathname === "/users") {
      if (!can(user, "users")) {
        html(res, 200, deniedPage(user, csrf, "المستخدمون"), req, csrf);
        return;
      }
      if (method === "GET") {
        html(res, 200, usersPage(user, csrf, ""), req, csrf);
        return;
      }
      if (method === "POST") {
        const form = new URLSearchParams(await readBody(req));
        if (!csrfMatches(cookies, form)) {
          html(res, 200, usersPage(user, csrf, "أعِد المحاولة"), req, csrf);
          return;
        }
        const newName = clip(form.get("username"), 32);
        const newPassword = String(form.get("password") ?? "");
        if (!validUsername(newName)) {
          html(res, 200, usersPage(user, csrf, "اسم المستخدم غير مناسب"), req, csrf);
          return;
        }
        if (newPassword.length < 4) {
          html(res, 200, usersPage(user, csrf, "أدخل كلمة مرور من 4 أحرف على الأقل"), req, csrf);
          return;
        }
        try {
          await locked(async () => {
            const fresh = await readState();
            if (fresh.users.some((item) => item.username === newName)) {
              const error = new Error("duplicate");
              error.code = "duplicate";
              throw error;
            }
            fresh.users.push({
              username: newName,
              passwordHash: hashPassword(newPassword),
              entry: true,
              records: false,
              users: false,
              permissions: false,
              activity: false,
            });
            addActivity(fresh, user.username, deviceOf(req), `إنشاء مستخدم: ${newName}`);
            await writeState(fresh);
          });
        } catch (error) {
          console.error(error);
          const message = error?.code === "duplicate" ? "اسم المستخدم موجود" : "تعذر إنشاء المستخدم";
          html(res, 200, usersPage(user, csrf, message), req, csrf);
          return;
        }
        redirect(res, "/users");
        return;
      }
    }

    if (pathname === "/permissions") {
      if (!can(user, "permissions")) {
        html(res, 200, deniedPage(user, csrf, "الصلاحيات"), req, csrf);
        return;
      }
      if (method === "GET") {
        html(res, 200, permissionsPage(user, csrf, state.users), req, csrf);
        return;
      }
      if (method === "POST") {
        const form = new URLSearchParams(await readBody(req));
        if (!csrfMatches(cookies, form)) {
          html(res, 200, permissionsPage(user, csrf, state.users), req, csrf);
          return;
        }
        const targetName = clip(form.get("username"), 32);
        try {
          await locked(async () => {
            const fresh = await readState();
            const target = fresh.users.find((item) => item.username === targetName);
            if (!target) return;
            for (const key of permissionKeys) target[key] = form.get(key) != null;
            if (!target.entry && !target.records && !target.users && !target.permissions && !target.activity) {
              target.entry = true;
            }
            addActivity(fresh, user.username, deviceOf(req), `تغيير صلاحية: ${target.username}`);
            await writeState(fresh);
          });
        } catch (error) {
          console.error(error);
          html(res, 200, troublePage(), req, csrf);
          return;
        }
        redirect(res, "/permissions");
        return;
      }
    }

    if (method === "GET" && pathname === "/activity") {
      if (!can(user, "activity")) {
        html(res, 200, deniedPage(user, csrf, "سجل النشاط"), req, csrf);
        return;
      }
      html(res, 200, activityPage(user, csrf, state.activity), req, csrf);
      return;
    }

    html(res, 200, troublePage(), req, csrf);
  } catch (error) {
    const status = error && error.status === 413 ? 413 : 500;
    if (status === 500) console.error(error);
    if (status === 413) {
      send(res, 413, "too large", { type: "text/plain; charset=utf-8" });
      return;
    }
    send(res, 200, troublePage(), { type: "text/html; charset=utf-8" });
  }
});

server.listen(port, "0.0.0.0", () => {
  console.log(`online-notes listening on http://127.0.0.1:${port}`);
});
