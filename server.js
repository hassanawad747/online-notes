import crypto from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

// Public demo account. This is the login the site is meant to use.
const USERNAME = "developer";
const PASSWORD = "developer";
const SESSION_MS = 8 * 60 * 60 * 1000;
const MAX_BODY = 32_000;

const root = path.dirname(fileURLToPath(import.meta.url));
const picturePath = path.resolve(root, "picture.png");
const dataDir = process.env.DATA_DIR
  ? path.resolve(process.env.DATA_DIR)
  : path.resolve(root, "data");
const recordsPath = path.join(dataDir, "records.json");
const signingKey = crypto.createHash("sha256").update("online-notes-demo-login").digest();

const portText = process.env.PORT;
const parsedPort = Number(portText);
const port = Number.isInteger(parsedPort) && parsedPort > 0 && parsedPort < 65536
  ? parsedPort
  : 4173;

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

function cookieValue(name, value, req) {
  const secure = requestIsSecure(req) ? "; Secure" : "";
  return `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_MS / 1000}${secure}`;
}

function clearCookie(name, req) {
  const secure = requestIsSecure(req) ? "; Secure" : "";
  return `${name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`;
}

function requestIsSecure(req) {
  if (req.socket?.encrypted) return true;
  const forwarded = req.headers["x-forwarded-proto"];
  const proto = Array.isArray(forwarded) ? forwarded[0] : forwarded;
  return typeof proto === "string" && proto.split(",")[0].trim().toLowerCase() === "https";
}

function signSession() {
  const exp = String(Date.now() + SESSION_MS);
  const sig = crypto.createHmac("sha256", signingKey).update(exp).digest("base64url");
  return `${exp}.${sig}`;
}

function sessionValid(token) {
  if (!token || !token.includes(".")) return false;
  const [exp, sig] = token.split(".");
  const expected = crypto.createHmac("sha256", signingKey).update(exp).digest("base64url");
  const stamp = Number(exp);
  return same(sig, expected) && Number.isFinite(stamp) && stamp > Date.now();
}

function newCsrf() {
  return crypto.randomBytes(24).toString("base64url");
}

function csrfMatches(cookies, form) {
  const expected = cookies.otc;
  const given = form?.get("csrf")?.toString() ?? "";
  return Boolean(expected) && same(expected, given);
}

let queue = Promise.resolve();
function locked(work) {
  const run = queue.then(work, work);
  queue = run.then(() => {}, () => {});
  return run;
}

async function readItems() {
  try {
    const text = await fs.readFile(recordsPath, "utf8");
    const parsed = JSON.parse(text);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item) => item && typeof item.id === "string" && typeof item.name === "string" && typeof item.note === "string")
      .map((item) => ({ id: item.id, name: item.name, note: item.note }));
  } catch (error) {
    if (error && (error.code === "ENOENT" || error instanceof SyntaxError)) return [];
    throw error;
  }
}

async function writeItems(items) {
  await fs.mkdir(dataDir, { recursive: true });
  const temp = `${recordsPath}.${process.pid}.tmp`;
  await fs.writeFile(temp, JSON.stringify(items, null, 2), "utf8");
  try {
    await fs.rename(temp, recordsPath);
  } catch (error) {
    if (error && (error.code === "EEXIST" || error.code === "EPERM")) {
      await fs.rm(recordsPath, { force: true });
      await fs.rename(temp, recordsPath);
      return;
    }
    throw error;
  }
}

function validId(id) {
  return /^[a-f0-9]{32}$/.test(id);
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
    align-items: center;
    justify-content: center;
    padding: 24px 16px;
    background: #e8edf3;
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
  .topbar {
    display: flex;
    direction: rtl;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    min-height: 64px;
    padding: 12px 24px;
    background: #fff;
    border-bottom: 1px solid #e4e7ec;
  }
  .brand { min-width: 0; }
  .topbar .brand-title { font-size: 18px; color: #101828; }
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
  }
  .btn-primary { background: #175cd3; color: #fff; }
  .btn-primary:hover { background: #1849a9; }
  .btn-block { width: 100%; height: 44px; }
  .btn-ghost { background: #fff; color: #344054; border-color: #d0d5dd; }
  .btn-quiet { background: #fff; color: #175cd3; border-color: #b2ddff; }
  .btn-danger { background: #fff; color: #b42318; border-color: #fecdca; }
  .error {
    margin: 0;
    padding: 8px 10px;
    color: #b42318;
    background: #fef3f2;
    border: 1px solid #fecdca;
    border-radius: 8px;
    font-weight: 600;
  }
  .table-wrap { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; }
  th, td { padding: 12px 10px; text-align: right; vertical-align: middle; border-bottom: 1px solid #eaecf0; }
  th { font-size: 13px; font-weight: 700; color: #667085; background: #f9fafb; }
  td.actions { white-space: nowrap; }
  td.actions form { display: inline-block; margin-inline-start: 8px; }
  @media (prefers-reduced-motion: reduce) {
    .login-card, .app-shell { animation: none; }
  }
</style>`;

function hidden(csrf) {
  return `<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">`;
}

function loginPage(csrf, wrongPassword, username) {
  const error = wrongPassword
    ? `<p class="error" role="alert">كلمة المرور غير صحيحة</p>`
    : "";
  const passwordClass = wrongPassword ? "invalid" : "";
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>تسجيل الدخول</title>
  ${styles}
</head>
<body class="login-page">
  <main class="login-card">
    <p class="brand-title">الموقع شغال</p>
    <p class="brand-en">The site is online.</p>
    <h1>تسجيل الدخول</h1>
    <form method="post" action="/login" accept-charset="utf-8">
      ${hidden(csrf)}
      <div class="field">
        <label for="username">اسم المستخدم</label>
        <input id="username" name="username" type="text" maxlength="64" autocomplete="username" value="${escapeHtml(username)}">
      </div>
      <div class="field">
        <label for="password">كلمة المرور</label>
        <input id="password" class="${passwordClass}" name="password" type="password" maxlength="64" autocomplete="current-password">
        ${error}
      </div>
      <button class="btn btn-primary btn-block" type="submit">دخول</button>
    </form>
  </main>
</body>
</html>`;
}

function recordsPage(csrf, items, name, note, editId, nameError) {
  const rows = items.length === 0
    ? `<tr><td colspan="3">لا توجد صفوف بعد</td></tr>`
    : items.map((item) => `<tr>
      <td>${escapeHtml(item.name)}</td>
      <td>${escapeHtml(item.note)}</td>
      <td class="actions">
        <form method="get" action="/">
          <input type="hidden" name="edit" value="${escapeHtml(item.id)}">
          <button class="btn btn-quiet" type="submit">تعديل</button>
        </form>
        <form method="post" action="/delete">
          ${hidden(csrf)}
          <input type="hidden" name="id" value="${escapeHtml(item.id)}">
          <button class="btn btn-danger" type="submit">حذف</button>
        </form>
      </td>
    </tr>`).join("");
  const nameErrorHtml = nameError ? `<p class="error">${escapeHtml(nameError)}</p>` : "";
  return `<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>السجلات</title>
  ${styles}
</head>
<body class="app-page">
  <div class="app-shell">
    <header class="topbar">
      <div class="brand">
        <p class="brand-title">الموقع شغال</p>
        <p class="brand-en">The site is online.</p>
      </div>
      <form method="post" action="/logout" accept-charset="utf-8">
        ${hidden(csrf)}
        <button class="btn btn-ghost" type="submit">تسجيل الخروج</button>
      </form>
    </header>
    <main class="content">
      <section class="card banner-card">
        <img class="banner" src="/picture.png" alt="">
      </section>
      <section class="card">
        <h1>السجلات</h1>
        <form method="post" action="/save" accept-charset="utf-8">
          ${hidden(csrf)}
          <input type="hidden" name="id" value="${escapeHtml(editId)}">
          <div class="field">
            <label for="name">الاسم</label>
            <input id="name" name="name" type="text" maxlength="120" value="${escapeHtml(name)}">
            ${nameErrorHtml}
          </div>
          <div class="field">
            <label for="note">الملاحظة</label>
            <input id="note" name="note" type="text" maxlength="500" value="${escapeHtml(note)}">
          </div>
          <button class="btn btn-primary" type="submit">حفظ</button>
        </form>
      </section>
      <section class="card">
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>الاسم</th>
                <th>الملاحظة</th>
                <th>إجراءات</th>
              </tr>
            </thead>
            <tbody>
              ${rows}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  </div>
</body>
</html>`;
}

function html(res, status, body, req, csrf, extraCookies = []) {
  const cookies = [cookieValue("otc", csrf, req), ...extraCookies];
  send(res, status, body, { type: "text/html; charset=utf-8" }, cookies);
}

function ensureCsrf(cookies) {
  return cookies.otc && /^[A-Za-z0-9_-]{20,}$/.test(cookies.otc) ? cookies.otc : newCsrf();
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = url.pathname;
    const cookies = parseCookies(req.headers.cookie);
    const authed = sessionValid(cookies.ots);
    const method = req.method ?? "GET";

    if (method === "GET" && pathname === "/health") {
      send(res, 200, "ok", { type: "text/plain; charset=utf-8", cache: "no-store" });
      return;
    }

    if (method === "GET" && pathname === "/picture.png") {
      if (!authed) {
        redirect(res, "/");
        return;
      }
      const resolved = path.resolve(picturePath);
      if (resolved !== picturePath) {
        send(res, 404, "not found", { type: "text/plain; charset=utf-8" });
        return;
      }
      const file = await fs.readFile(picturePath);
      send(res, 200, file, { type: "image/png", cache: "public, max-age=3600" });
      return;
    }

    if (method === "GET" && pathname === "/login") {
      if (authed) {
        redirect(res, "/");
        return;
      }
      const csrf = ensureCsrf(cookies);
      html(res, 200, loginPage(csrf, false, ""), req, csrf);
      return;
    }

    if (method === "POST" && pathname === "/login") {
      const form = new URLSearchParams(await readBody(req));
      if (!csrfMatches(cookies, form)) {
        const csrf = newCsrf();
        html(res, 403, loginPage(csrf, false, ""), req, csrf);
        return;
      }
      const username = clip(form.get("username"), 64);
      const password = String(form.get("password") ?? "");
      if (!same(username, USERNAME) || !same(password, PASSWORD)) {
        const csrf = newCsrf();
        html(res, 200, loginPage(csrf, true, username), req, csrf);
        return;
      }
      const csrf = newCsrf();
      redirect(res, "/", [cookieValue("ots", signSession(), req), cookieValue("otc", csrf, req)]);
      return;
    }

    if (method === "GET" && pathname === "/") {
      const csrf = ensureCsrf(cookies);
      if (!authed) {
        html(res, 200, loginPage(csrf, false, ""), req, csrf);
        return;
      }
      const items = await locked(() => readItems());
      const editId = url.searchParams.get("edit") ?? "";
      const editing = validId(editId) ? items.find((item) => item.id === editId) : undefined;
      html(res, 200, recordsPage(
        csrf,
        items,
        editing?.name ?? "",
        editing?.note ?? "",
        editing?.id ?? "",
        null,
      ), req, csrf);
      return;
    }

    if ((pathname === "/save" || pathname === "/delete" || pathname === "/logout") && method === "POST") {
      if (!authed) {
        redirect(res, "/");
        return;
      }
      const form = new URLSearchParams(await readBody(req));
      if (!csrfMatches(cookies, form)) {
        send(res, 403, "forbidden", { type: "text/plain; charset=utf-8" });
        return;
      }
      if (pathname === "/logout") {
        redirect(res, "/login", [clearCookie("ots", req)]);
        return;
      }
      if (pathname === "/delete") {
        const id = form.get("id")?.toString() ?? "";
        await locked(async () => {
          const items = await readItems();
          await writeItems(items.filter((item) => item.id !== id));
        });
        redirect(res, "/");
        return;
      }
      const id = form.get("id")?.toString() ?? "";
      const name = clip(form.get("name"), 120);
      const note = clip(form.get("note"), 500);
      if (name.length === 0) {
        const items = await locked(() => readItems());
        const csrf = ensureCsrf(cookies);
        html(res, 200, recordsPage(csrf, items, name, note, validId(id) ? id : "", "أدخل الاسم"), req, csrf);
        return;
      }
      await locked(async () => {
        const items = await readItems();
        const existing = validId(id) ? items.find((item) => item.id === id) : undefined;
        if (existing) {
          existing.name = name;
          existing.note = note;
        } else {
          items.push({ id: crypto.randomBytes(16).toString("hex"), name, note });
        }
        await writeItems(items);
      });
      redirect(res, "/");
      return;
    }

    send(res, 404, "not found", { type: "text/plain; charset=utf-8" });
  } catch (error) {
    const status = error && error.status === 413 ? 413 : 500;
    if (status === 500) console.error(error);
    send(res, status, status === 413 ? "too large" : "error", { type: "text/plain; charset=utf-8" });
  }
});

server.listen(port, "0.0.0.0", () => {
  console.log(`online-notes listening on http://127.0.0.1:${port}`);
});
