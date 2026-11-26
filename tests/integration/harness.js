// Test harness: starts the real app (index.js) on a random port against a real PostgreSQL database
// and drives it over HTTP. Only Gmail (mail is captured) and the breached-password service (a small
// local list) are replaced.
//
// The database is TEST_DB_NAME, which must end in "_test". Its tables are emptied between test
// groups, and the database named in .env is never touched.
import http from "node:http";
import crypto from "node:crypto";
import sinon from "sinon";
import axios from "axios";
import nodemailer from "nodemailer";

export const outbox = []; // every email the app tried to send
export const BREACHED = new Set(["Password123", "Qwerty123456"]);

let started;
export async function startApp(context) {
  if (started) return started;
  const dbName = process.env.TEST_DB_NAME;
  if (!dbName || !/_test$/.test(dbName)) {
    context.skip(); // not configured: skip (with the reason printed by the caller)
  }
  process.env.DB_NAME = dbName;
  process.env.TRUST_PROXY = "1"; // lets each test client choose its address via X-Forwarded-For
  process.env.APP_BASE_URL = "http://localhost:3000";
  process.env.ENCRYPTION_KEY ||= crypto.randomBytes(32).toString("hex");
  process.env.PEPPER ||= "integration-test-pepper-value";
  process.env.SESSION_SECRET ||= crypto.randomBytes(32).toString("hex");
  delete process.env.NODE_ENV;

  sinon.stub(nodemailer, "createTransport").returns({
    sendMail: async (mail) => { outbox.push(mail); return {}; },
  });
  const realGet = axios.get.bind(axios);
  sinon.stub(axios, "get").callsFake(async (url, ...rest) => {
    const m = /pwnedpasswords\.com\/range\/([0-9A-F]{5})$/.exec(url);
    if (!m) return realGet(url, ...rest);
    const lines = [...BREACHED]
      .map((p) => crypto.createHash("sha1").update(p).digest("hex").toUpperCase())
      .filter((h) => h.startsWith(m[1]))
      .map((h) => `${h.slice(5)}:100`);
    return { data: lines.join("\n") };
  });

  const { default: app } = await import("../../index.js");
  const { db } = await import("../../db/connect.js");
  const server = http.createServer(app);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  started = { app, db, server, base: `http://127.0.0.1:${server.address().port}` };
  return started;
}

export async function resetDatabase(db) {
  await db.query("TRUNCATE users, recipes, comments, otps, otp_logs, security_events RESTART IDENTITY CASCADE");
  try { await db.query('TRUNCATE "session"'); } catch { /* table is created on first use */ }
  outbox.length = 0;
}

let nextIp = 1;
// A browser: keeps cookies, has its own network address and User-Agent.
export class Browser {
  constructor(base, { ip, ua = "Test-Browser/1.0" } = {}) {
    this.base = base;
    this.ip = ip || `10.${(nextIp >> 8) & 255}.${nextIp & 255}.7`;
    nextIp += 1;
    this.ua = ua;
    this.cookies = new Map();
  }
  cookieHeader() { return [...this.cookies].map(([k, v]) => `${k}=${v}`).join("; "); }
  async request(method, path, { form, multipart, headers = {} } = {}) {
    const h = { "User-Agent": this.ua, "X-Forwarded-For": this.ip, ...headers };
    if (this.cookies.size) h.Cookie = this.cookieHeader();
    let body;
    if (form) { body = new URLSearchParams(form).toString(); h["Content-Type"] = "application/x-www-form-urlencoded"; }
    if (multipart) body = multipart;
    const res = await fetch(this.base + path, { method, headers: h, body, redirect: "manual" });
    const setCookies = res.headers.getSetCookie();
    for (const c of setCookies) {
      const [pair] = c.split(";");
      const i = pair.indexOf("=");
      const name = pair.slice(0, i), value = pair.slice(i + 1);
      if (/expires=Thu, 01 Jan 1970/i.test(c) || /max-age=0/i.test(c)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
    const text = await res.text();
    return { status: res.status, headers: res.headers, setCookies, text, location: res.headers.get("location") };
  }
  get(path, opts) { return this.request("GET", path, opts); }
  post(path, form, opts = {}) { return this.request("POST", path, { form, ...opts }); }
  async token(path) {
    const page = await this.get(path);
    const m = /name="_csrf" value="([^"]+)"/.exec(page.text);
    if (!m) throw new Error(`no CSRF token on ${path} (status ${page.status})`);
    return m[1];
  }
  clone(overrides = {}) { // same cookies, possibly another address / User-Agent (a stolen cookie)
    const b = new Browser(this.base, { ip: overrides.ip || this.ip, ua: overrides.ua || this.ua });
    b.cookies = new Map(this.cookies);
    return b;
  }
}

export const lastOtpFor = (email) => {
  const mail = [...outbox].reverse().find((m) => m.to === email && /One-Time/.test(m.subject));
  const m = mail && /<strong>(\d{6})<\/strong>/.exec(mail.html);
  return m ? m[1] : null;
};
export const lastResetLinkFor = (email) => {
  const mail = [...outbox].reverse().find((m) => m.to === email && /Reset/.test(m.subject));
  const m = mail && /href="[^"]*(\/reset-password\/[0-9a-f]+)"/.exec(mail.html);
  return m ? m[1] : null;
};

export const PASSWORD = "CorrectHorse9Battery";
export async function signup(browser, { fname = "Ann", lname = "Bee", email, password = PASSWORD, phone = "" }) {
  const _csrf = await browser.token("/signup");
  return browser.post("/signup", { _csrf, fname, lname, email, password, passwordConf: password, phone });
}
export async function startLogin(browser, email, password = PASSWORD) {
  const _csrf = await browser.token("/login");
  return browser.post("/login", { _csrf, step: "credentials", email, password });
}
export async function finishLogin(browser, email, otp = lastOtpFor(email)) {
  const _csrf = await browser.token("/login").catch(() => null);
  // the page holding the OTP form is the response of step 1; its token is the session token
  const token = _csrf;
  return browser.post("/login", { _csrf: token, step: "otp", email, otp });
}
// Signs up (with a free address) and logs in completely. Returns { browser, email }.
let userCounter = 0;
export async function newUser(base, db, { fname = "Ann", lname = "Bee" } = {}) {
  const email = `user${++userCounter}.${Date.now()}@example.com`;
  const browser = new Browser(base);
  await signup(browser, { fname, lname, email });
  await startLogin(browser, email);
  const done = await finishLogin(browser, email);
  if (done.status !== 302) throw new Error(`login did not complete: ${done.status} ${done.text.slice(0, 200)}`);
  const row = (await db.query("SELECT user_id, slug FROM users ORDER BY user_id DESC LIMIT 1")).rows[0];
  return { browser, email, userId: row.user_id, slug: row.slug };
}

// A real 1x1 PNG, so it passes the file-signature check and the image dimension check.
export const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==",
  "base64",
);
export function recipeForm(token, overrides = {}, { image = PNG, mime = "image/png" } = {}) {
  const f = new FormData();
  f.append("_csrf", token);
  const fields = {
    title: "Test Pie", description: "A pie.", prep_time: "10", cook_time: "20", servings: "4",
    video: "", allow_comments: "on", ...overrides,
  };
  for (const [k, v] of Object.entries(fields)) if (v !== undefined) f.append(k, v);
  f.append("ingredients[]", fields.ingredient || "flour");
  f.append("steps[]", fields.step || "bake");
  if (image) f.append("main_image", new Blob([image], { type: mime }), "x.png");
  return f;
}
