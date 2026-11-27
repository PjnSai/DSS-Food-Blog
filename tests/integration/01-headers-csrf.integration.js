// Integration tests: security headers, cookies and cross-site request forgery.
// The app and database are started once for the whole run in setup.js.
import { expect } from "chai";
import { Browser, newUser, recipeForm } from "./harness.js";
import { count, sessionCount, uploadedFiles, db, base } from "./setup.js";

describe("Security headers and cookies (clickjacking, XSS, session hijacking)", function () {
  it("sends anti-clickjacking, CSP, nosniff, no-store and hides the framework on pages", async function () {
    const r = await new Browser(base).get("/");
    expect(r.headers.get("x-frame-options")).to.equal("DENY");
    const csp = r.headers.get("content-security-policy");
    expect(csp).to.contain("frame-ancestors 'none'").and.to.contain("object-src 'none'");
    const scriptSrc = csp.split(";").find((d) => d.trim().startsWith("script-src"));
    expect(scriptSrc).to.not.contain("unsafe-inline").and.to.not.contain("unsafe-eval");
    expect(scriptSrc, "no blanket CDN allowance").to.not.match(/https:\/\/cdn\.jsdelivr\.net(\s|$)/);
    expect(r.headers.get("x-content-type-options")).to.equal("nosniff");
    expect(r.headers.get("cache-control")).to.equal("no-store");
    expect(r.headers.get("x-powered-by")).to.equal(null);
  });

  it("sends the same protection on static files and on error pages", async function () {
    const css = await new Browser(base).get("/styles/layout.css");
    expect(css.status).to.equal(200);
    expect(css.headers.get("x-content-type-options")).to.equal("nosniff");
    expect(css.headers.get("x-frame-options")).to.equal("DENY");
    const missing = await new Browser(base).get("/no-such-page");
    expect(missing.status).to.equal(404);
    expect(missing.text).to.contain("Page not found");
    expect(missing.headers.get("x-frame-options")).to.equal("DENY");
  });

  it("does not create a session (or cookie) for anonymous browsing", async function () {
    const b = new Browser(base);
    for (const p of ["/", "/browse", "/about"]) expect((await b.get(p)).setCookies, p).to.have.length(0);
    expect(await sessionCount(db)).to.equal(0);
  });

  it("issues the session cookie as HttpOnly, SameSite=Strict, expiring within an hour", async function () {
    const r = await new Browser(base).get("/login");
    const cookie = r.setCookies.find((c) => c.startsWith("foodblog.sid="));
    expect(cookie).to.exist;
    expect(cookie).to.match(/HttpOnly/i).and.to.match(/SameSite=Strict/i);
    expect(cookie, "not Secure on plain-HTTP localhost").to.not.match(/;\s*Secure/i);
    const expires = new Date(/Expires=([^;]+)/i.exec(cookie)[1]).getTime();
    expect(expires - Date.now()).to.be.at.most(3600 * 1000 + 5000);
  });
});

describe("Cross-site request forgery", function () {
  it("refuses a login POST with no token, with a wrong token, and from another origin; logs each", async function () {
    const b = new Browser(base);
    const token = await b.token("/login");
    const attempt = (form, headers) => b.post("/login", { step: "credentials", email: "a@example.com", password: "x", ...form }, { headers });
    expect((await attempt({})).status).to.equal(403);
    expect((await attempt({ _csrf: "x".repeat(43) })).status).to.equal(403);
    expect((await attempt({ _csrf: token }, { Origin: "https://evil.example" })).status).to.equal(403);
    expect((await attempt({ _csrf: token }, { Origin: "null" })).status).to.equal(403);
    expect((await attempt({ _csrf: token }, { Origin: new URL(base).origin })).status, "same-origin is accepted").to.not.equal(403);
    expect(await count(db, "SELECT COUNT(*) AS n FROM security_events WHERE event_type = 'csrf_rejected'")).to.equal(4);
  });

  it("a token from one session is useless in another session", async function () {
    const a = new Browser(base), b = new Browser(base);
    const tokenA = await a.token("/login");
    await b.token("/login");
    expect((await b.post("/login", { _csrf: tokenA, step: "credentials", email: "a@example.com", password: "x" })).status).to.equal(403);
  });

  it("protects every state-changing route, including logout, comments and deletes", async function () {
    const { browser, userId } = await newUser(base, db);
    await db.query("INSERT INTO recipes (user_id,title,description,ingredients,steps,prep_time,cook_time,servings,main_image) VALUES ($1,'T','D','{a}','{b}',1,1,1,'x.png')", [userId]);
    for (const p of ["/logout", "/recipe/1/comments", "/recipe/1/delete", "/recipe/1/comments/1/delete", "/forgot-password", "/signup"]) {
      const r = await browser.post(p, { comment: "hi", email: "a@example.com" });
      expect(r.status, `POST ${p} without a token`).to.equal(403);
    }
    expect(await count(db, "SELECT COUNT(*) AS n FROM recipes"), "recipe survived the forged delete").to.equal(1);
  });

  it("refuses an upload with a bad token and leaves no file behind", async function () {
    const { browser } = await newUser(base, db);
    const before = uploadedFiles().length;
    const r = await browser.request("POST", "/submit-recipe", { multipart: recipeForm("x".repeat(43)) });
    expect(r.status).to.equal(403);
    expect(uploadedFiles().length).to.equal(before);
  });

  it("does not let a trailing slash or different letter case slip past the multipart exemption", async function () {
    const { browser } = await newUser(base, db);
    const token = await browser.token("/submit");
    for (const p of ["/submit-recipe/", "/SUBMIT-RECIPE", "/recipe/1/edit/", "/recipe/01/edit"]) {
      const r = await browser.request("POST", p, { multipart: recipeForm(token) });
      expect(r.status, p).to.not.equal(302);
    }
  });
});
