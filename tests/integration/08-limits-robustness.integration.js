// Integration tests: rate limits, size limits, bad requests and the security event log.
// The app and database are started once for the whole run in setup.js.
import { expect } from "chai";
import sinon from "sinon";
import { Browser, signup, startLogin, newUser, PASSWORD, recipeForm } from "./harness.js";
import { ACCOUNT_LIMITS, RATE_LIMITS } from "../../config/securityLimits.js";
import { uploadedFiles, db, base } from "./setup.js";

describe("Denial of service: rate limits and size limits", function () {
  it("limits login attempts per address (429 with Retry-After on the 11th in 5 minutes)", async function () {
    const b = new Browser(base); const _csrf = await b.token("/login");
    const results = await Promise.all(Array.from({ length: RATE_LIMITS.login.max + 1 }, () => b.post("/login", { _csrf, step: "credentials", email: "a@example.com", password: "x" })));
    const limited = results.filter((r) => r.status === 429);
    expect(limited).to.have.length(1);
    expect(Number(limited[0].headers.get("retry-after"))).to.be.within(1, RATE_LIMITS.login.windowMs / 1000);
  });
  it("limits signups, forgot-password, comments, search and all-requests per address", async function () {
    const run = async (n, fn) => (await Promise.all(Array.from({ length: n }, (_, i) => fn(i)))).filter((r) => r.status === 429).length;
    const s = new Browser(base); const sTok = await s.token("/signup");
    expect(await run(RATE_LIMITS.signup.max + 1, (i) => s.post("/signup", { _csrf: sTok, fname: "A", lname: "B", email: `s${i}@example.com`, password: PASSWORD, passwordConf: PASSWORD })), "signup").to.equal(1);
    const f = new Browser(base); const fTok = await f.token("/forgot-password");
    expect(await run(RATE_LIMITS.forgotPassword.max + 1, () => f.post("/forgot-password", { _csrf: fTok, email: "a@example.com" })), "forgot").to.equal(1);
    const q = new Browser(base);
    expect(await run(RATE_LIMITS.search.max + 1, () => q.get("/browse")), "search").to.equal(1);
    const a = new Browser(base);
    expect(await run(RATE_LIMITS.global.max + 1, () => a.get("/about")), "pages").to.equal(1);
    const st = new Browser(base);
    expect(await run(RATE_LIMITS.allRequests.max + 1, () => st.get("/styles/layout.css")), "static files").to.equal(1);
  });
  it("limits comments, recipe create/edit and recipe deletes per address, each with its own count", async function () {
    const owner = await newUser(base, db);
    await db.query("INSERT INTO recipes (user_id,title,description,ingredients,steps,prep_time,cook_time,servings,main_image) VALUES ($1,'T','d','{a}','{b}',1,1,1,'x.png')", [owner.userId]);
    const _csrf = await owner.browser.token("/recipe/1");
    const posts = await Promise.all(Array.from({ length: RATE_LIMITS.comment.max + 1 }, () => owner.browser.post("/recipe/1/comments", { _csrf, comment: "x" })));
    expect(posts.filter((r) => r.status === 429)).to.have.length(1);
    const dels = await Promise.all(Array.from({ length: RATE_LIMITS.recipeDelete.max + 1 }, () => owner.browser.post("/recipe/99/delete", { _csrf })));
    expect(dels.filter((r) => r.status === 429)).to.have.length(1);
    // Edits use the create/edit count, which the deletes above did not use up.
    const edits = await Promise.all(Array.from({ length: RATE_LIMITS.recipeWrite.max + 1 }, () =>
      owner.browser.request("POST", "/recipe/99/edit", { multipart: recipeForm(_csrf) })));
    expect(edits.filter((r) => r.status === 429)).to.have.length(1);
  });
  it("counts all IPv6 addresses in one /64 block as one client", async function () {
    const results = [];
    for (let i = 0; i < RATE_LIMITS.search.max + 1; i++) {
      const b = new Browser(base, { ip: `2001:db8:abcd:1::${(i + 1).toString(16)}` });
      results.push((await b.get("/browse")).status);
    }
    expect(results.filter((s) => s === 429)).to.have.length(1);
  });
  it("refuses an oversized form body with 413 and keeps serving afterwards", async function () {
    const b = new Browser(base); const _csrf = await b.token("/login");
    const r = await b.post("/login", { _csrf, step: "credentials", email: "x@example.com", password: "p".repeat(150 * 1024) });
    expect(r.status).to.equal(413);
    expect((await b.get("/about")).status).to.equal(200);
  });
  it("limits recipe form fields (230) so a flood of fields is refused, with no files left", async function () {
    const { browser } = await newUser(base, db);
    const token = await browser.token("/submit");
    const f = recipeForm(token);
    for (let i = 0; i < 300; i++) f.append("steps[]", `s${i}`);
    const r = await browser.request("POST", "/submit-recipe", { multipart: f });
    expect(r.status).to.be.within(400, 413);
    expect(uploadedFiles()).to.have.length(0);
  });
  it("a single over-long text field in an upload is refused (field size limit)", async function () {
    const { browser } = await newUser(base, db);
    const token = await browser.token("/submit");
    const r = await browser.request("POST", "/submit-recipe", { multipart: recipeForm(token, { description: "d".repeat(64 * 1024) }) });
    expect(r.status).to.be.within(400, 413);
    expect(uploadedFiles()).to.have.length(0);
  });
});

describe("Robustness: bad requests never crash the app or leak internals", function () {
  it("answers bad ids, bad encodings and probing paths with plain 4xx pages and keeps working", async function () {
    const b = new Browser(base);
    for (const p of ["/recipe/abc", "/recipe/0", "/recipe/-1", "/recipe/99999999999", "/recipe/1.5", "/recipe/1/comments/x/delete"]) {
      const r = await b.get(p);
      expect(r.status, p).to.be.oneOf([404, 403, 302]);
      expect(r.text, p).to.not.match(/error:|at .*\.js|node_modules|syntax/i);
    }
    expect((await b.get("/%E0%A4%A")).status, "malformed percent-encoding").to.be.oneOf([400, 404]);
    for (const p of ["/.env", "/uploads/", "/uploads/..%2f..%2findex.js", "/..%2findex.js", "/package.json", "/routes/auth.js", "/.git/config"]) {
      const r = await b.get(p);
      expect(r.status, p).to.be.oneOf([400, 403, 404]);
      expect(r.text, p).to.not.contain("ENCRYPTION_KEY");
    }
    expect((await b.get("/about")).status, "still alive").to.equal(200);
  });
  it("a recipe id beyond the database's integer range is a 404, not a server error", async function () {
    expect((await new Browser(base).get("/recipe/2147483648")).status).to.equal(404);
  });
  it("survives hostile login bodies: arrays, objects, missing fields, JSON", async function () {
    const b = new Browser(base); const _csrf = await b.token("/login");
    for (const form of [{ _csrf }, { _csrf, email: "a@example.com" }, { _csrf, password: "x" }, { _csrf, "email[]": "a@b.co", "password[]": "x" }, { _csrf, "email[a]": "b", password: "x" }]) {
      const r = await b.post("/login", form);
      expect(r.status, JSON.stringify(form)).to.equal(200);
    }
    const json = await b.request("POST", "/login", { headers: { "Content-Type": "application/json" }, multipart: JSON.stringify({ email: "a", password: "b", _csrf }) });
    expect(json.status).to.equal(403);
    for (const form of [{ _csrf }, { _csrf, email: "a@example.com", "fname[]": "x" }]) {
      const r = await b.post("/signup", form);
      expect(r.status).to.be.oneOf([200, 302]);
    }
    expect((await b.post("/forgot-password", { _csrf })).status).to.equal(200);
  });
  it("a database failure gives a generic error page, not details, and the app recovers", async function () {
    const spy = sinon.stub(db, "query");
    spy.rejects(new Error('relation "recipes" does not exist at 10.0.0.5'));
    let r;
    try { r = await new Browser(base).get("/browse"); } finally { spy.restore(); }
    expect(r.text).to.not.match(/relation|10\.0\.0\.5/);
    expect((await new Browser(base).get("/browse")).status).to.equal(200);
  });
  it("one-time codes live for the configured time whatever time zone the server runs in", async function () {
    const email = "tz@example.com";
    await signup(new Browser(base), { email });
    const original = process.env.TZ;
    process.env.TZ = "Pacific/Auckland";
    try {
      await startLogin(new Browser(base), email);
      const minutes = Number((await db.query("SELECT EXTRACT(EPOCH FROM (otp_expires - NOW()))/60 AS m FROM otps")).rows[0].m);
      expect(minutes).to.be.within(ACCOUNT_LIMITS.otp.codeLifetimeMs / 60000 - 1, ACCOUNT_LIMITS.otp.codeLifetimeMs / 60000 + 0.1);
    } finally { if (original === undefined) delete process.env.TZ; else process.env.TZ = original; }
  });
});

describe("Security event log", function () {
  it("records failed logins, unknown emails, throttling, lockouts and CSRF rejections without any secret", async function () {
    const { email, userId } = await newUser(base, db);
    await startLogin(new Browser(base), "ghost@example.com", "Whatever1234");
    await startLogin(new Browser(base), email, "WrongPassword123");
    await db.query("UPDATE users SET failed_attempts = 6, last_failed = NOW() WHERE user_id = $1", [userId]);
    await startLogin(new Browser(base), email, PASSWORD);
    await new Browser(base).post("/login", {});
    const types = (await db.query("SELECT DISTINCT event_type FROM security_events")).rows.map((r) => r.event_type);
    expect(types).to.include.members(["login_unknown_email", "login_failed", "login_throttled", "csrf_rejected"]);
    const dump = JSON.stringify((await db.query("SELECT * FROM security_events")).rows);
    expect(dump).to.not.contain(email);
    expect(dump).to.not.contain("WrongPassword123");
    expect(dump).to.not.contain(PASSWORD);
  });
});
