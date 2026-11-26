// Integration tests: account enumeration, password hashing and encryption at rest.
// The app and database are started once for the whole run in setup.js.
import { expect } from "chai";
import { Browser, outbox, signup, startLogin, newUser, PASSWORD, BREACHED } from "./harness.js";
import { MIN_RESPONSE_MS } from "../../config/securityLimits.js";
import { count, LOGIN_FAILED_TEXT, db, base } from "./setup.js";

describe("Account enumeration", function () {
  it("gives an identical response, in at least the minimum time, for a new and an existing signup email", async function () {
    const ann = new Browser(base);
    await signup(ann, { email: "ann@example.com" });
    const timed = async (email) => {
      const t = Date.now();
      const r = await signup(new Browser(base), { email });
      return { r, ms: Date.now() - t };
    };
    const fresh = await timed("fresh@example.com");
    const existing = await timed("ANN@example.com");
    for (const x of [fresh, existing]) {
      expect(x.r.status).to.equal(302);
      expect(x.r.location).to.equal("/login?registered=1");
      expect(x.ms).to.be.at.least(MIN_RESPONSE_MS.signup - 30);
    }
    expect(await count(db, "SELECT COUNT(*) AS n FROM users"), "the repeat email made no second account").to.equal(2);
  });

  it("never creates duplicate accounts when the same email is submitted at the same moment", async function () {
    const results = await Promise.all(
      Array.from({ length: 6 }, () => signup(new Browser(base), { email: "race@example.com" })),
    );
    expect(results.every((r) => r.location === "/login?registered=1")).to.be.true;
    expect(await count(db, "SELECT COUNT(*) AS n FROM users")).to.equal(1);
  });

  it("answers login failures identically (message, status) whether the email exists or not, and slowly enough to hide timing", async function () {
    const { email } = await newUser(base, db);
    const fail = async (e, p) => {
      const b = new Browser(base);
      const t = Date.now();
      const r = await startLogin(b, e, p);
      return { status: r.status, ok: LOGIN_FAILED_TEXT.test(r.text), ms: Date.now() - t };
    };
    const unknown = await fail("nobody@example.com", "Whatever1234");
    const wrong = await fail(email, "WrongPassword123");
    expect(unknown.status).to.equal(wrong.status);
    expect(unknown.ok && wrong.ok).to.be.true;
    expect(unknown.ms).to.be.at.least(MIN_RESPONSE_MS.loginFailure - 30);
    expect(wrong.ms).to.be.at.least(MIN_RESPONSE_MS.loginFailure - 30);
  });

  it("does not reveal a locked account to someone who does not know the password", async function () {
    const { email, userId } = await newUser(base, db);
    await db.query("UPDATE users SET is_locked = true WHERE user_id = $1", [userId]);
    const wrongPw = await startLogin(new Browser(base), email, "WrongPassword123");
    expect(wrongPw.text).to.match(LOGIN_FAILED_TEXT).and.to.not.match(/locked/i);
    const rightPw = await startLogin(new Browser(base), email, PASSWORD);
    expect(rightPw.text, "the owner is told").to.match(/locked/i);
  });

  it("gives the same forgot-password answer and similar time for real and unknown emails, and sends mail only to real ones", async function () {
    const { email } = await newUser(base, db);
    outbox.length = 0;
    const ask = async (e) => {
      const b = new Browser(base); const _csrf = await b.token("/forgot-password");
      const t = Date.now(); const r = await b.post("/forgot-password", { _csrf, email: e });
      return { text: r.text.match(/If that email address[^<]*/)?.[0], ms: Date.now() - t };
    };
    const real = await ask(email), fake = await ask("ghost@example.com");
    expect(real.text).to.exist.and.to.equal(fake.text);
    expect(real.ms).to.be.at.least(MIN_RESPONSE_MS.forgotPassword - 30);
    expect(fake.ms).to.be.at.least(MIN_RESPONSE_MS.forgotPassword - 30);
    expect(outbox.filter((m) => /Reset/.test(m.subject)).map((m) => m.to)).to.deep.equal([email]);
  });
});

describe("Hashing, salting and encryption at rest", function () {
  it("stores personal data encrypted and the password as a salted, peppered v2 hash", async function () {
    await signup(new Browser(base), { fname: "Zelda", lname: "Quinn", email: "zelda@example.com", phone: "0123456789" });
    const row = (await db.query("SELECT * FROM users")).rows[0];
    for (const col of ["first_name", "last_name", "email", "phone"]) {
      const plain = Buffer.from(row[col], "base64").toString("utf8");
      expect(plain, col).to.not.match(/Zelda|Quinn|zelda@|0123456789/);
    }
    expect(row.password).to.match(/^v2:\$2[aby]\$10\$/);
    await signup(new Browser(base), { fname: "Zed", lname: "Quinn", email: "zed@example.com" });
    const [a, b] = (await db.query("SELECT password FROM users ORDER BY user_id")).rows.map((r) => r.password);
    expect(a, "same password, different salt").to.not.equal(b);
    expect(row.password).to.not.contain(PASSWORD);
  });

  it("refuses breached, weak, mismatched and over-long passwords without creating an account", async function () {
    const reasons = {};
    for (const [label, pw] of [["breached", "Password123"], ["weak", "short1A"], ["long", "Aa1" + "x".repeat(200)]]) {
      const b = new Browser(base); const _csrf = await b.token("/signup");
      const r = await b.post("/signup", { _csrf, fname: "A", lname: "B", email: `${label}@example.com`, password: pw, passwordConf: pw });
      reasons[label] = r.status;
      expect(r.text, label).to.match(/class="msg error"/);
    }
    const b = new Browser(base); const _csrf = await b.token("/signup");
    const mismatch = await b.post("/signup", { _csrf, fname: "A", lname: "B", email: "m@example.com", password: PASSWORD, passwordConf: PASSWORD + "x" });
    expect(mismatch.text).to.match(/Passwords do not match/);
    expect(BREACHED.has("Password123")).to.be.true;
    expect(await count(db, "SELECT COUNT(*) AS n FROM users")).to.equal(0);
  });

  it("keeps no personal data in the session store (the display name is encrypted there)", async function () {
    const { email } = await newUser(base, db, { fname: "Mildred", lname: "Fairweather" });
    const stored = (await db.query('SELECT sess::text AS s FROM "session"')).rows.map((r) => r.s).join("\n");
    expect(stored).to.not.match(/Mildred|Fairweather/);
    expect(stored).to.not.contain(email);
    expect(stored).to.not.match(/"password"/);
  });
});
