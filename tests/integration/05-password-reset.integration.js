// Integration tests: password reset.
// The app and database are started once for the whole run in setup.js.
import { expect } from "chai";
import { Browser, outbox, startLogin, newUser, lastResetLinkFor, PASSWORD } from "./harness.js";
import { ACCOUNT_LIMITS } from "../../config/securityLimits.js";
import { LOGIN_FAILED_TEXT, db, base } from "./setup.js";

describe("Password reset", function () {
  const request = async (email) => { const b = new Browser(base); const _csrf = await b.token("/forgot-password"); return b.post("/forgot-password", { _csrf, email }); };

  it("sends one email per account per cooldown, however many addresses ask", async function () {
    const { email } = await newUser(base, db);
    outbox.length = 0;
    await request(email); await request(email);
    expect(outbox.filter((m) => /Reset/.test(m.subject))).to.have.length(1);
  });

  it("the link works once, then never again; the old password stops working and the new one works", async function () {
    const { email } = await newUser(base, db);
    await request(email);
    const link = lastResetLinkFor(email);
    const b = new Browser(base);
    expect((await b.get(link)).text).to.contain("Reset Password");
    const _csrf = await b.token(link);
    const NEW = "BrandNewPassw0rd!";
    expect((await b.post(link, { _csrf, password: NEW, confirmPassword: NEW })).location).to.equal("/login?reset=success");
    const again = await b.post(link, { _csrf, password: NEW + "2", confirmPassword: NEW + "2" });
    expect(again.text).to.match(/Invalid or expired token/);
    expect((await startLogin(new Browser(base), email, PASSWORD)).text).to.match(LOGIN_FAILED_TEXT);
    expect((await startLogin(new Browser(base), email, NEW)).text).to.contain('name="otp"');
  });

  it("an expired link is refused, and only the hash of the token is stored", async function () {
    const { email, userId } = await newUser(base, db);
    await request(email);
    const link = lastResetLinkFor(email);
    const raw = link.split("/").pop();
    const stored = (await db.query("SELECT reset_token FROM users WHERE user_id = $1", [userId])).rows[0].reset_token;
    expect(stored).to.not.equal(raw);
    expect(stored).to.have.length(64);
    await db.query("UPDATE users SET reset_token_expiry = NOW() - interval '1 second'");
    expect((await new Browser(base).get(link)).text).to.contain("Invalid or expired token");
  });

  it("a reset link lasts the configured time, whatever time zone the server runs in", async function () {
    const { email } = await newUser(base, db);
    const original = process.env.TZ;
    process.env.TZ = "Asia/Tokyo";
    try {
      await request(email);
      const minutes = Number((await db.query("SELECT EXTRACT(EPOCH FROM (reset_token_expiry - NOW()))/60 AS m FROM users")).rows[0].m);
      expect(minutes).to.be.within(ACCOUNT_LIMITS.passwordReset.linkLifetimeMs / 60000 - 1, ACCOUNT_LIMITS.passwordReset.linkLifetimeMs / 60000 + 0.1);
    } finally { if (original === undefined) delete process.env.TZ; else process.env.TZ = original; }
  });

  it("unlocks a locked account and clears failures; refuses weak, breached and mismatched new passwords", async function () {
    const { email, userId } = await newUser(base, db);
    await db.query("UPDATE users SET is_locked = true, failed_attempts = 9 WHERE user_id = $1", [userId]);
    await request(email);
    const link = lastResetLinkFor(email);
    const b = new Browser(base); const _csrf = await b.token(link);
    expect((await b.post(link, { _csrf, password: "short", confirmPassword: "short" })).text).to.match(/at least 8 characters/);
    expect((await b.post(link, { _csrf, password: "Password123", confirmPassword: "Password123" })).text).to.match(/data breaches/);
    expect((await b.post(link, { _csrf, password: "Abcdefg123", confirmPassword: "Abcdefg124" })).text).to.match(/do not match/);
    expect((await b.post(link, { _csrf, password: "Fresh1Passw0rdOK", confirmPassword: "Fresh1Passw0rdOK" })).status).to.equal(302);
    const row = (await db.query("SELECT is_locked, failed_attempts FROM users WHERE user_id = $1", [userId])).rows[0];
    expect(row).to.deep.include({ is_locked: false, failed_attempts: 0 });
  });
});
