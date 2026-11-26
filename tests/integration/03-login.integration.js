// Integration tests: login with password and one-time code.
// The app and database are started once for the whole run in setup.js.
import { expect } from "chai";
import sinon from "sinon";
import bcrypt from "bcrypt";
import { Browser, outbox, signup, startLogin, finishLogin, newUser, lastOtpFor, PASSWORD } from "./harness.js";
import { ACCOUNT_LIMITS } from "../../config/securityLimits.js";
import { count, LOGIN_FAILED_TEXT, db, base } from "./setup.js";

describe("Login: password, one-time code and sessions", function () {
  it("completes a login with the emailed code, issues a NEW session id, and shows the name from encrypted data", async function () {
    const email = "login@example.com";
    const b = new Browser(base);
    await signup(b, { fname: "Lena", lname: "Park", email });
    const idBefore = (await b.get("/login"), b.cookies.get("foodblog.sid"));
    const step1 = await startLogin(b, email);
    expect(step1.text).to.contain('name="otp"');
    expect(outbox.filter((m) => m.to === email && /One-Time/.test(m.subject))).to.have.length(1);
    const done = await finishLogin(b, email);
    expect(done.status).to.equal(302);
    expect(done.location).to.match(/^\/profile\/lena-park-/);
    expect(b.cookies.get("foodblog.sid"), "session id changed at login (fixation defence)").to.not.equal(idBefore);
    const profile = await b.get(done.location);
    expect(profile.status).to.equal(200);
    expect(profile.text).to.contain("Lena");
    expect(await count(db, "SELECT COUNT(*) AS n FROM otps"), "the used code is deleted").to.equal(0);
  });

  it("a session fixed by an attacker before login is not the one the victim ends up with", async function () {
    const attacker = new Browser(base);
    await attacker.get("/login");
    const planted = attacker.cookies.get("foodblog.sid");
    const victim = new Browser(base);
    victim.cookies.set("foodblog.sid", planted);
    const email = "fix@example.com";
    await signup(new Browser(base), { email });
    await startLogin(victim, email);
    const done = await finishLogin(victim, email);
    expect(done.status).to.equal(302);
    const asAttacker = attacker.clone({ ip: victim.ip, ua: victim.ua });
    const r = await asAttacker.get(done.location);
    expect(r.status, "the planted id no longer opens the account").to.equal(302);
    expect(r.location).to.match(/^\/login/);
  });

  it("stores the one-time code only as a bcrypt hash, never the code that was emailed", async function () {
    const email = "hash@example.com";
    await signup(new Browser(base), { email });
    await startLogin(new Browser(base), email);
    const code = lastOtpFor(email);
    const stored = (await db.query("SELECT otp_code FROM otps")).rows[0].otp_code;
    expect(stored).to.match(/^\$2[aby]\$\d+\$/).and.to.not.contain(code);
    expect(await bcrypt.compare(code, stored)).to.be.true;
  });

  it("rejects a wrong code, ends the attempt after 5 wrong codes, and the right code is then useless", async function () {
    const email = "otp@example.com";
    await signup(new Browser(base), { email });
    const b = new Browser(base);
    await startLogin(b, email);
    const good = lastOtpFor(email);
    const wrong = good === "111111" ? "222222" : "111111";
    let last;
    for (let i = 0; i < ACCOUNT_LIMITS.otp.attemptsPerLogin; i++) last = await finishLogin(b, email, wrong);
    expect(last.text).to.match(/Too many invalid OTP attempts/);
    const after = await finishLogin(b, email, good);
    expect(after.status).to.equal(200);
    expect(after.text).to.match(/Invalid OTP or session expired/);
  });

  it("rejects malformed codes (letters, short, long, spaces) and never logs in", async function () {
    const email = "fmt@example.com";
    await signup(new Browser(base), { email });
    const b = new Browser(base);
    await startLogin(b, email);
    for (const bad of ["abcdef", "12345", "1234567", "12 456"]) {  // 4 tries: the 5th would end the attempt
      const r = await finishLogin(b, email, bad);
      expect(r.status, bad).to.equal(200);
      expect(r.text).to.match(/Invalid OTP/);
    }
  });

  it("an older code stops working when a newer one is issued, and a used code cannot be replayed", async function () {
    const email = "replay@example.com";
    await signup(new Browser(base), { email });
    const a = new Browser(base);
    await startLogin(a, email);
    const first = lastOtpFor(email);
    const b = new Browser(base);
    await startLogin(b, email);
    const second = lastOtpFor(email);
    expect(second).to.not.equal(first);
    expect((await finishLogin(a, email, first)).status, "old code refused").to.equal(200);
    expect((await finishLogin(b, email, second)).status).to.equal(302);
    expect((await finishLogin(a, email, second)).status, "used code refused (its row is gone)").to.equal(200);
  });

  it("an expired code is refused", async function () {
    const email = "exp@example.com";
    await signup(new Browser(base), { email });
    const b = new Browser(base);
    await startLogin(b, email);
    await db.query("UPDATE otps SET otp_expires = NOW() - interval '1 second'");
    const r = await finishLogin(b, email);
    expect(r.status).to.equal(200);
    expect(r.text).to.match(/Invalid OTP or session expired/);
  });

  it("parallel code guesses are counted from the database: no more than the 5 allowed per login are ever checked", async function () {
    const email = "flood@example.com";
    await signup(new Browser(base), { email });
    const b = new Browser(base);
    await startLogin(b, email);
    const good = lastOtpFor(email);
    const token = await b.token("/login");
    const spy = sinon.spy(bcrypt, "compare");
    try {
      const guesses = Array.from({ length: 7 }, (_, i) => String(100000 + i).replace(good, "999999"));
      await Promise.all(guesses.map((otp) => b.post("/login", { _csrf: token, step: "otp", email, otp })));
      const codeChecks = spy.getCalls().filter((c) => /^\d{6}$/.test(String(c.args[0]))).length;
      expect(codeChecks).to.be.within(1, ACCOUNT_LIMITS.otp.attemptsPerLogin);
    } finally { spy.restore(); }
    expect((await finishLogin(b, email, good)).status, "even the right code is refused once the attempt is over").to.equal(200);
  });

  it("locks the account after 10 wrong codes across logins; the right code and password no longer get in", async function () {
    const email = "lock@example.com";
    await signup(new Browser(base), { email });
    for (let round = 0; round < ACCOUNT_LIMITS.otp.lockAfterFailures / ACCOUNT_LIMITS.otp.attemptsPerLogin; round++) {
      const b = new Browser(base);
      await startLogin(b, email);
      const wrong = lastOtpFor(email) === "111111" ? "222222" : "111111";
      for (let i = 0; i < ACCOUNT_LIMITS.otp.attemptsPerLogin; i++) await finishLogin(b, email, wrong);
    }
    expect((await db.query("SELECT is_locked FROM users")).rows[0].is_locked).to.be.true;
    expect(await count(db, "SELECT COUNT(*) AS n FROM security_events WHERE event_type = 'otp_account_locked'")).to.be.at.least(1);
    outbox.length = 0;
    const again = await startLogin(new Browser(base), email, PASSWORD);
    expect(again.text).to.match(/locked/i);
    expect(outbox, "no new code is sent to a locked account").to.have.length(0);
  });

  it("limits resending codes: a cooldown, then a maximum per window", async function () {
    const email = "resend@example.com";
    await signup(new Browser(base), { email });
    const b = new Browser(base);
    await startLogin(b, email);
    const resend = async () => { const _csrf = await b.token("/login"); return b.post("/login", { _csrf, step: "otp", email, resend: "true" }); };
    expect((await resend()).text, "immediate resend").to.match(/Please wait \d+ seconds/);
    const sentBefore = outbox.length;
    for (let i = 0; i < ACCOUNT_LIMITS.otp.resendsPerWindow; i++) {
      await db.query("UPDATE otps SET created_at = NOW() - interval '2 minutes'");
      expect((await resend()).text).to.match(/New OTP sent/);
    }
    await db.query("UPDATE otps SET created_at = NOW() - interval '2 minutes'");
    expect((await resend()).text).to.match(/Too many OTP requests/);
    expect(outbox.length - sentBefore).to.equal(ACCOUNT_LIMITS.otp.resendsPerWindow);
  });

  it("throttles an account after repeated wrong passwords: even the correct password waits, with no code sent", async function () {
    const { email, userId } = await newUser(base, db);
    outbox.length = 0;
    await db.query("UPDATE users SET failed_attempts = 5, last_failed = NOW() WHERE user_id = $1", [userId]);
    const during = await startLogin(new Browser(base), email, PASSWORD);
    expect(during.text).to.match(LOGIN_FAILED_TEXT);
    expect(outbox, "no one-time code while throttled").to.have.length(0);
    await db.query("UPDATE users SET last_failed = NOW() - interval '10 minutes' WHERE user_id = $1", [userId]);
    const after = await startLogin(new Browser(base), email, PASSWORD);
    expect(after.text).to.contain('name="otp"');
    expect((await db.query("SELECT failed_attempts FROM users WHERE user_id = $1", [userId])).rows[0].failed_attempts, "reset on success").to.equal(0);
  });

  it("parallel password guesses cannot all slip past the throttle (one is checked, the rest are refused)", async function () {
    const { email, userId } = await newUser(base, db);
    await db.query("UPDATE users SET failed_attempts = 3, last_failed = NOW() - interval '3 seconds' WHERE user_id = $1", [userId]);
    const attackers = await Promise.all(Array.from({ length: 8 }, async () => { const b = new Browser(base); return { b, _csrf: await b.token("/login") }; }));
    await Promise.all(attackers.map(({ b, _csrf }) => b.post("/login", { _csrf, step: "credentials", email, password: "WrongPassword123" })));
    const events = Object.fromEntries((await db.query("SELECT event_type, COUNT(*) AS n FROM security_events GROUP BY 1")).rows.map((r) => [r.event_type, Number(r.n)]));
    expect(events.login_failed, "exactly one guess was actually checked").to.equal(1);
    expect(events.login_throttled).to.equal(7);
  });

  it("counts wrong passwords against the account whatever the letter case of the email", async function () {
    const { email, userId } = await newUser(base, db);
    await startLogin(new Browser(base), email.toUpperCase(), "WrongPassword123");
    expect((await db.query("SELECT failed_attempts FROM users WHERE user_id = $1", [userId])).rows[0].failed_attempts).to.equal(1);
  });
});
