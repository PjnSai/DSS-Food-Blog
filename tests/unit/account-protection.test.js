// Tests for password throttling, one-time codes and account locking.

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import { generateOtp, isOtpFormat } from '../../utils/otp.js';
import bcrypt from 'bcrypt';
import { ACCOUNT_LIMITS } from '../../config/securityLimits.js';
import { recentPasswordFailures, passwordWaitMs, isPasswordThrottled, resetEmailRecentlySent, checkOtpResend } from '../../utils/throttle.js';
import { lockOnRepeatedOtpFailures } from '../../utils/otpLock.js';

dotenv.config({ path: '.env.test' });

describe('Per-account throttling rules', function() {
  const PW = { freeAttempts: 3, firstDelayMs: 2000, maxDelayMs: 300000, resetAfterMs: 2 * 3600 * 1000 };

  it('should allow the first wrong passwords without a delay', function() {
    expect([0, 1, 2].map((f) => passwordWaitMs(f, PW))).to.deep.equal([0, 0, 0]);
  });

  it('should then double the delay each time up to the maximum', function() {
    expect([3, 4, 5].map((f) => passwordWaitMs(f, PW))).to.deep.equal([2000, 4000, 8000]);
    expect(passwordWaitMs(50, PW)).to.equal(300000);
  });

  it('should refuse attempts while the delay is running and allow them after', function() {
    const lastFailed = 1000000;
    expect(isPasswordThrottled(3, lastFailed, lastFailed + 1000, PW)).to.be.true;
    expect(isPasswordThrottled(3, lastFailed, lastFailed + 2001, PW)).to.be.false;
    expect(isPasswordThrottled(2, lastFailed, lastFailed + 1, PW)).to.be.false;
  });

  it('should forget failures after a quiet period', function() {
    expect(recentPasswordFailures(5, 1000, 1000 + PW.resetAfterMs, PW)).to.equal(5);
    expect(recentPasswordFailures(5, 1000, 1001 + PW.resetAfterMs, PW)).to.equal(0);
    expect(recentPasswordFailures(5, 0, Date.now(), PW)).to.equal(0);
  });

  it('should allow only one reset email per account within the cooldown', function() {
    const R = { linkLifetimeMs: 30 * 60000, emailCooldownMs: 5 * 60000 };
    const now = 50000000;
    const expiryIfSentAgo = (ms) => new Date(now - ms + R.linkLifetimeMs);
    expect(resetEmailRecentlySent(expiryIfSentAgo(60000), now, R)).to.be.true;
    expect(resetEmailRecentlySent(expiryIfSentAgo(6 * 60000), now, R)).to.be.false;
    expect(resetEmailRecentlySent(null, now, R)).to.be.false;
  });

  describe('one-time code resends', function() {
    const O = { resendsPerWindow: 3, resendWindowMs: 15 * 60000, resendCooldownMs: 60000 };
    const now = 50000000;

    it('should refuse a resend within the cooldown and say how long to wait', function() {
      const r = checkOtpResend({ windowStarted: now, resends: 0, lastSentMs: now - 30000, nowMs: now }, O);
      expect(r).to.include({ allowed: false, reason: 'cooldown', waitSeconds: 30 });
    });

    it('should refuse once the resend limit for the window is used up', function() {
      const r = checkOtpResend({ windowStarted: now, resends: 3, lastSentMs: now - 90000, nowMs: now }, O);
      expect(r).to.include({ allowed: false, reason: 'too_many' });
    });

    it('should start a new window after it expires', function() {
      const r = checkOtpResend({ windowStarted: now - O.resendWindowMs - 1, resends: 3, lastSentMs: now - 90000, nowMs: now }, O);
      expect(r).to.include({ allowed: true, resends: 0, windowStarted: now });
    });
  });

  describe('OTP account lock', function() {
    const req = { ip: '203.0.113.9', get: () => 'Test-Agent' };
    const fakeDb = (failures) => {
      const db = { query: sinon.stub() };
      db.query.onFirstCall().resolves({ rows: [{ failures: String(failures) }] });
      db.query.resolves({ rows: [] });
      return db;
    };

    it('should not lock below the limit', async function() {
      const db = fakeDb(ACCOUNT_LIMITS.otp.lockAfterFailures - 1);
      expect(await lockOnRepeatedOtpFailures(db, 1, req)).to.be.false;
      expect(db.query.callCount).to.equal(1);
    });

    it('should lock the account and log the event at the limit', async function() {
      const db = fakeDb(ACCOUNT_LIMITS.otp.lockAfterFailures);
      expect(await lockOnRepeatedOtpFailures(db, 1, req)).to.be.true;
      expect(db.query.secondCall.args[0]).to.match(/UPDATE users SET is_locked = true/);
      expect(db.query.thirdCall.args[0]).to.match(/INSERT INTO security_events/);
    });
  });
});

describe('Brute force protection (values the app uses)', function() {
  it('should delay wrong passwords progressively instead of locking the account', function() {
    const limits = ACCOUNT_LIMITS.password;
    expect(passwordWaitMs(limits.freeAttempts - 1)).to.equal(0);
    expect(passwordWaitMs(limits.freeAttempts)).to.equal(limits.firstDelayMs);
    expect(passwordWaitMs(limits.freeAttempts + 1)).to.equal(limits.firstDelayMs * 2);
    expect(passwordWaitMs(1000)).to.equal(limits.maxDelayMs);
  });
});

/*****************************
 * MULTI-FACTOR AUTHENTICATION TESTS
 *****************************/
describe('OTP step (real login route, stateful fake database)', function() {
  this.timeout(30000);
  let authRouter, dbModule, cryptoUtils, state, calls, bcryptCompare;

  const handler = () => {
    const layer = authRouter.stack.find((l) => l.route && l.route.path === '/login' && l.route.methods.post);
    return layer.route.stack[layer.route.stack.length - 1].handle;
  };
  const attempt = async (otp, session = { pendingUser: { id: 1 } }) => {
    const res = { render: sinon.spy(), redirect: sinon.spy() };
    const req = { body: { email: 'ann@example.com', step: 'otp', otp }, session, ip: '203.0.113.5', get: () => 'Test-Agent' };
    req.session.regenerate = (cb) => { req.session = { regenerate: req.session.regenerate }; cb(); };
    await handler()(req, res);
    return { res, req, error: res.render.firstCall?.args[1]?.error, redirected: res.redirect.called };
  };

  before(async function() {
    process.env.ENCRYPTION_KEY ||= '0'.repeat(64);
    process.env.PEPPER ||= 'test-pepper-value';
    authRouter = (await import('../../routes/auth.js')).default;
    dbModule = await import('../../db/connect.js');
    cryptoUtils = await import('../../utils/crypto.js');
  });

  beforeEach(async function() {
    const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
    const enc = cryptoUtils.encryptInfo('Ann', 'Bee', 'ann@example.com', null, key);
    state = {
      user: { user_id: 1, slug: 'ann-bee-1', first_name: enc.firstname, last_name: enc.lastname, email: enc.email, phone: enc.phone, is_locked: false },
      otp: { otp_code: await bcrypt.hash('123456', 4), created_at: new Date(Date.now() - 1000) },
      failures: 0, olderFailures: 0, successes: 0, inTransaction: false
    };
    calls = [];
    const query = async (sql, params = []) => {
      const text = sql.trim();
      calls.push({ text, inTransaction: state.inTransaction });
      if (text === 'BEGIN') { state.inTransaction = true; return { rows: [] }; }
      if (text === 'COMMIT' || text === 'ROLLBACK') { state.inTransaction = false; return { rows: [] }; }
      if (/^SELECT \* FROM users WHERE user_id/.test(text)) return { rows: [state.user] };
      if (/^SELECT \* FROM otps/.test(text)) return { rows: state.otp ? [state.otp] : [] };
      if (/^SELECT COUNT\(\*\) AS n FROM otp_logs/.test(text)) return { rows: [{ n: String(state.failures) }] };
      if (/^SELECT COUNT\(\*\) AS failures FROM otp_logs/.test(text)) return { rows: [{ failures: String(state.failures + state.olderFailures) }] };
      if (/^INSERT INTO otp_logs/.test(text)) { if (params[1] === 'failed') state.failures++; else state.successes++; return { rows: [] }; }
      if (/^DELETE FROM otps WHERE user_id/.test(text)) { state.otp = null; return { rows: [] }; }
      if (/^UPDATE users SET is_locked = true/.test(text)) { state.user.is_locked = true; return { rows: [] }; }
      return { rows: [], rowCount: 0 };
    };
    sinon.stub(dbModule.db, 'query').callsFake(query);
    sinon.stub(dbModule.db, 'connect').callsFake(async () => ({ query, release: sinon.spy() }));
    bcryptCompare = sinon.spy(bcrypt, 'compare');
    sinon.stub(console, 'error');
  });
  afterEach(function() { sinon.restore(); });

  it('should log in with the correct code and use the code up', async function() {
    const r = await attempt('123456');
    expect(r.redirected).to.be.true;
    expect(state.otp, 'code deleted').to.equal(null);
    expect(state.successes).to.equal(1);
  });

  it('should refuse a wrong code, count it, and keep the code usable', async function() {
    const r = await attempt('000000');
    expect(r.error).to.match(/Invalid OTP/);
    expect(r.redirected).to.be.false;
    expect(state.failures).to.equal(1);
    expect(state.otp).to.not.equal(null);
  });

  it('should refuse anything that is not exactly six digits without checking it', async function() {
    for (const bad of ['12345', '1234567', 'abcdef', '123 456', undefined, ['123456'], { a: 1 }]) {
      bcryptCompare.resetHistory();
      const r = await attempt(bad);
      expect(r.redirected, JSON.stringify(bad)).to.be.false;
      expect(bcryptCompare.called, 'not compared').to.be.false;
    }
  });

  it('should do the whole check inside one transaction, behind a per-account lock', async function() {
    await attempt('000000');
    const texts = calls.map((c) => c.text);
    const begin = texts.indexOf('BEGIN');
    const lock = texts.findIndex((t) => t.startsWith('SELECT pg_advisory_xact_lock'));
    const select = texts.findIndex((t) => t.startsWith('SELECT * FROM otps'));
    const commit = texts.indexOf('COMMIT');
    expect(begin).to.be.above(-1);
    expect(lock).to.be.above(begin);
    expect(select).to.be.above(lock);
    expect(commit).to.be.above(select);
    expect(calls.filter((c) => /INSERT INTO otp_logs/.test(c.text)).every((c) => c.inTransaction), 'log written inside it').to.be.true;
  });

  it('should stop checking codes after the per-login limit, even for a correct code', async function() {
    const limit = ACCOUNT_LIMITS.otp.attemptsPerLogin;
    for (let i = 0; i < limit; i++) await attempt('000000');
    expect(state.otp, 'code cancelled at the limit').to.equal(null);
    const late = await attempt('123456');
    expect(late.redirected, 'the right code no longer works').to.be.false;
  });

  it('should not let a new session or a burst get more guesses than the limit', async function() {
    const limit = ACCOUNT_LIMITS.otp.attemptsPerLogin;
    for (let i = 0; i < limit - 1; i++) await attempt('000000', { pendingUser: { id: 1 } }); // each with a fresh session
    bcryptCompare.resetHistory();
    await attempt('000000', { pendingUser: { id: 1 } });                                      // the last allowed guess
    await attempt('000000', { pendingUser: { id: 1 } });                                      // over the limit
    await attempt('123456', { pendingUser: { id: 1 } });                                      // even the right code
    expect(bcryptCompare.callCount, 'only one more code was ever checked').to.equal(1);
  });

  it('should count a cap from the failures since this code was issued, not older ones', async function() {
    state.failures = ACCOUNT_LIMITS.otp.attemptsPerLogin - 1;
    const r = await attempt('000000');
    expect(r.error).to.match(/Too many invalid OTP attempts/);
    expect(state.otp).to.equal(null);
  });

  it('should lock the account when the lock threshold is reached, and refuse the code step after', async function() {
    state.olderFailures = ACCOUNT_LIMITS.otp.lockAfterFailures - 1; // failures from earlier logins in the last 24 h
    const r = await attempt('000000');
    expect(r.error).to.match(/locked/i);
    expect(state.user.is_locked).to.be.true;
    state.otp = { otp_code: await bcrypt.hash('123456', 4), created_at: new Date() };
    const again = await attempt('123456');
    expect(again.redirected).to.be.false;
  });

  it('should treat a missing or expired code as a failed attempt with the same message', async function() {
    state.otp = null;
    const r = await attempt('123456');
    expect(r.error).to.match(/Invalid OTP/);
    expect(r.redirected).to.be.false;
    expect(state.failures).to.equal(1);
  });

  it('should roll back and report an error if the database fails mid-check', async function() {
    dbModule.db.connect.restore();
    const release = sinon.spy();
    const q = sinon.stub().callsFake(async (sql) => { if (/FROM otps/.test(sql)) throw new Error('db down'); return { rows: [] }; });
    sinon.stub(dbModule.db, 'connect').resolves({ query: q, release });
    const r = await attempt('123456');
    expect(r.redirected).to.be.false;
    expect(q.getCalls().some((c) => c.args[0] === 'ROLLBACK')).to.be.true;
    expect(release.calledOnce, 'connection returned to the pool').to.be.true;
  });
});

describe('Multi-Factor Authentication (OTP)', function() {
  it('should generate six-digit codes that never start with zero', function() {
    for (let i = 0; i < 2000; i++) {
      const code = generateOtp();
      expect(code, code).to.match(/^[1-9]\d{5}$/);
      expect(isOtpFormat(code)).to.equal(true);
    }
  });

  it('should not repeat the same code every time', function() {
    const codes = new Set(Array.from({ length: 200 }, () => generateOtp()));
    expect(codes.size).to.be.above(150);
  });

  it('should only accept exactly six digits as a code', function() {
    for (const good of ['000000', '123456', '999999']) expect(isOtpFormat(good), good).to.equal(true);
    for (const bad of ['12345', '1234567', '12345a', ' 123456', '123456 ', '12 3456', '123456\n', '', '١٢٣٤٥٦', undefined, null, 123456, ['123456'], { toString: () => '123456' }]) {
      expect(isOtpFormat(bad), String(bad)).to.equal(false);
    }
  });
});
