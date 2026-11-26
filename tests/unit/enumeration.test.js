// Tests for account enumeration (login and signup responses).

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import axios from 'axios';
import { MIN_RESPONSE_MS } from '../../config/securityLimits.js';

dotenv.config({ path: '.env.test' });

describe('Account enumeration (real login and signup routes, fake database)', function() {
  this.timeout(15000);
  let authRouter, dbModule, cryptoUtils, users, queryStub, axiosStub, rowLocked;

  const handler = (method, path) => {
    const layer = authRouter.stack.find((l) => l.route && l.route.path === path && l.route.methods[method]);
    return layer.route.stack[layer.route.stack.length - 1].handle;
  };
  const makeRes = () => ({ render: sinon.spy(), redirect: sinon.spy() });
  const makeReq = (body) => ({ body, session: {}, ip: '203.0.113.5', get: () => 'Test-Agent' });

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
    users = [{
      user_id: 1, slug: 'ann-bee-1', first_name: enc.firstname, last_name: enc.lastname,
      email: enc.email, phone: enc.phone, password: await cryptoUtils.hashPassword('CorrectHorse9'),
      failed_attempts: 0, last_failed: null, is_locked: false
    }];
    rowLocked = false;
    queryStub = sinon.stub(dbModule.db, 'query').callsFake(async (sql) => {
      const text = sql.trim();
      if (/^SELECT \* FROM users$/.test(text)) return { rows: users };
      if (/^SELECT \* FROM users WHERE user_id/.test(text)) return { rows: users };
      if (/FOR UPDATE SKIP LOCKED/.test(text)) {
        // The account row is locked while another attempt on it is running.
        return rowLocked ? { rows: [] } : { rows: [{ failed_attempts: users[0].failed_attempts, last_failed: users[0].last_failed }] };
      }
      return { rows: [], rowCount: 0 };
    });
    // Logins and signups use a transaction on a connection from the pool; it talks to the same fake.
    sinon.stub(dbModule.db, 'connect').callsFake(async () => ({ query: queryStub, release: sinon.spy() }));
    axiosStub = sinon.stub(axios, 'get').resolves({ data: '' }); // breach check: not found
    sinon.stub(console, 'error');
  });

  afterEach(function() {
    sinon.restore();
  });

  const login = async (email, password) => {
    const res = makeRes();
    const started = Date.now();
    await handler('post', '/login')(makeReq({ email, password, step: 'credentials' }), res);
    const [view, data] = res.render.firstCall.args;
    return { view, error: data.error, step: data.step, ms: Date.now() - started };
  };

  it('should give the same message for an unknown email and a wrong password', async function() {
    const unknown = await login('nobody@example.com', 'Whatever123');
    const wrong = await login('ann@example.com', 'WrongPassword1');
    expect(unknown.view).to.equal('login.ejs');
    expect(wrong).to.include({ view: unknown.view, error: unknown.error, step: unknown.step });
  });

  it('should take at least the minimum time for every login failure', async function() {
    const unknown = await login('nobody@example.com', 'Whatever123');
    const wrong = await login('ann@example.com', 'WrongPassword1');
    expect(unknown.ms).to.be.at.least(MIN_RESPONSE_MS.loginFailure - 20);
    expect(wrong.ms).to.be.at.least(MIN_RESPONSE_MS.loginFailure - 20);
  });

  it('should give the same message for a throttled account', async function() {
    users[0].failed_attempts = 10;
    users[0].last_failed = new Date();
    const unknown = await login('nobody@example.com', 'Whatever123');
    const throttled = await login('ann@example.com', 'CorrectHorse9');
    expect(throttled.error).to.equal(unknown.error);
  });

  it('should match emails without regard to letter case', async function() {
    const res = makeRes();
    await handler('post', '/login')(makeReq({ email: 'ANN@Example.com', password: 'WrongPassword1', step: 'credentials' }), res);
    const update = queryStub.getCalls().find((c) => /UPDATE users SET failed_attempts/.test(c.args[0]));
    expect(update, 'wrong password was counted against the account').to.exist;
  });

  const signup = async (email) => {
    const res = makeRes();
    await handler('post', '/signup')(makeReq({
      fname: 'Cat', lname: 'Dee', email, password: 'Str0ngPassword', passwordConf: 'Str0ngPassword', phone: ''
    }), res);
    return res;
  };

  it('should answer signup identically for a new and an existing email', async function() {
    const fresh = await signup('new@example.com');
    const existing = await signup('ann@example.com');
    expect(fresh.redirect.firstCall.args).to.deep.equal(['/login?registered=1']);
    expect(existing.redirect.firstCall.args).to.deep.equal(['/login?registered=1']);
    expect(fresh.render.called).to.be.false;
    expect(existing.render.called).to.be.false;
  });

  it('should only create an account for a new email', async function() {
    await signup('ANN@example.com');
    expect(queryStub.getCalls().some((c) => /^INSERT INTO users/.test(c.args[0]))).to.be.false;
    await signup('new@example.com');
    expect(queryStub.getCalls().some((c) => /^INSERT INTO users/.test(c.args[0]))).to.be.true;
  });

  it('should serialise signups for one email behind a database lock', async function() {
    await signup('new@example.com');
    const sqls = queryStub.getCalls().map((c) => c.args[0].trim());
    const steps = ['BEGIN', 'SELECT pg_advisory_xact_lock', 'SELECT * FROM users', 'INSERT INTO users', 'COMMIT'];
    const at = steps.map((s) => sqls.findIndex((q) => q.startsWith(s)));
    expect(at.every((i) => i >= 0), `every step ran: ${at}`).to.be.true;
    expect(at, 'in this order').to.deep.equal([...at].sort((a, b) => a - b));
  });

  it('should refuse a login attempt while another attempt on the same account is running', async function() {
    rowLocked = true;
    const busy = await login('ann@example.com', 'CorrectHorse9');
    const unknown = await login('nobody@example.com', 'Whatever123');
    expect(busy.error).to.equal(unknown.error);
    const sqls = queryStub.getCalls().map((c) => c.args[0]);
    expect(sqls.some((q) => /UPDATE users SET failed_attempts/.test(q)), 'no counter change').to.be.false;
    expect(sqls.some((q) => /INSERT INTO otps/.test(q)), 'no code sent').to.be.false;
  });

  it('should not let an account locked part-way through a login finish the code step', async function() {
    users[0].is_locked = true;
    const res = makeRes();
    const req = makeReq({ email: 'ann@example.com', step: 'otp', otp: '123456' });
    req.session = { pendingUser: { id: 1 } };
    await handler('post', '/login')(req, res);
    expect(res.render.firstCall.args[1].error).to.match(/locked/i);
    expect(res.redirect.called, 'no redirect into the site').to.be.false;
    expect(req.session.pendingUser).to.equal(undefined);
  });

  it('should count a wrong password inside the transaction', async function() {
    await login('ann@example.com', 'WrongPassword1');
    const sqls = queryStub.getCalls().map((c) => c.args[0].trim());
    expect(sqls.findIndex((q) => q === 'BEGIN')).to.be.below(sqls.findIndex((q) => /^UPDATE users SET failed_attempts = \$1/.test(q)));
    expect(sqls.findIndex((q) => /^UPDATE users SET failed_attempts = \$1/.test(q))).to.be.below(sqls.findIndex((q) => q === 'COMMIT'));
  });
});
