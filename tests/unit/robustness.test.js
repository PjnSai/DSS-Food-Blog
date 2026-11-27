// Tests for failure handling and deployment safety: a session store failure at login, runtime
// packages listed as runtime dependencies, server timeouts (Slowloris) and names in emails.

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import bcrypt from 'bcrypt';
import fs from 'node:fs';
import path from 'node:path';
import { builtinModules } from 'node:module';
import { fileURLToPath } from 'node:url';
import { SERVER_TIMEOUTS, SIZE_LIMITS } from '../../config/securityLimits.js';
import { otpEmail, passwordResetEmail } from '../../utils/mailerService.js';

dotenv.config({ path: '.env.test' });

const ROOT = fileURLToPath(new URL('../../', import.meta.url));

describe('Login session creation (session fixation, session store failure)', function() {
  this.timeout(15000);
  let authRouter, dbModule, cryptoUtils, otpHash;

  const loginHandler = () => {
    const layer = authRouter.stack.find((l) => l.route && l.route.path === '/login' && l.route.methods.post);
    return layer.route.stack[layer.route.stack.length - 1].handle;
  };

  before(async function() {
    process.env.ENCRYPTION_KEY ||= '0'.repeat(64);
    process.env.PEPPER ||= 'test-pepper-value';
    authRouter = (await import('../../routes/auth.js')).default;
    dbModule = await import('../../db/connect.js');
    cryptoUtils = await import('../../utils/crypto.js');
    otpHash = await bcrypt.hash('123456', 4);
  });

  beforeEach(function() {
    const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
    const enc = cryptoUtils.encryptInfo('Ann', 'Bee', 'ann@example.com', null, key);
    const user = {
      user_id: 1, slug: 'ann-bee-1', first_name: enc.firstname, last_name: enc.lastname,
      email: enc.email, phone: enc.phone, is_locked: false
    };
    // A fake database where the code '123456' is valid and no codes have failed yet.
    const query = sinon.stub().callsFake(async (sql) => {
      const text = sql.trim();
      if (/^SELECT \* FROM users WHERE user_id/.test(text)) return { rows: [user] };
      if (/^SELECT \* FROM otps WHERE user_id/.test(text)) return { rows: [{ otp_code: otpHash, created_at: new Date() }] };
      if (/^SELECT COUNT\(\*\) AS n FROM otp_logs/.test(text)) return { rows: [{ n: '0' }] };
      return { rows: [], rowCount: 0 };
    });
    sinon.stub(dbModule.db, 'query').callsFake(query);
    sinon.stub(dbModule.db, 'connect').callsFake(async () => ({ query, release: sinon.spy() }));
    sinon.stub(console, 'error');
  });

  afterEach(function() {
    sinon.restore();
  });

  // A request at the code step. Like express-session, `regenerate` calls back later, outside the
  // route's own try/catch; `settled` resolves once that callback has run.
  const codeStepRequest = (storeError) => {
    const req = {
      body: { email: 'ann@example.com', step: 'otp', otp: '123456' },
      ip: '203.0.113.5',
      get: () => 'Test-Agent',
      session: { pendingUser: { id: 1 }, planted: 'attacker-chosen session data' },
    };
    req.session.regenerate = (cb) => {
      req.settled = new Promise((resolve) => setImmediate(() => {
        try {
          if (!storeError) req.session = {};
          cb(storeError);
        } finally {
          resolve();
        }
      }));
    };
    return req;
  };
  const makeRes = () => ({ render: sinon.spy(), redirect: sinon.spy() });

  it('should start a new session on login, dropping everything in the old one', async function() {
    const req = codeStepRequest(null);
    const res = makeRes();
    await loginHandler()(req, res);
    await req.settled;

    expect(res.redirect.calledOnceWith('/profile/ann-bee-1')).to.be.true;
    expect(req.session.planted, 'old session data is not carried over').to.equal(undefined);
    expect(req.session.pendingUser).to.equal(undefined);
    expect(req.session.user).to.include({ id: 1, slug: 'ann-bee-1' });
    expect(req.session.user.name, 'display name stored encrypted').to.not.contain('Ann');
    expect(req.session).to.include({ ua: 'Test-Agent', ip: '203.0.113.5' });
  });

  it('should show a generic error, not crash, when the session store fails', async function() {
    const req = codeStepRequest(new Error('session store unavailable'));
    const res = makeRes();
    await loginHandler()(req, res);
    // Before the fix the callback threw here: an uncaught exception, which stops the server
    // (and fails this test).
    await req.settled;

    expect(res.redirect.called, 'not logged in').to.be.false;
    expect(res.render.calledOnce).to.be.true;
    const [view, data] = res.render.firstCall.args;
    expect(view).to.equal('login.ejs');
    expect(data).to.include({ error: 'Something went wrong. Please try again.', step: 'credentials' });
    expect(data.error, 'no internal details shown').to.not.contain('session store');
    expect(req.session.user, 'no user in the session').to.equal(undefined);
  });
});

describe('Logout (session hijacking, session store failure)', function() {
  let authRouter;

  const logoutHandler = () => {
    const layer = authRouter.stack.find((l) => l.route && l.route.path === '/logout' && l.route.methods.post);
    return layer.route.stack[layer.route.stack.length - 1].handle;
  };
  const makeRes = () => ({ clearCookie: sinon.spy(), redirect: sinon.spy() });

  before(async function() {
    process.env.ENCRYPTION_KEY ||= '0'.repeat(64);
    process.env.PEPPER ||= 'test-pepper-value';
    authRouter = (await import('../../routes/auth.js')).default;
  });

  beforeEach(function() {
    sinon.stub(console, 'error');
  });

  afterEach(function() {
    sinon.restore();
  });

  it('should destroy the session, clear the cookie and go to the login page', function() {
    const req = { session: { destroy: sinon.spy((cb) => cb()) } };
    const res = makeRes();
    logoutHandler()(req, res);

    expect(req.session.destroy.calledOnce).to.be.true;
    expect(res.clearCookie.calledOnceWith('foodblog.sid')).to.be.true;
    expect(res.redirect.calledOnceWith('/login')).to.be.true;
  });

  it('should still clear the cookie and go to the login page when the session store fails', function() {
    const req = { session: { destroy: sinon.spy((cb) => cb(new Error('session store unavailable'))) } };
    const res = makeRes();
    logoutHandler()(req, res);

    expect(res.clearCookie.calledOnceWith('foodblog.sid'), 'this browser is logged out').to.be.true;
    expect(res.redirect.calledOnceWith('/login'), 'not left on a logged-in page').to.be.true;
    expect(console.error.calledOnce, 'the failure is logged').to.be.true;
  });
});

describe('Runtime dependencies (deployment with --omit=dev)', function() {
  const sourceFiles = () => {
    const files = [path.join(ROOT, 'index.js')];
    for (const dir of ['routes', 'middleware', 'utils', 'config', 'db']) {
      for (const name of fs.readdirSync(path.join(ROOT, dir), { recursive: true })) {
        if (String(name).endsWith('.js')) files.push(path.join(ROOT, dir, String(name)));
      }
    }
    return files;
  };
  const packageName = (spec) => spec.startsWith('@') ? spec.split('/').slice(0, 2).join('/') : spec.split('/')[0];
  const isExternal = (spec) => !spec.startsWith('.') && !spec.startsWith('/') && !spec.startsWith('node:') &&
    !builtinModules.includes(packageName(spec));

  it('should list every package the app imports under dependencies, not devDependencies', function() {
    const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
    const imported = new Set();
    const importPattern = /\bimport\s*(?:[^'"()]*?\bfrom\s*)?\(?\s*['"]([^'"]+)['"]/g;
    for (const file of sourceFiles()) {
      for (const [, spec] of fs.readFileSync(file, 'utf8').matchAll(importPattern)) {
        if (isExternal(spec)) imported.add(packageName(spec));
      }
    }
    // The scan must find the app's real imports, or it would pass by finding nothing.
    expect([...imported]).to.include.members(['express', 'dotenv', 'bcrypt', 'pg']);
    const missing = [...imported].filter((name) => !(pkg.dependencies && name in pkg.dependencies));
    expect(missing, 'imported at runtime but not in dependencies').to.deep.equal([]);
  });
});

describe('Server timeouts (Slowloris)', function() {
  it('should close slow connections well before the Node defaults', function() {
    // Node 20 defaults: headers 60 s, whole request 300 s.
    expect(SERVER_TIMEOUTS.headersTimeout).to.be.above(0).and.at.most(30 * 1000);
    expect(SERVER_TIMEOUTS.requestTimeout).to.be.above(SERVER_TIMEOUTS.headersTimeout).and.below(300 * 1000);
    expect(SERVER_TIMEOUTS.keepAliveTimeout).to.be.above(0).and.below(SERVER_TIMEOUTS.headersTimeout);
  });

  it('should still allow the largest recipe form on a slow (1 Mbit/s) upload', function() {
    const largestUploadBytes = SIZE_LIMITS.imageBytes * (1 + SIZE_LIMITS.extraImages);
    const secondsAt1Mbit = (largestUploadBytes * 8) / 1_000_000;
    expect(SERVER_TIMEOUTS.requestTimeout / 1000).to.be.above(secondsAt1Mbit);
  });

  it('should be the timeouts index.js sets on the server', function() {
    const source = fs.readFileSync(path.join(ROOT, 'index.js'), 'utf8');
    for (const name of ['headersTimeout', 'requestTimeout', 'keepAliveTimeout']) {
      expect(source).to.contain(`server.${name} = SERVER_TIMEOUTS.${name};`);
    }
  });
});

describe('Names in emails (HTML injection)', function() {
  const hostileName = '<img src=x onerror=alert(1)><a href="https://evil.example">Click</a>';

  it('should escape the name in the OTP email', function() {
    const { subject, html } = otpEmail(hostileName, '123456');
    expect(html).to.not.contain('<img');
    expect(html).to.not.contain('<a href');
    expect(html).to.contain('&lt;img src=x onerror=alert(1)&gt;');
    expect(html).to.contain('<strong>123456</strong>');
    expect(subject, 'the subject never contains the name').to.equal('Your One-Time Password (OTP)');
  });

  it('should escape the name in the password reset email and keep the link working', function() {
    const link = 'http://localhost:3000/reset-password/' + 'a'.repeat(64);
    const { subject, html } = passwordResetEmail(hostileName, link);
    expect(html).to.not.contain('<img');
    expect(html).to.not.contain('href="https://evil.example"');
    expect(html).to.contain(`<a href="${link}">${link}</a>`);
    expect(subject).to.equal('Reset Your Password');
  });

  it('should show an ordinary name unchanged', function() {
    expect(otpEmail('Ann', '123456').html).to.contain('<p>Hello Ann,</p>');
  });
});
