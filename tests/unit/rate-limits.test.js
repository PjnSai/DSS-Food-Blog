// Tests for rate limiting and the security limit settings.

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import { createRateLimiter, setRateLimitReporter } from '../../middleware/rateLimit.js';
import { RATE_LIMITS, ACCOUNT_LIMITS } from '../../config/securityLimits.js';

dotenv.config({ path: '.env.test' });

describe('Rate limit reporting (security log)', function() {
  const hit = (limiter, ip) => { const res = { set() { return res; }, status() { return res; }, send() {} }; let allowed = false; limiter({ ip }, res, () => { allowed = true; }); return allowed; };

  it('should report only the first rejection per client per window', function() {
    const reports = [];
    setRateLimitReporter((req, name) => reports.push([req.ip, name]));
    try {
      const limiter = createRateLimiter({ name: 'demo', windowMs: 1000, max: 1 });
      for (let i = 0; i < 5; i++) hit(limiter, '1.1.1.1');
      hit(limiter, '2.2.2.2'); hit(limiter, '2.2.2.2');
      expect(reports).to.deep.equal([['1.1.1.1', 'demo'], ['2.2.2.2', 'demo']]);
    } finally { setRateLimitReporter(null); }
  });

  it('should still refuse the request if reporting fails', function() {
    setRateLimitReporter(() => { throw new Error('log down'); });
    try {
      const limiter = createRateLimiter({ windowMs: 1000, max: 1 });
      expect(hit(limiter, '3.3.3.3')).to.be.true;
      expect(hit(limiter, '3.3.3.3')).to.be.false;
    } finally { setRateLimitReporter(null); }
  });

  it('should give every limit a name so each rejection can be told apart in the log', function() {
    for (const [key, limit] of Object.entries(RATE_LIMITS)) {
      expect(limit.name, key).to.be.a('string').and.match(/^[a-z_]+$/);
      expect(`rate_limited_${limit.name}`.length, key).to.be.at.most(40);
    }
  });
});

describe('Rate limits are attached to every route that needs one', function() {
  let authRouter, pagesRouter;

  before(async function() {
    // The route files refuse to load without an encryption key; use a throwaway one.
    process.env.ENCRYPTION_KEY ||= '0'.repeat(64);
    process.env.PEPPER ||= 'test-pepper-value';
    authRouter = (await import('../../routes/auth.js')).default;
    pagesRouter = (await import('../../routes/pages.js')).default;
  });

  const limited = (router, method, path) => {
    const layer = router.stack.find((l) => l.route && l.route.path === path && l.route.methods[method]);
    expect(layer, `${method.toUpperCase()} ${path} exists`).to.exist;
    return layer.route.stack.some((h) => h.name === 'rateLimiter');
  };

  const protectedRoutes = [
    ['auth', 'post', '/login'],
    ['auth', 'post', '/signup'],
    ['auth', 'post', '/forgot-password'],
    ['auth', 'get', '/reset-password/:token'],
    ['auth', 'post', '/reset-password/:token'],
    ['pages', 'get', '/browse'],
    ['pages', 'post', '/submit-recipe'],
    ['pages', 'post', '/recipe/:id/edit'],
    ['pages', 'post', '/recipe/:id/delete'],
    ['pages', 'post', '/recipe/:id/comments'],
    ['pages', 'post', '/recipe/:id/comments/:commentId/delete'],
  ];

  for (const [file, method, path] of protectedRoutes) {
    it(`${method.toUpperCase()} ${path} has its own rate limit`, function() {
      expect(limited(file === 'auth' ? authRouter : pagesRouter, method, path)).to.be.true;
    });
  }

  it('should apply the all-requests limit before static files and the page limit after', async function() {
    const fs = await import('node:fs');
    const source = fs.readFileSync(new URL('../../index.js', import.meta.url), 'utf8');
    const allRequests = source.indexOf('createRateLimiter(RATE_LIMITS.allRequests)');
    const staticFiles = source.indexOf('app.use(express.static(');
    const pages = source.indexOf('createRateLimiter(RATE_LIMITS.global)');
    const sessions = source.indexOf('app.use(session(');
    expect(allRequests).to.be.above(-1);
    expect(allRequests).to.be.below(staticFiles);
    expect(staticFiles).to.be.below(pages);
    expect(pages).to.be.below(sessions);
  });
});

describe('Security limit settings', function() {
  it('should give every rate limit a positive window and maximum', function() {
    for (const [name, limit] of Object.entries(RATE_LIMITS)) {
      expect(limit.windowMs, name).to.be.above(0);
      expect(limit.max, name).to.be.a('number').and.above(0);
    }
  });

  it('should allow no more than 10 login attempts per 5 minutes per address (Cyber Essentials)', function() {
    const perFiveMinutes = RATE_LIMITS.login.max * Math.max(1, (5 * 60 * 1000) / RATE_LIMITS.login.windowMs);
    expect(perFiveMinutes).to.be.at.most(10);
  });

  it('should lock an account after no more than 10 failed one-time codes (NCSC)', function() {
    expect(ACCOUNT_LIMITS.otp.lockAfterFailures).to.be.at.most(10);
  });
});

describe('Rate limiter (denial of service)', function() {
  const makeRes = () => {
    const res = { headers: {}, statusCode: 200 };
    res.set = (name, value) => { res.headers[name] = value; return res; };
    res.status = (code) => { res.statusCode = code; return res; };
    res.send = sinon.spy();
    return res;
  };
  const hit = (limiter, ip) => {
    const res = makeRes();
    const next = sinon.spy();
    limiter({ ip }, res, next);
    return { res, allowed: next.calledOnce };
  };

  // Fake clock: the window tests do not depend on how fast the machine is.
  let clock;
  beforeEach(function() { clock = sinon.useFakeTimers(1_000_000); });
  afterEach(function() { clock.restore(); });

  it('should allow requests up to the limit and then answer 429 with the seconds left in Retry-After', function() {
    const limiter = createRateLimiter({ windowMs: 10000, max: 3 });
    expect([1, 2, 3].map(() => hit(limiter, '1.1.1.1').allowed)).to.deep.equal([true, true, true]);
    clock.tick(2500);
    const blocked = hit(limiter, '1.1.1.1');
    expect(blocked.allowed).to.be.false;
    expect(blocked.res.statusCode).to.equal(429);
    expect(blocked.res.headers['Retry-After']).to.equal('8');
    expect(blocked.res.headers['RateLimit-Remaining']).to.equal('0');
  });

  it('should count each client address separately', function() {
    const limiter = createRateLimiter({ windowMs: 1000, max: 1 });
    expect(hit(limiter, '1.1.1.1').allowed).to.be.true;
    expect(hit(limiter, '1.1.1.1').allowed).to.be.false;
    expect(hit(limiter, '2.2.2.2').allowed).to.be.true;
  });

  it('should keep refusing until the window ends, then allow requests again', function() {
    const limiter = createRateLimiter({ windowMs: 5000, max: 1 });
    expect(hit(limiter, '1.1.1.1').allowed).to.be.true;
    clock.tick(4999);
    expect(hit(limiter, '1.1.1.1').allowed, 'still inside the window').to.be.false;
    clock.tick(1);
    expect(hit(limiter, '1.1.1.1').allowed, 'new window').to.be.true;
  });
});
