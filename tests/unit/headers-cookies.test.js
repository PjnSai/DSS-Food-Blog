// Tests for session cookie settings and security headers.

import dotenv from 'dotenv';
import { expect } from 'chai';
import { helmetOptions, sessionCookie } from '../../config/securityHeaders.js';
import helmet from 'helmet';

dotenv.config({ path: '.env.test' });

describe('Session cookie settings (session hijacking, CSRF)', function() {
  it('should keep the session cookie away from scripts and other sites', function() {
    const cookie = sessionCookie({ production: false });
    expect(cookie.httpOnly).to.equal(true);
    expect(cookie.sameSite).to.equal('strict');
    expect(cookie.maxAge).to.be.at.most(60 * 60 * 1000);
  });

  it('should only send the cookie over HTTPS in production', function() {
    expect(sessionCookie({ production: true }).secure).to.equal(true);
    expect(sessionCookie({ production: false }).secure).to.equal(false);
  });

  it('should be the cookie configuration index.js uses', async function() {
    const fs = await import('node:fs');
    const source = fs.readFileSync(new URL('../../index.js', import.meta.url), 'utf8');
    expect(source).to.contain('cookie: sessionCookie()');
    expect(source).to.contain('app.use(helmet(helmetOptions()))');
  });
});

describe('Security headers (clickjacking, XSS)', function() {
  const headersFrom = (options) => {
    const headers = {};
    const res = {
      setHeader: (name, value) => { headers[name.toLowerCase()] = value; },
      removeHeader: (name) => { delete headers[name.toLowerCase()]; },
      getHeader: (name) => headers[name.toLowerCase()]
    };
    helmet(options)({ headers: {} }, res, () => {});
    return headers;
  };

  it('should refuse to be framed by other sites', function() {
    const headers = headersFrom(helmetOptions({ production: false }));
    expect(headers['x-frame-options']).to.equal('DENY');
    expect(headers['content-security-policy']).to.contain("frame-ancestors 'none'");
  });

  it('should block inline scripts and plugins through the CSP', function() {
    const csp = headersFrom(helmetOptions({ production: false }))['content-security-policy'];
    const scriptSrc = csp.split(';').find((d) => d.trim().startsWith('script-src'));
    expect(scriptSrc).to.not.contain('unsafe-inline');
    expect(scriptSrc).to.not.contain('unsafe-eval');
    expect(csp).to.contain("object-src 'none'");
    expect(csp).to.contain("default-src 'self'");
  });

  it('should stop browsers guessing file types (uploads)', function() {
    expect(headersFrom(helmetOptions())['x-content-type-options']).to.equal('nosniff');
  });
});
