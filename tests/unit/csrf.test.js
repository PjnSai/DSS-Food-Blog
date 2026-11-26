// Tests for CSRF tokens and the CSRF middleware.

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import { csrfProtection } from '../../middleware/csrf.js';

dotenv.config({ path: '.env.test' });

describe('CSRF tokens and anonymous sessions', function() {
  const run = (method, path, session = {}) => {
    const req = { method, path, session, body: {}, get: () => undefined };
    const res = { locals: {} };
    csrfProtection(req, res, () => {});
    return { req, res };
  };

  it('should not create a session for anonymous visitors on pages without a form', function() {
    for (const p of ['/', '/about', '/browse', '/recipe/5', '/styles/layout.css']) {
      const { req, res } = run('GET', p);
      expect(req.session.csrfToken, p).to.equal(undefined);
      expect(res.locals.csrfToken, p).to.equal('');
    }
  });

  it('should give a token on every page that has a form for anonymous visitors', function() {
    for (const p of ['/login', '/signup', '/forgot-password', '/reset-password/abc']) {
      const { req, res } = run('GET', p);
      expect(res.locals.csrfToken, p).to.be.a('string').with.length.above(30);
      expect(req.session.csrfToken, p).to.equal(res.locals.csrfToken);
    }
  });

  it('should give a token to anyone who is logged in, on any page', function() {
    const { res } = run('GET', '/about', { user: { id: 1 } });
    expect(res.locals.csrfToken).to.be.a('string').with.length.above(30);
  });

  it('should still provide a token for a form shown again after a POST', function() {
    const { res } = run('POST', '/login', {});
    expect(res.locals.csrfToken).to.be.a('string').with.length.above(30);
  });
});

describe('CSRF token middleware', function() {
  const makeReq = (method, { session = {}, body = {}, headers = { Host: 'localhost:3000' } } = {}) => ({
    method, session, body,
    get: (name) => headers[name]
  });

  it('should let safe requests through and provide a token for forms', function() {
    const req = makeReq('GET');
    const next = sinon.spy();
    csrfProtection(req, {}, next);
    expect(next.calledOnceWithExactly()).to.be.true;
    expect(req.csrfToken()).to.be.a('string').with.length.above(30);
  });

  it('should give the same token for the whole session and a different one per session', function() {
    const a = makeReq('GET');
    csrfProtection(a, {}, () => {});
    const first = a.csrfToken();
    expect(a.csrfToken()).to.equal(first);
    const b = makeReq('GET');
    csrfProtection(b, {}, () => {});
    expect(b.csrfToken()).to.not.equal(first);
  });

  it('should accept a POST that carries the session token', function() {
    const session = { csrfToken: 'a'.repeat(43) };
    const next = sinon.spy();
    csrfProtection(makeReq('POST', { session, body: { _csrf: session.csrfToken } }), {}, next);
    expect(next.calledOnceWithExactly()).to.be.true;
  });

  it('should reject a POST with no token, a wrong token, or no session token', function() {
    const session = { csrfToken: 'a'.repeat(43) };
    for (const req of [
      makeReq('POST', { session }),
      makeReq('POST', { session, body: { _csrf: 'b'.repeat(43) } }),
      makeReq('POST', { session: {}, body: { _csrf: 'a'.repeat(43) } })
    ]) {
      const next = sinon.spy();
      csrfProtection(req, {}, next);
      expect(next.firstCall.args[0]).to.have.property('code', 'EBADCSRFTOKEN');
    }
  });

  it('should reject a POST from another origin even with a valid token', function() {
    const session = { csrfToken: 'a'.repeat(43) };
    const next = sinon.spy();
    csrfProtection(makeReq('POST', {
      session,
      body: { _csrf: session.csrfToken },
      headers: { Host: 'localhost:3000', Origin: 'https://evil.example' }
    }), {}, next);
    expect(next.firstCall.args[0]).to.have.property('code', 'EBADCSRFTOKEN');
  });

  it('should accept a POST from the same origin', function() {
    const session = { csrfToken: 'a'.repeat(43) };
    const next = sinon.spy();
    csrfProtection(makeReq('POST', {
      session,
      body: { _csrf: session.csrfToken },
      headers: { Host: 'localhost:3000', Origin: 'http://localhost:3000' }
    }), {}, next);
    expect(next.calledOnceWithExactly()).to.be.true;
  });

  it('should reject a "null" origin (sandboxed frames) and a look-alike origin, even with a valid token', function() {
    const session = { csrfToken: 'a'.repeat(43) };
    for (const Origin of ['null', 'http://localhost:3000.evil.example', 'not a url']) {
      const next = sinon.spy();
      csrfProtection(makeReq('POST', {
        session,
        body: { _csrf: session.csrfToken },
        headers: { Host: 'localhost:3000', Origin }
      }), {}, next);
      expect(next.firstCall.args[0], Origin).to.have.property('code', 'EBADCSRFTOKEN');
    }
  });

  it('should reject a token sent as an array or with a different length', function() {
    const session = { csrfToken: 'a'.repeat(43) };
    for (const _csrf of [[session.csrfToken], 'a'.repeat(42), 'a'.repeat(44)]) {
      const next = sinon.spy();
      csrfProtection(makeReq('POST', { session, body: { _csrf } }), {}, next);
      expect(next.firstCall.args[0], JSON.stringify(_csrf)).to.have.property('code', 'EBADCSRFTOKEN');
    }
  });

  it('should accept the token in the X-CSRF-Token header', function() {
    const session = { csrfToken: 'a'.repeat(43) };
    const next = sinon.spy();
    csrfProtection(makeReq('POST', {
      session,
      headers: { Host: 'localhost:3000', 'X-CSRF-Token': session.csrfToken }
    }), {}, next);
    expect(next.calledOnceWithExactly()).to.be.true;
  });
});
