// Tests for login middleware, session integrity (User-Agent and IP) and idle timeout.

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import { ensureAuthenticated } from '../../middleware/authMiddleware.js';
import { validateSession } from '../../middleware/sessionIntegrity.js';

dotenv.config({ path: '.env.test' });

/********************************************
 * AUTHENTICATION & SESSION MANAGEMENT TESTS
 ********************************************/
describe('Authentication & Session Management', function() {
  let req, res, next;
  
  beforeEach(function() {
    req = {
      session: {},
      ip: '127.0.0.1',
      get: sinon.stub().returns('Mozilla/5.0')
    };
    res = {
      redirect: sinon.spy(),
      status: sinon.stub().returnsThis(),
      send: sinon.spy()
    };
    req.session.destroy = sinon.stub().callsFake((callback) => callback());
    next = sinon.spy();
  });
  
  describe('Authentication Middleware', function() {
    it('should call next() when user is authenticated', function() {
      req.session.user = { id: 1, email: 'test@example.com' };
      ensureAuthenticated(req, res, next);
      expect(next.calledOnce).to.be.true;
      expect(res.redirect.called).to.be.false;
    });
    
    it('should redirect to login when user is not authenticated', function() {
      req.session.user = null;
      ensureAuthenticated(req, res, next);
      expect(next.called).to.be.false;
      expect(res.redirect.calledWith('/login')).to.be.true;
    });
  });
  
  describe('Session Integrity Validation', function() {
    it('should call next() when session integrity is valid', function() {
      req.session.user = { id: 1 };
      req.session.ua = 'Mozilla/5.0';
      req.session.ip = '127.0.0.1';
      validateSession(req, res, next);
      expect(next.calledOnce).to.be.true;
      expect(req.session.destroy.called).to.be.false;
    });

    it('should destroy the session and redirect when the User-Agent changes', function() {
      req.session.user = { id: 1 };
      req.session.ua = 'Different-UA';
      req.session.ip = '127.0.0.1';
      validateSession(req, res, next);
      expect(req.session.destroy.calledOnce, 'session destroyed on the server').to.be.true;
      expect(next.called).to.be.false;
      expect(res.redirect.calledWith('/login?integrity=1')).to.be.true;
    });

    it('should destroy the session and redirect when the IP address changes', function() {
      req.session.user = { id: 1 };
      req.session.ua = 'Mozilla/5.0';
      req.session.ip = '192.168.1.1';
      validateSession(req, res, next);
      expect(req.session.destroy.calledOnce, 'session destroyed on the server').to.be.true;
      expect(next.called).to.be.false;
      expect(res.redirect.calledWith('/login?integrity=1')).to.be.true;
    });

    it('should let anonymous requests through without touching the session', function() {
      validateSession(req, res, next);
      expect(next.calledOnce).to.be.true;
      expect(req.session.destroy.called).to.be.false;
      expect(req.session.lastActivity).to.equal(undefined);
    });
  });
  
  describe('Session IP binding setting', function() {
    afterEach(function() {
      delete process.env.SESSION_BIND_IP;
    });

    it('should allow an IP change when SESSION_BIND_IP is false', function() {
      process.env.SESSION_BIND_IP = 'false';
      req.session.user = { id: 1 };
      req.session.ua = 'Mozilla/5.0';
      req.session.ip = '192.168.1.1';
      validateSession(req, res, next);
      expect(next.calledOnce).to.be.true;
    });

    it('should still reject a User-Agent change when SESSION_BIND_IP is false', function() {
      process.env.SESSION_BIND_IP = 'false';
      req.session.user = { id: 1 };
      req.session.ua = 'Different-UA';
      req.session.ip = '127.0.0.1';
      validateSession(req, res, next);
      expect(next.called).to.be.false;
      expect(res.redirect.calledWith('/login?integrity=1')).to.be.true;
    });
  });

  describe('Idle Timeout Middleware', function() {
    let clock;
    
    beforeEach(function() {
      clock = sinon.useFakeTimers(Date.now());
    });
    
    afterEach(function() {
      clock.restore();
    });
    
    const IDLE_MS = 15 * 60 * 1000;
    const loggedIn = (lastActivity) => {
      req.session.user = { id: 1 };
      req.session.ua = 'Mozilla/5.0';
      req.session.ip = '127.0.0.1';
      req.session.lastActivity = lastActivity;
    };

    it('should allow a request at exactly 15 idle minutes and restart the idle clock', function() {
      loggedIn(Date.now() - IDLE_MS);
      validateSession(req, res, next);
      expect(next.calledOnce).to.be.true;
      expect(req.session.lastActivity).to.equal(Date.now());
    });

    it('should destroy the session and redirect with the timeout flag one moment after 15 idle minutes', function() {
      loggedIn(Date.now() - IDLE_MS - 1);
      validateSession(req, res, next);
      expect(req.session.destroy.calledOnce, 'session destroyed on the server').to.be.true;
      expect(next.called).to.be.false;
      expect(res.redirect.calledWith('/login?timeout=1')).to.be.true;
    });
  });
});
