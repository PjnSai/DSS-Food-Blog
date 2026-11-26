// Tests for the security event log.

import dotenv from 'dotenv';
import { expect } from 'chai';
import sinon from 'sinon';
import { logSecurityEvent } from '../../utils/securityLog.js';

dotenv.config({ path: '.env.test' });

describe('Security event log', function() {
  const req = { ip: '203.0.113.9', get: () => 'Test-Agent' };

  it('should store the event type, user, IP and User-Agent', async function() {
    const db = { query: sinon.stub().resolves() };
    await logSecurityEvent(db, 'login_failed', req, 7);
    const [sql, values] = db.query.firstCall.args;
    expect(sql).to.match(/INSERT INTO security_events/);
    expect(values).to.deep.equal([7, 'login_failed', '203.0.113.9', 'Test-Agent']);
  });

  it('should accept events with no known user', async function() {
    const db = { query: sinon.stub().resolves() };
    await logSecurityEvent(db, 'login_unknown_email', req);
    expect(db.query.firstCall.args[1][0]).to.equal(null);
  });

  it('should never throw when the database write fails', async function() {
    const db = { query: sinon.stub().rejects(new Error('no such table')) };
    const logged = sinon.stub(console, 'error');
    try {
      await logSecurityEvent(db, 'login_failed', req, 1);
      expect(logged.calledOnce, 'the failure is reported').to.be.true;
      expect(logged.firstCall.args.join(' ')).to.contain('no such table');
    } finally {
      logged.restore();
    }
  });
});
