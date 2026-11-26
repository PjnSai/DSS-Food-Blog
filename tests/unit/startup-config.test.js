// The app must refuse to start with weak or wrong secrets or an unsafe proxy setting.
// Each case starts index.js in its own process with one bad value and checks it stops with the
// right message. Every case fails before the server listens, so nothing is left running.
import { expect } from 'chai';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const INDEX = fileURLToPath(new URL('../../index.js', import.meta.url));

// Values that pass every check. The database address is unreachable on purpose.
const VALID = {
  DB_USER: 'startup_test', DB_HOST: '127.0.0.1', DB_NAME: 'startup_test', DB_PASSWORD: 'x', DB_PORT: '1',
  SESSION_SECRET: 's'.repeat(40),
  PEPPER: 'p'.repeat(20),
  ENCRYPTION_KEY: '0'.repeat(64),
};

function start(overrides) {
  const result = spawnSync(process.execPath, [INDEX], {
    env: { ...process.env, ...VALID, ...overrides },
    encoding: 'utf8',
    timeout: 20000,
  });
  return { code: result.status, output: `${result.stdout}\n${result.stderr}` };
}

describe('Startup configuration checks', function() {
  this.timeout(60000);

  const cases = [
    ['a session secret shorter than 32 characters', { SESSION_SECRET: 'too-short' }, /SESSION_SECRET must be at least 32 characters long/],
    ['a pepper shorter than 16 characters', { PEPPER: 'short' }, /PEPPER must be at least 16 characters long/],
    ['an encryption key that is not 32 bytes of hex', { ENCRYPTION_KEY: 'abcd' }, /ENCRYPTION_KEY must contain exactly 32 bytes/],
    ['TRUST_PROXY=true, which would let any client fake its address', { TRUST_PROXY: 'true' }, /TRUST_PROXY must be a whole number of proxies/],
  ];

  for (const [what, overrides, message] of cases) {
    it(`should refuse to start with ${what}`, function() {
      const { code, output } = start(overrides);
      expect(code, 'exits with an error, not running or killed').to.equal(1);
      expect(output).to.match(message);
    });
  }
});
