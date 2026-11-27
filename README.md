# Secure Food Blog Platform

A food blogging web application built for the University of East Anglia module CMP-6045B Developing Secure Software. The focus is on security: every feature is built to resist the common web attacks, and the security behaviour is covered by automated tests.

Users can register, log in with a password plus an emailed one-time code, publish recipes with images and an optional YouTube video, comment, and search.

## Features

- Registration and login with a second factor (a 6-digit code sent by email)
- Password reset by emailed link
- Recipes: create, edit, delete, image uploads, optional YouTube video, tags
- Comments with per-recipe permissions
- Browse and search, with pagination
- User profile pages

## Security

| Risk | How it is handled |
| --- | --- |
| Account enumeration | Login, signup and password reset give the same answer whether or not an account exists. Failed responses take a minimum time so timing does not reveal accounts. |
| Brute force | Three free wrong passwords per account, then growing delays (2 s, 4 s, 8 s, up to 5 minutes). Wrong one-time codes lock the account after 10 failures until the password is reset. Per-IP rate limits on every sensitive route, and per-account limits on recipe and comment writes. |
| Password storage | bcrypt with an application pepper. Passwords are also checked against the Have I Been Pwned breach list when set. |
| Personal data | Names, email and phone are encrypted before they are stored. Only the encrypted name is kept in the session store. |
| Session hijacking | Sessions are stored in PostgreSQL. The cookie is `httpOnly`, `SameSite=Strict`, `Secure` in production, and expires after an hour. A session is tied to the browser's User-Agent and, by default, its IP address (see `SESSION_BIND_IP`). |
| SQL injection | Every query is parameterised. |
| Cross-site scripting | Escaped EJS output, input cleaning, a strict Content-Security-Policy (no inline scripts), and YouTube links are re-checked and rebuilt as embed addresses. |
| Cross-site request forgery | A per-session token on every state-changing request, an Origin check, and `SameSite=Strict` cookies. Implemented in `middleware/csrf.js`. |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |
| Malicious uploads | Images only (JPEG, PNG, GIF, WebP), up to 2 MB each, with 1 main and up to 5 extra images per recipe. The real file type is checked from the file contents, and image dimensions are capped. |
| Denial of service | Request-size limits, per-IP rate limits (including static files, with IPv6 addresses grouped by /64), per-account limits, a cap of 10 new recipes per account per day, and pagination on every list. |
| Auditing | Security events (failed logins, locks, rate-limit hits and so on) are recorded in the `security_events` table. |
| Data clean-up | An hourly job removes expired one-time codes and reset links, deletes security and code logs after 180 days (NCSC advises at least 6 months), and removes upload files no recipe uses after 24 hours. Expired sessions are pruned every 15 minutes. |

All limits are in one file, `config/securityLimits.js`.

### Changing limits and testing by hand

Edit a number in `config/securityLimits.js` and restart the server. The tests read the same file, so they keep checking whatever values you set. Two unit tests fail on purpose if login attempts go above 10 per 5 minutes or the code lock above 10 failures, because that would break NCSC guidance.

When testing by hand everything comes from one address, so limits are reached sooner than for real users:

- Per-address and per-account request limits are kept in memory: restart the server to clear them.
- Password delays, the code lock, the reset-email cooldown and the daily recipe cap are kept in the database. To clear them in a local development database only:

```sql
UPDATE users SET failed_attempts = 0, last_failed = NULL, is_locked = false,
                 reset_token = NULL, reset_token_expiry = NULL;
DELETE FROM otp_logs;
DELETE FROM otps;
```

## Technology

Node.js, Express, EJS, PostgreSQL, express-session with connect-pg-simple, bcrypt, Helmet, Multer, Nodemailer. Tests use Mocha, Chai and Sinon.

## Project structure

```text
.
├── config/        Security limits and header/cookie settings
├── db/            PostgreSQL connection
├── middleware/    Authentication, CSRF, rate limiting, session integrity
├── routes/        auth.js (account routes) and pages.js (recipes, search, comments)
├── tests/         unit/ (security unit tests) and integration/ (tests against a real database)
├── utils/         Crypto, validation, throttling, OTP, mail, image checks
├── views/         EJS pages and partials
├── public/        Static files, CSS, client scripts, runtime uploads (not committed)
├── database.sql   Database schema
├── index.js       Application entry point
└── .env.example   Required environment variables
```

## Requirements

- Node.js and npm
- PostgreSQL
- A Gmail account (or other SMTP account) for sending codes and reset links

## Setup

1. Clone and install

   ```bash
   git clone https://github.com/PjnSai/DSS-Food-Blog
   cd DSS-Food-Blog
   npm install
   ```

2. Create `.env` from the example (never commit it)

   ```bash
   cp .env.example .env
   ```

   On Windows PowerShell: `Copy-Item .env.example .env`

   Fill in these values:

   | Variable | Meaning |
   | --- | --- |
   | `DB_USER`, `DB_HOST`, `DB_NAME`, `DB_PASSWORD`, `DB_PORT` | PostgreSQL connection |
   | `EMAIL_USER`, `EMAIL_PASS` | Account used to send email (for Gmail, an app password) |
   | `ENCRYPTION_KEY` | Exactly 32 bytes as 64 hex characters |
   | `PEPPER` | At least 16 characters |
   | `SESSION_SECRET` | At least 32 characters |
   | `APP_BASE_URL` | Address used in reset links, e.g. `http://localhost:3000` |
   | `PORT` | Optional, defaults to 3000 |
   | `NODE_ENV` | Leave empty locally; `production` turns on Secure cookies |
   | `TRUST_PROXY` | Number of proxies in front of the app (usually 1 on a host such as Render). Empty on localhost |
   | `SESSION_BIND_IP` | `true` (default) ties a session to the client IP; set `false` on networks where the IP changes |

   A key and secret can be generated with:

   ```bash
   node -p "require('crypto').randomBytes(32).toString('hex')"
   ```

   The app refuses to start if a required value is missing or too short.

3. Create the database

   Create an empty PostgreSQL database, then run `database.sql` against it (pgAdmin's query tool or `psql`). The session table is created by the app on first start.

   If your database was created before the security log was added, only one table is missing. Run this once:

   ```sql
   CREATE TABLE IF NOT EXISTS security_events (
     event_id SERIAL PRIMARY KEY,
     user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
     event_type VARCHAR(40) NOT NULL,
     ip_address VARCHAR(45),
     user_agent VARCHAR(300),
     created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
   );
   ```

4. Start the app

   ```bash
   npm start
   ```

   Then open http://localhost:3000.

## npm scripts

| Command | What it does |
| --- | --- |
| `npm start` | Runs `node index.js` |
| `npm run serve` | Same as `npm start` |
| `npm run dev` | Runs the app under nodemon, which restarts it when a file changes |
| `npm test` | Runs the unit and security tests in `tests/unit/` |
| `npm run test:integration` | Runs the integration tests (needs `TEST_DB_NAME`, see Testing) |

## Testing

`npm test` runs the unit and security tests. They check the real application code (validation, throttling, headers, CSRF, encryption, upload checks and so on).

The integration tests in `tests/integration/` start the real app and drive it over HTTP against a real PostgreSQL database. Gmail and the breached-password service are replaced by local stand-ins. Create a separate empty database whose name ends in `_test` (for example `foodblog_test`) and run `database.sql` against it once. The tests refuse to run on any other name, because the tables are emptied between test groups. They use the host, user and password from your `.env` but connect to the test database:

```bash
# PowerShell
$env:TEST_DB_NAME = "foodblog_test"
npm run test:integration
```

### What the tests cover

| Requirement | Unit tests (`tests/unit/`) | Integration tests (`tests/integration/`) |
|---|---|---|
| Account enumeration | `enumeration` | `02-accounts`, `03-login`, `05-password-reset` |
| Session hijacking | `headers-cookies`, `auth-session` | `04-sessions` |
| SQL injection | `validation` | `06-recipes`, `07-comments-search` |
| Cross-site scripting | `xss`, `validation` | `01-headers-csrf`, `06-recipes`, `07-comments-search` |
| CSRF | `csrf` | `01-headers-csrf` |
| Clickjacking and headers | `headers-cookies` | `01-headers-csrf` |
| Hashing, salting, encryption | `crypto` | `02-accounts` |
| Email one-time code | `account-protection` | `03-login` |
| Brute force and rate limits | `rate-limits`, `rate-limit-key`, `account-limits`, `account-protection` | `03-login`, `08-limits-robustness` |
| Input and upload limits | `strict-input`, `uploads`, `validation` | `06-recipes`, `08-limits-robustness` |
| Security log and clean-up | `security-log`, `maintenance` | `08-limits-robustness` |
| Access control (owner-only edit, delete and profile) | `account-limits` | `06-recipes`, `07-comments-search` |
| Safe startup configuration (secrets, proxy setting) | `startup-config` | |
| Session fixation and session store failure at login | `robustness` | `03-login` |
| Slow-request timeouts (Slowloris), runtime dependencies, names in emails | `robustness` | |

## Known limits

- Rate-limit counts live in the memory of one server process, so they reset on restart. Running several instances would need a shared store such as Redis.
- Login, signup and password reset decrypt every stored email to find a match, which is fine at this scale but would need a keyed email hash column for many users.
- There is no email verification at signup and no account deletion.
- Bootstrap is loaded from a CDN at a fixed version with integrity hashes, and the Content-Security-Policy allows only those exact addresses.
- Real email delivery, the live breach-check service and browser behaviour should be checked by hand after any deployment change.

## Future work

- Admin and moderator roles, with moderation of recipes and comments.
- Editing comments, an activity page and likes/dislikes.
- Email verification at signup and account deletion.
- A keyed email hash column so login does not decrypt every email.
- A shared store such as Redis for the rate limits, so several servers can run.
- Hosting on a free tier (Render, Neon, an email API and image hosting), which needs small code changes because uploads and SMTP do not work there.

## Credits

This started as a group project for CMP-6045B Developing Secure Software at the University of East Anglia, written by Stephen Oke Mathew, Shakur Mustafa Omer and Pujan Shahi. My own parts of the original were clickjacking protection, CSRF tokens, recipe create/read/update/delete with image upload, and the SQL injection and XSS testing. This repository is my later upgrade of the project, with the original history kept.
