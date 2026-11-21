// ============================================================================
// Security limits: every rate limit, lockout and size limit in one place.
// Change a number here and it applies everywhere it is used. Values are deliberately
// strict; loosen them only if real users are being blocked.
//
// Sources the values follow:
//  - NCSC / Cyber Essentials: no more than 10 password guesses in 5 minutes, lock after
//    no more than 10 failed attempts, and prefer throttling (growing delays) to lockout.
//  - NIST SP 800-63B-4: must limit failed attempts per account (absolute ceiling 100;
//    lower limits are allowed) and should avoid letting an attacker lock out the user.
//  - OWASP ASVS / Authentication Cheat Sheet: soft lockout, growing delays, per-source
//    rate limiting, and limits on anything that sends email or costs a lot to process.
//
// Per-IP limits use an in-memory counter (middleware/rateLimit.js). People behind one
// shared address (an office or school) share a counter, so these are per network, not
// per person. Per-account limits are stored in the database.
// ============================================================================

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;

// Per-IP request limits: { windowMs, max } = at most `max` requests per `windowMs`.
export const RATE_LIMITS = {
  // Every request of any kind, including CSS, JS and images (uploaded images can be 5 MB).
  // A page loads up to about 15 files, so this allows roughly 13 page views a minute.
  allRequests:    { windowMs: 1 * MINUTE,  max: 200 },
  // Every page request (on top of allRequests).
  global:         { windowMs: 1 * MINUTE,  max: 120 },
  // Password step and one-time-code step of login (both POST /login).
  // Cyber Essentials: no more than 10 guesses in 5 minutes.
  login:          { windowMs: 5 * MINUTE,  max: 10 },
  // Account creation (also calls the breached-password service).
  signup:         { windowMs: 1 * HOUR,    max: 5 },
  // Requests a reset email; limited hard because it sends email.
  forgotPassword: { windowMs: 1 * HOUR,    max: 5 },
  // Opening a reset link and choosing a new password (breach check + hashing).
  resetPassword:  { windowMs: 15 * MINUTE, max: 5 },
  // Browse and search (a database query each time).
  search:         { windowMs: 1 * MINUTE,  max: 30 },
  // Create, edit or delete a recipe, delete a comment (uploads up to ~55 MB).
  recipeWrite:    { windowMs: 1 * HOUR,    max: 10 },
  // Posting comments.
  comment:        { windowMs: 10 * MINUTE, max: 5 },
};
// Covered only by allRequests + global (cheap, or already bounded): the home page (5
// recipes), recipe pages (one page of comments), profile and edit pages (owner only,
// paginated), about, login/signup/forgot forms (GET), and logout (limiting it would stop
// people logging out).

// Per-account protection (stored in the database, applies whatever the IP address).
export const ACCOUNT_LIMITS = {
  password: {
    // Wrong passwords allowed before delays start.
    freeAttempts: 3,
    // Then each attempt must wait 2s, 4s, 8s ... up to the maximum (NCSC: throttling is
    // preferred, because a hard lock lets anyone lock the real owner out).
    firstDelayMs: 2 * SECOND,
    maxDelayMs: 5 * MINUTE,
    // The failure count is forgotten after this long without a failure.
    resetAfterMs: 2 * HOUR,
  },
  otp: {
    codeLifetimeMs: 5 * MINUTE,
    // Wrong codes allowed for one login before starting again from the password.
    attemptsPerLogin: 5,
    // Wrong codes (correct password already given) before the account is locked until
    // the password is reset. NCSC / Cyber Essentials: lock after no more than 10.
    lockAfterFailures: 10,
    lockWindowMs: 24 * HOUR,
    // Resending codes (each one sends an email).
    resendsPerWindow: 3,
    resendWindowMs: 15 * MINUTE,
    resendCooldownMs: 60 * SECOND,
  },
  passwordReset: {
    linkLifetimeMs: 30 * MINUTE,
    // At most one reset email per account in this period, whichever IPs ask for it,
    // so nobody can flood someone's inbox.
    emailCooldownMs: 5 * MINUTE,
  },
};

// Every failure response takes at least this long, so timing cannot reveal accounts.
export const MIN_RESPONSE_MS = {
  loginFailure: 800,
  forgotPassword: 800,
};

// Size limits (denial of service).
export const SIZE_LIMITS = {
  formBody: "100kb",
  // Recipe form fields: up to 100 ingredients + 100 steps + the other fields.
  formFields: 230,
  imageBytes: 5 * 1024 * 1024,
  extraImages: 10,
  searchTermLength: 100,
  commentLength: 1000,
};

export const PAGE_SIZES = {
  recipes: 12,
  comments: 10,
};
