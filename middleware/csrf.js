import crypto from "node:crypto";

// CSRF protection written for this project (replaces the deprecated "csurf" package).
// Three layers work together:
//  1. SameSite=Strict on the session cookie (set in index.js), so browsers do not send
//     the cookie on cross-site requests at all.
//  2. A synchroniser token: one random value per session, put in a hidden form field and
//     required on every state-changing request. A forged page cannot read it.
//  3. An Origin check: if the browser says the request came from another site, refuse it.
// An invalid request reaches the shared error handler as EBADCSRFTOKEN (HTTP 403).

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function tokenFor(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString("base64url");
  }
  return req.session.csrfToken;
}

// Constant-time comparison, so the token cannot be guessed from response timing.
function sameValue(a, b) {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

function rejection(message) {
  const err = new Error(message);
  err.code = "EBADCSRFTOKEN";
  err.status = 403;
  return err;
}

export function csrfProtection(req, res, next) {
  // Views call req.csrfToken() to put the token in their forms. It is also put straight
  // into the view data, so a form re-shown after an upload route still carries it.
  req.csrfToken = () => tokenFor(req);
  if (res && res.locals) res.locals.csrfToken = tokenFor(req);

  if (SAFE_METHODS.has(req.method)) return next();

  const origin = req.get("Origin");
  if (origin) {
    let originHost = null;
    try {
      originHost = new URL(origin).host;
    } catch {
      /* an unreadable Origin (including "null") is treated as cross-site */
    }
    if (originHost !== req.get("Host")) {
      return next(rejection("Cross-site request refused."));
    }
  }

  const supplied = req.body?._csrf || req.get("X-CSRF-Token");
  const expected = req.session?.csrfToken;
  if (typeof supplied !== "string" || !supplied || !expected || !sameValue(supplied, expected)) {
    return next(rejection("CSRF token missing or invalid."));
  }
  return next();
}
