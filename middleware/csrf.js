import crypto from "node:crypto";

// CSRF protection (our own version, replaces the deprecated csurf package). Three layers: a
// SameSite=Strict cookie, a per-session token on state-changing requests, and an Origin check.
// A failed check goes to the error handler as EBADCSRFTOKEN (403).

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

// Anonymous visitors only get a token on pages with a form, so bots cannot fill the session table.
const ANONYMOUS_FORM_PAGES = [/^\/login$/, /^\/signup$/, /^\/forgot-password$/, /^\/reset-password\//];
function needsToken(req) {
  return Boolean(
    req.session?.user || req.session?.csrfToken ||
    (typeof req.path === "string" && ANONYMOUS_FORM_PAGES.some((page) => page.test(req.path)))
  );
}

function tokenFor(req) {
  if (!req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString("base64url");
  }
  return req.session.csrfToken;
}

// Constant-time comparison.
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
  // Views use req.csrfToken(); it is also set on res.locals for forms shown again after an upload.
  req.csrfToken = () => tokenFor(req);
  const safe = SAFE_METHODS.has(req.method);
  if (res && res.locals) res.locals.csrfToken = !safe || needsToken(req) ? tokenFor(req) : "";

  if (safe) return next();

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
