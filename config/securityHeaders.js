// Helmet and session cookie settings, kept here so the tests can check them.

// Content-Security-Policy: scripts only from this site and one pinned Bootstrap file, no
// inline scripts. frame-ancestors and X-Frame-Options stop clickjacking.
export const BOOTSTRAP_JS = "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/js/bootstrap.bundle.min.js";
export const BOOTSTRAP_CSS = "https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css";
export function helmetOptions({ production = process.env.NODE_ENV === "production" } = {}) {
  return {
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", BOOTSTRAP_JS],
        styleSrc: ["'self'", BOOTSTRAP_CSS, "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'"],
        frameSrc: ["https://www.youtube.com", "https://youtube.com"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        ...(production ? { upgradeInsecureRequests: [] } : {})
      }
    },
    frameguard: { action: "deny" },
    referrerPolicy: { policy: "strict-origin-when-cross-origin" }
  };
}

// Session cookie: httpOnly, SameSite=Strict, Secure in production, expires after an hour.
export function sessionCookie({ production = process.env.NODE_ENV === "production" } = {}) {
  return {
    httpOnly: true,
    secure: production,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60
  };
}
