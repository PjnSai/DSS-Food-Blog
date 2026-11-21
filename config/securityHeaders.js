// HTTP security headers (Helmet) and session cookie settings, kept here so the tests can
// check the exact settings the app uses.

// Content-Security-Policy: second line of defence against XSS. Only this site and the
// CDNs the pages already use may supply scripts and styles; inline scripts and inline
// event handlers are not allowed (page scripts live in /public/js). frame-ancestors and
// X-Frame-Options stop other sites framing this one (clickjacking).
export function helmetOptions({ production = process.env.NODE_ENV === "production" } = {}) {
  return {
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "https://cdn.jsdelivr.net"],
        styleSrc: ["'self'", "https://cdn.jsdelivr.net", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:"],
        connectSrc: ["'self'", "https://cdn.jsdelivr.net"],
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

// Session cookie: not readable by page scripts (httpOnly), never sent on cross-site
// requests (SameSite=Strict), HTTPS-only in production, and expires after an hour.
export function sessionCookie({ production = process.env.NODE_ENV === "production" } = {}) {
  return {
    httpOnly: true,
    secure: production,
    sameSite: "strict",
    maxAge: 1000 * 60 * 60
  };
}
