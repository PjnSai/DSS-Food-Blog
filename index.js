import express from "express";
import path, { dirname } from "path";
import { fileURLToPath } from "url";
import { connectDB, db } from "./db/connect.js";
import "dotenv/config";
import session from "express-session";
import pgSession from "connect-pg-simple";
import authRoutes from "./routes/auth.js";
import pageRoutes from "./routes/pages.js";
import fs from "fs";
import helmet from "helmet";
import { validateSession } from "./middleware/sessionIntegrity.js";
import { csrfProtection } from "./middleware/csrf.js";
import { openDisplayName } from "./utils/crypto.js";
import { createRateLimiter } from "./middleware/rateLimit.js";
import { logSecurityEvent } from "./utils/securityLog.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT) || 3000;
const PgSession = pgSession(session);

function requireEnvironment() {
  const required = [
    "DB_USER", "DB_HOST", "DB_NAME", "DB_PASSWORD", "DB_PORT",
    "SESSION_SECRET", "PEPPER", "ENCRYPTION_KEY"
  ];

  for (const name of required) {
    if (!process.env[name]) {
      throw new Error(`Missing ${name} in environment variables.`);
    }
  }

  if (Buffer.from(process.env.ENCRYPTION_KEY, "hex").length !== 32) {
    throw new Error("ENCRYPTION_KEY must contain exactly 32 bytes encoded as hexadecimal.");
  }

  if (process.env.SESSION_SECRET.length < 32) {
    throw new Error("SESSION_SECRET must be at least 32 characters long.");
  }

  if (process.env.PEPPER.length < 16) {
    throw new Error("PEPPER must be at least 16 characters long.");
  }
}

requireEnvironment();

app.set("view engine", "ejs");
app.use(express.urlencoded({ extended: true, limit: "100kb" }));
// Content-Security-Policy: second line of defence against XSS. Only this site and the
// two CDNs the pages already use may supply scripts and styles; inline scripts and
// inline event handlers are not allowed (page scripts live in /public/js).
const isProduction = process.env.NODE_ENV === "production";
app.use(helmet({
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
      ...(isProduction ? { upgradeInsecureRequests: [] } : {})
    }
  },
  frameguard: { action: "deny" },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" }
}));

// Static files come after Helmet so images and scripts also get the security headers
// (nosniff stops an uploaded file being treated as a script or page).
app.use(express.static("public", {
  dotfiles: "ignore",
  index: false
}));

// Denial of service: a general per-IP limit on every page request. It sits after the
// static files so loading a page's CSS and images does not use it up. Login, signup,
// search and recipe writes also have tighter limits of their own.
app.use(createRateLimiter({ windowMs: 60 * 1000, max: 300 }));

// Pages are generated per user, so browsers and proxies must not keep copies. Without
// this, the Back button after logging out can show a logged-in page from the cache.
app.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

const uploadDir = path.join(__dirname, "public", "uploads");
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

connectDB();

// Behind a hosting proxy (Render, Heroku, nginx...) the app only sees the proxy's address
// and thinks the connection is plain HTTP, so Secure cookies and client IPs break. Set
// TRUST_PROXY to the number of proxies in front of the app (usually 1). Leave it unset on
// localhost. "true" is refused because it lets any client fake its IP address.
if (process.env.TRUST_PROXY) {
  const hops = Number(process.env.TRUST_PROXY);
  if (!Number.isInteger(hops) || hops < 1) {
    throw new Error("TRUST_PROXY must be a whole number of proxies, such as 1.");
  }
  app.set("trust proxy", hops);
} else if (process.env.NODE_ENV === "production") {
  console.warn("NODE_ENV=production without TRUST_PROXY: behind a TLS-terminating proxy, Secure session cookies will not be set.");
}

app.use(session({
  store: new PgSession({
    pool: db,
    tableName: "session",
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  name: "foodblog.sid",
  saveUninitialized: false,
  resave: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    maxAge: 1000 * 60 * 60
  }
}));

app.use(validateSession);

// Multipart recipe requests must be parsed by Multer before csurf can read
// the token from req.body. All other requests use the shared csurf middleware.
app.use((req, res, next) => {
  const multipartPost =
    req.method === "POST" &&
    (req.path === "/submit-recipe" || /^\/recipe\/[^/]+\/edit$/.test(req.path));

  if (multipartPost) return next();
  return csrfProtection(req, res, next);
});

app.use((req, res, next) => {
  res.locals.session = req.session;
  // Decrypted only for this response; the session store only holds the encrypted name.
  res.locals.displayName = req.session.user?.name
    ? openDisplayName(req.session.user.name, Buffer.from(process.env.ENCRYPTION_KEY, "hex"))
    : null;
  try {
    res.locals.csrfToken = req.csrfToken();
  } catch {
    res.locals.csrfToken = "";
  }
  next();
});

app.use("/", pageRoutes);
app.use("/", authRoutes);

app.use((err, req, res, next) => {
  if (err.code === "EBADCSRFTOKEN") {
    logSecurityEvent(db, "csrf_rejected", req, req.session?.user?.id ?? null);
    return res.status(403).send("CSRF token invalid or expired.");
  }

  if (err.type === "entity.too.large") {
    return res.status(413).send("Request is too large.");
  }

  console.error("Unhandled application error:", err);
  return res.status(500).send("An unexpected server error occurred.");
});

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const server = app.listen(PORT, () => {
    console.log(`Listening on port ${PORT}`);
  });
  // Slow-request (Slowloris-style) protection: connections that dribble headers or a body
  // for too long are closed instead of holding a socket open.
  server.headersTimeout = 15 * 1000;
  server.requestTimeout = 60 * 1000;
  server.keepAliveTimeout = 5 * 1000;
}

export default app;
