import express from "express";
import path, { dirname } from "path";
import { fileURLToPath } from "url";
import { connectDB, db } from "./db/connect.js";
import "dotenv/config";
import session from "express-session";
import pgSession from "connect-pg-simple";
import authRoutes from "./routes/auth.js";
import pageRoutes, { UPLOAD_DIR } from "./routes/pages.js";
import fs from "fs";
import helmet from "helmet";
import { validateSession } from "./middleware/sessionIntegrity.js";
import { csrfProtection } from "./middleware/csrf.js";
import { openDisplayName } from "./utils/crypto.js";
import { createRateLimiter, setRateLimitReporter } from "./middleware/rateLimit.js";
import { sendErrorPage } from "./utils/errorPage.js";
import { RATE_LIMITS, SIZE_LIMITS, SERVER_TIMEOUTS } from "./config/securityLimits.js";
import { logSecurityEvent } from "./utils/securityLog.js";
import { startMaintenance } from "./utils/maintenance.js";
import { helmetOptions, sessionCookie } from "./config/securityHeaders.js";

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
// Absolute paths, so it works from any folder.
app.set("views", path.join(__dirname, "views"));

// Log the first rate-limit rejection per client per window.
setRateLimitReporter((req, name) => logSecurityEvent(db, `rate_limited_${name}`, req, req.session?.user?.id ?? null));
app.use(express.urlencoded({ extended: true, limit: SIZE_LIMITS.formBody }));
app.use(helmet(helmetOptions()));

// Per-IP limit on every request, including static files.
app.use(createRateLimiter(RATE_LIMITS.allRequests));

// After Helmet, so static files get the security headers too (nosniff).
app.use(express.static(path.join(__dirname, "public"), {
  dotfiles: "ignore",
  index: false
}));

// General per-IP limit on page requests. After the static files, so CSS and images do not use it up.
app.use(createRateLimiter(RATE_LIMITS.global));

// Do not cache generated pages (the Back button after logout could show a logged-in page).
app.use((req, res, next) => {
  res.set("Cache-Control", "no-store");
  next();
});

const uploadDir = path.join(__dirname, "public", "uploads");
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

connectDB();

// Behind a proxy (Render, nginx) the app sees the proxy's address, so Secure cookies and client
// IPs break. Set TRUST_PROXY to the number of proxies (usually 1). "true" is refused because it
// lets any client fake its IP.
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
    createTableIfMissing: true,
    // Expired sessions are deleted every 15 minutes (the store's default, set here on purpose).
    pruneSessionInterval: 15 * 60
  }),
  secret: process.env.SESSION_SECRET,
  name: "foodblog.sid",
  saveUninitialized: false,
  resave: false,
  cookie: sessionCookie()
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
  // Decrypted for this response only; the session holds the encrypted name. Old sessions have none.
  res.locals.displayName = req.session.user?.name
    ? openDisplayName(req.session.user.name, Buffer.from(process.env.ENCRYPTION_KEY, "hex"))
    : { firstname: "", lastname: "" };
  // Usually already set by csrfProtection; the upload routes run it later, after Multer.
  res.locals.csrfToken ??= "";
  // Upload limits shown on the recipe form and checked by its script before sending.
  res.locals.uploadLimits = { maxMb: SIZE_LIMITS.imageBytes / 1024 / 1024, extraImages: SIZE_LIMITS.extraImages };
  next();
});

app.use("/", pageRoutes);
app.use("/", authRoutes);

// Anything else is a plain 404 (no stack traces or framework names).
app.use((req, res) => {
  sendErrorPage(res, 404, "Page not found", "We could not find the page you were looking for.");
});

app.use((err, req, res, next) => {
  if (err.code === "EBADCSRFTOKEN") {
    logSecurityEvent(db, "csrf_rejected", req, req.session?.user?.id ?? null);
    return sendErrorPage(res, 403, "Page expired", "This page has expired. Please go back, refresh it and try again.");
  }

  if (err.type === "entity.too.large") {
    return sendErrorPage(res, 413, "Too large", "That request is too large.");
  }

  if (err.type === "entity.parse.failed" || err.status === 400) {
    return sendErrorPage(res, 400, "Bad request", "That request could not be understood.");
  }

  console.error("Unhandled application error:", err);
  return sendErrorPage(res, 500, "Something went wrong", "An unexpected error occurred. Please try again later.");
});

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  const server = app.listen(PORT, () => {
    console.log(`Listening on port ${PORT}`);
  });
  // Hourly clean-up of expired codes, old logs and unused upload files. Only when run as the
  // server, so tests that import the app do not start it.
  startMaintenance(db, UPLOAD_DIR);
  // Close connections that send headers or a body too slowly (Slowloris).
  server.headersTimeout = SERVER_TIMEOUTS.headersTimeout;
  server.requestTimeout = SERVER_TIMEOUTS.requestTimeout;
  server.keepAliveTimeout = SERVER_TIMEOUTS.keepAliveTimeout;
}

export default app;
