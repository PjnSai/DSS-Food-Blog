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
app.use(express.static("public", {
  dotfiles: "ignore",
  index: false
}));
app.use(helmet({
  contentSecurityPolicy: false,
  frameguard: { action: "deny" },
  referrerPolicy: { policy: "strict-origin-when-cross-origin" }
}));

const uploadDir = path.join(__dirname, "public", "uploads");
if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

connectDB();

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
    return res.status(403).send("CSRF token invalid or expired.");
  }

  if (err.type === "entity.too.large") {
    return res.status(413).send("Request is too large.");
  }

  console.error("Unhandled application error:", err);
  return res.status(500).send("An unexpected server error occurred.");
});

if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))) {
  app.listen(PORT, () => {
    console.log(`Listening on port ${PORT}`);
  });
}

export default app;
