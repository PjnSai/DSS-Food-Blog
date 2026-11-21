// Small in-memory rate limiter (written for this project, no external package).
// Counts requests per key (the client IP by default) inside a fixed time window and
// answers 429 once the limit is passed. State lives in this process only, which is
// right for one server (localhost or a single small deployment). Several servers
// would need a shared store such as the existing PostgreSQL database.
const MAX_KEYS = 50000;

export function createRateLimiter({ windowMs, max, message = "Too many requests. Please try again later." }) {
  const hits = new Map(); // key -> { count, resetAt }

  const sweep = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of hits) {
      if (entry.resetAt <= now) hits.delete(key);
    }
  }, 60 * 1000);
  sweep.unref(); // never keep the process alive just for cleanup

  return function rateLimiter(req, res, next) {
    const now = Date.now();
    const key = req.ip;
    let entry = hits.get(key);

    if (!entry || entry.resetAt <= now) {
      // Bound memory: if the table is full, drop the oldest entry first.
      if (hits.size >= MAX_KEYS) hits.delete(hits.keys().next().value);
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }

    entry.count += 1;
    const remaining = Math.max(0, max - entry.count);
    res.set("RateLimit-Limit", String(max));
    res.set("RateLimit-Remaining", String(remaining));

    if (entry.count > max) {
      res.set("Retry-After", String(Math.ceil((entry.resetAt - now) / 1000)));
      return res.status(429).send(message);
    }
    return next();
  };
}
