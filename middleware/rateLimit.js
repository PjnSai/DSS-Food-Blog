// Small in-memory rate limiter: counts requests per client IP in a fixed window and answers 429
// over the limit. Counts live in this process only, so several servers would need a shared store.
import { sendErrorPage } from "../utils/errorPage.js";

const MAX_KEYS = 50000;

// Called once per client per window, on its first rejected request, so rejections are logged
// without a database write for each one.
let reporter = null;
export function setRateLimitReporter(fn) { reporter = fn; }

// One client key per IP. IPv6 clients are grouped by their /64 network, because one device or
// household can use billions of addresses in its /64 and would otherwise dodge the limit
// (OWASP rate-limiting guidance). IPv4-mapped IPv6 addresses count as the IPv4 address.
export function clientKey(ip) {
  if (typeof ip !== "string" || !ip.includes(":")) return ip;
  if (/^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(ip)) return ip.slice(7);
  const [head, tail = ""] = ip.split("::");
  const front = head ? head.split(":") : [];
  const back = tail ? tail.split(":") : [];
  const groups = ip.includes("::")
    ? [...front, ...Array(Math.max(0, 8 - front.length - back.length)).fill("0"), ...back]
    : front;
  return groups.slice(0, 4).map((g) => g.toLowerCase().padStart(4, "0")).join(":") + "::/64";
}

// Key for per-account limits. Place these limiters after ensureAuthenticated; a request with no
// logged-in user falls back to its address.
export function accountKey(req) {
  const user = req.session?.user;
  return user?.id != null ? `account:${user.id}:${user.slug}` : clientKey(req.ip);
}

export function createRateLimiter({ name = "unnamed", windowMs, max, message = "Too many requests. Please try again later.", key: keyOf = (req) => clientKey(req.ip) }) {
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
    const key = keyOf(req);
    let entry = hits.get(key);

    if (!entry || entry.resetAt <= now) {
      // If the table is full, drop the oldest entry.
      if (hits.size >= MAX_KEYS) hits.delete(hits.keys().next().value);
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }

    entry.count += 1;
    const remaining = Math.max(0, max - entry.count);
    res.set("RateLimit-Limit", String(max));
    res.set("RateLimit-Remaining", String(remaining));

    if (entry.count > max) {
      if (!entry.reported) {
        entry.reported = true;
        try { reporter?.(req, name); } catch { /* logging must never break the response */ }
      }
      res.set("Retry-After", String(Math.ceil((entry.resetAt - now) / 1000)));
      return sendErrorPage(res, 429, "Too many requests", message);
    }
    return next();
  };
}
