// Regular clean-up of data the app no longer needs: expired codes and reset links, old log rows
// and uploaded files that no recipe uses. Expired sessions are removed by the session store
// (connect-pg-simple prunes them every 15 minutes). Rate-limit counters clear themselves.
import fs from "node:fs";
import path from "node:path";
import { RETENTION } from "../config/securityLimits.js";

// Only names the upload code creates; anything else in the folder is never touched.
const UPLOAD_NAME = /^recipe_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.upload(\.(jpg|png|gif|webp))?$/;

export async function removeExpiredRows(db, retention = RETENTION) {
  const otps = await db.query("DELETE FROM otps WHERE otp_expires < NOW()");
  const resetLinks = await db.query(
    "UPDATE users SET reset_token = NULL, reset_token_expiry = NULL WHERE reset_token_expiry < NOW()"
  );
  const otpLogs = await db.query(
    "DELETE FROM otp_logs WHERE created_at < NOW() - make_interval(days => $1)", [retention.otpLogsDays]
  );
  const events = await db.query(
    "DELETE FROM security_events WHERE created_at < NOW() - make_interval(days => $1)", [retention.securityEventsDays]
  );
  return { otps: otps.rowCount, resetLinks: resetLinks.rowCount, otpLogs: otpLogs.rowCount, securityEvents: events.rowCount };
}

// Deletes upload files older than maxAgeMs that no recipe refers to. Younger files are left,
// so a recipe that is being saved right now never loses its images.
export async function removeOrphanUploads(db, dir, { maxAgeMs = RETENTION.orphanUploadMs, now = Date.now() } = {}) {
  let names;
  try {
    names = fs.readdirSync(dir).filter((name) => UPLOAD_NAME.test(name));
  } catch {
    return [];
  }
  const old = names.filter((name) => {
    try {
      return now - fs.statSync(path.join(dir, name)).mtimeMs > maxAgeMs;
    } catch {
      return false;
    }
  });
  if (!old.length) return [];

  const used = await db.query(
    "SELECT main_image AS name FROM recipes UNION SELECT unnest(extra_images) FROM recipes"
  );
  const inUse = new Set(used.rows.map((r) => r.name));
  const removed = [];
  for (const name of old) {
    if (inUse.has(name)) continue;
    try {
      fs.unlinkSync(path.join(dir, name));
      removed.push(name);
    } catch {
      /* already gone */
    }
  }
  return removed;
}

export async function runMaintenance(db, uploadDir, retention = RETENTION) {
  try {
    await removeExpiredRows(db, retention);
    await removeOrphanUploads(db, uploadDir, { maxAgeMs: retention.orphanUploadMs });
  } catch (err) {
    // A failed clean-up is retried next time; it must never stop the app.
    console.error("Clean-up failed:", err.message);
  }
}

// Runs once now and then every interval. The timer never keeps the process alive on its own.
export function startMaintenance(db, uploadDir, retention = RETENTION) {
  runMaintenance(db, uploadDir, retention);
  const timer = setInterval(() => runMaintenance(db, uploadDir, retention), retention.intervalMs);
  timer.unref();
  return timer;
}
