import { ACCOUNT_LIMITS } from "../config/securityLimits.js";
import { logSecurityEvent } from "./securityLog.js";

// Counts failed one-time codes (from the otp_logs audit table) and locks the account once
// the limit is reached. Only failures since the last successful code or password reset
// count (and only within the time window), so an unlocked account starts again from zero.
// A failed code means the password was already correct, so the lock stays until the
// password is reset. Returns true if the account is now locked.
export async function lockOnRepeatedOtpFailures(db, userId, req, limits = ACCOUNT_LIMITS.otp) {
  const result = await db.query(
    `SELECT COUNT(*) AS failures FROM otp_logs
     WHERE user_id = $1 AND action = 'failed'
       AND created_at > GREATEST(
         NOW() - make_interval(secs => $2),
         COALESCE((SELECT MAX(created_at) FROM otp_logs
                   WHERE user_id = $1 AND action IN ('success', 'password_reset')), '-infinity'))`,
    [userId, limits.lockWindowMs / 1000]
  );
  if (Number(result.rows[0].failures) >= limits.lockAfterFailures) {
    await db.query("UPDATE users SET is_locked = true WHERE user_id = $1", [userId]);
    await logSecurityEvent(db, "otp_account_locked", req, userId);
    return true;
  }
  return false;
}
