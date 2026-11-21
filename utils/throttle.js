// Per-account throttling rules, kept as small pure functions so they can be unit tested
// without a database. Values come from config/securityLimits.js.
import { ACCOUNT_LIMITS } from "../config/securityLimits.js";

// Failed password attempts that still count: the count is forgotten after a quiet period.
export function recentPasswordFailures(failedAttempts, lastFailedMs, nowMs, limits = ACCOUNT_LIMITS.password) {
  if (!lastFailedMs || nowMs - lastFailedMs > limits.resetAfterMs) return 0;
  return failedAttempts || 0;
}

// How long the next attempt must wait after `failures` wrong passwords:
// 0 for the first few, then firstDelay, doubling each time, up to maxDelay.
export function passwordWaitMs(failures, limits = ACCOUNT_LIMITS.password) {
  if (failures < limits.freeAttempts) return 0;
  return Math.min(limits.firstDelayMs * 2 ** (failures - limits.freeAttempts), limits.maxDelayMs);
}

// True while the account must still wait before another password attempt.
export function isPasswordThrottled(failures, lastFailedMs, nowMs, limits = ACCOUNT_LIMITS.password) {
  const waitMs = passwordWaitMs(failures, limits);
  return waitMs > 0 && nowMs - lastFailedMs < waitMs;
}

// True if a reset email went to this account within the cooldown. The reset token's
// expiry time shows when it was issued (issued = expiry - link lifetime).
export function resetEmailRecentlySent(tokenExpiry, nowMs, limits = ACCOUNT_LIMITS.passwordReset) {
  if (!tokenExpiry) return false;
  const issuedAt = new Date(tokenExpiry).getTime() - limits.linkLifetimeMs;
  return nowMs - issuedAt < limits.emailCooldownMs;
}

// Decides whether another one-time code may be sent. Returns the updated window state.
export function checkOtpResend({ windowStarted, resends, lastSentMs, nowMs }, limits = ACCOUNT_LIMITS.otp) {
  let start = windowStarted || nowMs;
  let count = resends || 0;
  if (nowMs - start > limits.resendWindowMs) {
    start = nowMs;
    count = 0;
  }
  if (count >= limits.resendsPerWindow) {
    return { allowed: false, reason: "too_many", windowStarted: start, resends: count };
  }
  if (lastSentMs && nowMs - lastSentMs < limits.resendCooldownMs) {
    const waitSeconds = Math.ceil((limits.resendCooldownMs - (nowMs - lastSentMs)) / 1000);
    return { allowed: false, reason: "cooldown", waitSeconds, windowStarted: start, resends: count };
  }
  return { allowed: true, windowStarted: start, resends: count };
}
