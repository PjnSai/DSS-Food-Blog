// Per-account throttling rules as small pure functions (easy to unit test).
import { ACCOUNT_LIMITS } from "../config/securityLimits.js";

// Failed attempts that still count (the count resets after a quiet period).
export function recentPasswordFailures(failedAttempts, lastFailedMs, nowMs, limits = ACCOUNT_LIMITS.password) {
  if (!lastFailedMs || nowMs - lastFailedMs > limits.resetAfterMs) return 0;
  return failedAttempts || 0;
}

// How long the next attempt must wait: none at first, then doubling up to the maximum.
export function passwordWaitMs(failures, limits = ACCOUNT_LIMITS.password) {
  if (failures < limits.freeAttempts) return 0;
  return Math.min(limits.firstDelayMs * 2 ** (failures - limits.freeAttempts), limits.maxDelayMs);
}

// True while the account must still wait.
export function isPasswordThrottled(failures, lastFailedMs, nowMs, limits = ACCOUNT_LIMITS.password) {
  const waitMs = passwordWaitMs(failures, limits);
  return waitMs > 0 && nowMs - lastFailedMs < waitMs;
}

// True if a reset email was sent within the cooldown (issue time = token expiry minus lifetime).
export function resetEmailRecentlySent(tokenExpiry, nowMs, limits = ACCOUNT_LIMITS.passwordReset) {
  if (!tokenExpiry) return false;
  const issuedAt = new Date(tokenExpiry).getTime() - limits.linkLifetimeMs;
  return nowMs - issuedAt < limits.emailCooldownMs;
}

// Whether another one-time code may be sent. Returns the new window state.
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
