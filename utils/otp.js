import crypto from "node:crypto";

// 6-digit one-time code from crypto.randomInt (never Math.random). The first digit is never 0,
// so the code is always six characters.
export function generateOtp() {
  return crypto.randomInt(100000, 1000000).toString();
}

// Only exactly six digits are compared.
export const isOtpFormat = (value) => typeof value === "string" && /^\d{6}$/.test(value);
