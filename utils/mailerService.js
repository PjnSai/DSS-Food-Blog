import nodemailer from "nodemailer";
import { escapeHTML } from "./sanitize.js";

const transporter = nodemailer.createTransport({
  service: "Gmail",
  // Do not hold a login request open if the mail server is slow.
  connectionTimeout: 10000,
  greetingTimeout: 10000,
  socketTimeout: 15000,
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

// Send a One-Time Password (OTP) email to the user.
export async function sendOtpEmail(to, firstName, otpCode) {
  const html = `
    <p>Hello ${escapeHTML(firstName)},</p>
    <p>Your OTP is: <strong>${otpCode}</strong></p>
    <p>This code will expire in 5 minutes.</p>
  `;

  return transporter.sendMail({
    to,
    subject: "Your One-Time Password (OTP)",
    html
  });
}

// Send a password reset link email to the user.
export async function sendPasswordResetEmail(to, firstName, resetLink) {
  const html = `
    <p>Hello ${escapeHTML(firstName)},</p>
    <p>You requested to reset your password. Click the link below to proceed:</p>
    <a href="${resetLink}">${resetLink}</a>
    <p>If you didn’t request this, you can safely ignore this email.</p>
  `;

  return transporter.sendMail({
    to,
    subject: "Reset Your Password",
    html
  });
}
