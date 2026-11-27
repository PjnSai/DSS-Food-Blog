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

// The email bodies are built separately so tests can check them without sending anything.
// Names are escaped because they are typed by users; the code and link are made by the server.
export function otpEmail(firstName, otpCode) {
  return {
    subject: "Your One-Time Password (OTP)",
    html: `
    <p>Hello ${escapeHTML(firstName)},</p>
    <p>Your OTP is: <strong>${otpCode}</strong></p>
    <p>This code will expire in 5 minutes.</p>
  `
  };
}

export function passwordResetEmail(firstName, resetLink) {
  return {
    subject: "Reset Your Password",
    html: `
    <p>Hello ${escapeHTML(firstName)},</p>
    <p>You requested to reset your password. Click the link below to proceed:</p>
    <a href="${resetLink}">${resetLink}</a>
    <p>If you didn’t request this, you can safely ignore this email.</p>
  `
  };
}

// Send a One-Time Password (OTP) email to the user.
export async function sendOtpEmail(to, firstName, otpCode) {
  return transporter.sendMail({ to, ...otpEmail(firstName, otpCode) });
}

// Send a password reset link email to the user.
export async function sendPasswordResetEmail(to, firstName, resetLink) {
  return transporter.sendMail({ to, ...passwordResetEmail(firstName, resetLink) });
}
