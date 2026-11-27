import express from "express";
import "dotenv/config";
import { db } from "../db/connect.js";
import {cleanup, validateSignupInput, delay, isValidPassword, passwordRequirementsMessage } from "../utils/validation.js";
import bcrypt from "bcrypt";
import crypto from "node:crypto";
import slugify from "slugify";
import { isPwned } from "../utils/checkPwnedPassword.js";
import { encryptInfo, decryptInfo, hashPassword, verifyPassword, sealDisplayName } from "../utils/crypto.js";
import { logOtpAction } from "../utils/logOtpAction.js";
import { sendPasswordResetEmail, sendOtpEmail } from "../utils/mailerService.js";
import { sendErrorPage } from "../utils/errorPage.js";
import { createRateLimiter } from "../middleware/rateLimit.js";
import { generateOtp, isOtpFormat } from "../utils/otp.js";
import { RATE_LIMITS, ACCOUNT_LIMITS, MIN_RESPONSE_MS } from "../config/securityLimits.js";
import { logSecurityEvent } from "../utils/securityLog.js";
import { lockOnRepeatedOtpFailures } from "../utils/otpLock.js";
import { recentPasswordFailures, isPasswordThrottled, resetEmailRecentlySent, checkOtpResend } from "../utils/throttle.js";


const router = express.Router();

// Per-IP limits (values in config/securityLimits.js).
const loginLimiter = createRateLimiter(RATE_LIMITS.login);
const signupLimiter = createRateLimiter(RATE_LIMITS.signup);
const forgotLimiter = createRateLimiter(RATE_LIMITS.forgotPassword);
const resetLimiter = createRateLimiter(RATE_LIMITS.resetPassword);

// Same text for every login failure, so nothing reveals whether an account exists.
const LOGIN_FAILED = "Login failed; invalid email or password. If you have forgotten your password, use 'Forgot password'.";
class LoginError extends Error {}
// Every failed login takes at least this long, so timing reveals nothing.
const MIN_LOGIN_FAILURE_MS = MIN_RESPONSE_MS.loginFailure;

// Used to spend the same bcrypt time when the email is unknown.
let dummyHashPromise;
const getDummyHash = () => (dummyHashPromise ||= hashPassword("not-a-real-password"));


// Throttle and lock rules: utils/throttle.js and utils/otpLock.js.
const OTP_LIFETIME_MS = ACCOUNT_LIMITS.otp.codeLifetimeMs;
const ACCOUNT_LOCKED = "Your account has been locked after repeated incorrect one-time codes. Please use 'Forgot password' to reset your password and unlock it.";
const MAX_OTP_ATTEMPTS = ACCOUNT_LIMITS.otp.attemptsPerLogin;



// Checks if there is an encryption key
if (!process.env.ENCRYPTION_KEY) {
  throw new Error("Missing ENCRYPTION_KEY in environment variables.");
}
const encryptionKey = Buffer.from(process.env.ENCRYPTION_KEY, "hex");
if (encryptionKey.length !== 32) {
  throw new Error("ENCRYPTION_KEY must contain exactly 32 bytes encoded as hexadecimal.");
}

// Render login page
router.get("/login", (req, res) => {
    const timeout = req.query.timeout;
    res.render("login.ejs", {error: null, timeout, integrity: req.query.integrity, registered: req.query.registered, reset: req.query.reset, step: "credentials", email: null});
});
  
// Handle login submission
router.post("/login", loginLimiter, async (req, res) => {
  let { email, password, otp, step, resend } = req.body;
  const startedAt = Date.now();

  try {
    await db.query("DELETE FROM otps WHERE otp_expires < NOW()"); // Clean up expired OTPs

    if (step === "otp") {
      const pendingUser = req.session.pendingUser;

      if(!pendingUser){
        return res.render("login.ejs", {
          error: "Invalid OTP or session expired.",
          step: "credentials",
          email
        });
      }

      const result = await db.query("SELECT * FROM users WHERE user_id = $1", [pendingUser.id]);

      if (result.rows.length === 0){
        return res.render("login.ejs", {
          error: "Invalid OTP or session expired.",
          step: "credentials",
          email
        });
      }

      // Personal data stays out of the session; decrypt from the database when needed.
      const row = result.rows[0];
      const user = {
        ...row,
        decrypted: decryptInfo({
          firstname: row.first_name,
          lastname: row.last_name,
          email: row.email,
          phone: row.phone
        }, encryptionKey)
      };

      // The lock is checked here too, in case the account was locked after the password step.
      if (user.is_locked) {
        await logSecurityEvent(db, "login_locked_account", req, user.user_id);
        await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
        delete req.session.pendingUser;
        return res.render("login.ejs", { error: ACCOUNT_LOCKED, step: "credentials", email: null });
      }

      if (resend === "true") {
        const recentOtp = await db.query(
          "SELECT created_at FROM otps WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
          [user.user_id]
        );
        const resendCheck = checkOtpResend({
          windowStarted: req.session.otpResendWindowStarted,
          resends: req.session.otpResends,
          lastSentMs: recentOtp.rows[0] ? new Date(recentOtp.rows[0].created_at).getTime() : null,
          nowMs: Date.now()
        });
        req.session.otpResendWindowStarted = resendCheck.windowStarted;
        req.session.otpResends = resendCheck.resends;

        if (!resendCheck.allowed) {
          return res.render("login.ejs", {
            email,
            step: "otp",
            error: resendCheck.reason === "cooldown"
              ? `Please wait ${resendCheck.waitSeconds} seconds before resending.`
              : "Too many OTP requests. Please restart the login process later."
          });
        }

        const otpCode = generateOtp();
        const expiry = new Date(Date.now() + OTP_LIFETIME_MS);
        const hashedOtp = await bcrypt.hash(otpCode, 10);

        await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
        await db.query(
          "INSERT INTO otps (user_id, otp_code, otp_expires) VALUES ($1, $2, $3)",
          [user.user_id, hashedOtp, expiry]
        );

        req.session.otpResends = (req.session.otpResends || 0) + 1;
        await logOtpAction(db, user.user_id, "resend", req);
        await sendOtpEmail(user.decrypted.email, user.decrypted.firstname, otpCode);

        return res.render("login.ejs", {
          email,
          step: "otp",
          message: "New OTP sent. Please check your email."
        });
      }

      // Verify OTP. Work for one account runs behind a lock, so parallel guesses are checked one at a
      // time and the attempt cap cannot be raced.
      let outcome;
      {
        const client = await db.connect();
        try {
          await client.query("BEGIN");
          await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [`otp:${user.user_id}`]);
          const otpResult = await client.query(
            "SELECT * FROM otps WHERE user_id = $1 AND otp_expires > NOW() ORDER BY created_at DESC LIMIT 1",
            [user.user_id]
          );
          const otpRow = otpResult.rows[0];
          if (!otpRow) {
            await logOtpAction(client, user.user_id, "failed", req);
            outcome = "invalid";
          } else {
            const failed = await client.query(
              "SELECT COUNT(*) AS n FROM otp_logs WHERE user_id = $1 AND action = 'failed' AND created_at >= $2",
              [user.user_id, otpRow.created_at]
            );
            if (Number(failed.rows[0].n) >= MAX_OTP_ATTEMPTS) {
              await client.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
              outcome = "capped";
            } else if (isOtpFormat(otp) && await bcrypt.compare(otp, otpRow.otp_code)) {
              await logOtpAction(client, user.user_id, "success", req);
              await client.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
              outcome = "ok";
            } else {
              await logOtpAction(client, user.user_id, "failed", req);
              if (await lockOnRepeatedOtpFailures(client, user.user_id, req)) {
                await client.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
                outcome = "locked";
              } else if (Number(failed.rows[0].n) + 1 >= MAX_OTP_ATTEMPTS) {
                await client.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
                outcome = "capped";
              } else {
                outcome = "invalid";
              }
            }
          }
          await client.query("COMMIT");
        } catch (e) {
          try { await client.query("ROLLBACK"); } catch {}
          throw e;
        } finally {
          client.release();
        }
      }

      if (outcome !== "ok") {
        await delay(500);
        if (outcome === "locked") {
          delete req.session.pendingUser;
          return res.render("login.ejs", { error: ACCOUNT_LOCKED, step: "credentials", email: null });
        }
        if (outcome === "capped") {
          delete req.session.pendingUser;
          return res.render("login.ejs", { error: "Too many invalid OTP attempts. Please log in again.", step: "credentials", email: null });
        }
        return res.render("login.ejs", { error: "Invalid OTP or session expired.", step: "otp", email });
      }

      // Create session
      return req.session.regenerate(err => {
        // A throw here is outside the route's try/catch and would stop the whole server.
        // If the session store fails, the user starts the login again instead.
        if (err) {
          console.error("Login error: session could not be regenerated:", err.message);
          return res.render("login.ejs", { error: "Something went wrong. Please try again.", step: "credentials", email: null });
        }
        req.session.user = {
          id: user.user_id,
          slug: user.slug,
          name: sealDisplayName(user.decrypted.firstname, user.decrypted.lastname, encryptionKey)
        };
        req.session.ua = req.get("User-Agent");
        req.session.ip = req.ip; 
        delete req.session.pendingUser;
        delete req.session.otpResends;
        delete req.session.otpResendWindowStarted;
        res.redirect(`/profile/${user.slug}`);
      });
    }


    // Step 1: Check email and password
    if (typeof email !== "string" || typeof password !== "string" || !email || !password) {
      throw new LoginError("Email and password are required.");
    }

    const allUsers = await db.query("SELECT * FROM users"); // Decrypt each record to match email

    let matchedUser = null;
    for (const row of allUsers.rows) {
        try {
            const decrypted = decryptInfo({
                firstname: row.first_name,
                lastname: row.last_name,
                email: row.email,
                phone: row.phone
            }, encryptionKey);

            if (decrypted.email.trim().toLowerCase() === email.trim().toLowerCase()) {
                matchedUser = { ...row, decrypted };
  
                break;
            }
        } catch (err) {
            console.error("Decryption failed for user row:", err.message);
        }
    }

    if (!matchedUser) {
        await verifyPassword(password, await getDummyHash());
        await logSecurityEvent(db, "login_unknown_email", req);
        throw new LoginError(LOGIN_FAILED);
    }

    const user = matchedUser;

    // Progressive delay after repeated wrong passwords. Reading the counter, checking the password
    // and updating the counter happen in one transaction that locks the account row, so parallel
    // guesses cannot share an old counter. If the row is already locked, this attempt is refused
    // like a throttled one.
    let validPassword = false;
    let throttled = false;
    const attemptClient = await db.connect();
    try {
      await attemptClient.query("BEGIN");
      const current = await attemptClient.query(
        "SELECT failed_attempts, last_failed FROM users WHERE user_id = $1 FOR UPDATE SKIP LOCKED",
        [user.user_id]
      );
      if (current.rows.length === 0) {
        throttled = true;
      } else {
        const nowMs = Date.now();
        const lastFailedMs = current.rows[0].last_failed ? new Date(current.rows[0].last_failed).getTime() : 0;
        const failedAttempts = recentPasswordFailures(current.rows[0].failed_attempts, lastFailedMs, nowMs);

        if (isPasswordThrottled(failedAttempts, lastFailedMs, nowMs)) {
          // While a delay is running the password is not checked.
          throttled = true;
        } else {
          validPassword = await verifyPassword(password, user.password);
          if (validPassword) {
            await attemptClient.query(
              "UPDATE users SET failed_attempts = 0, last_failed = NULL WHERE user_id = $1",
              [user.user_id]
            );
          } else {
            await attemptClient.query(
              "UPDATE users SET failed_attempts = $1, last_failed = NOW() WHERE user_id = $2",
              [failedAttempts + 1, user.user_id]
            );
          }
        }
      }
      await attemptClient.query("COMMIT");
    } catch (err) {
      await attemptClient.query("ROLLBACK").catch(() => {});
      throw err;
    } finally {
      attemptClient.release();
    }

    if (throttled) {
      await logSecurityEvent(db, "login_throttled", req, user.user_id);
      throw new LoginError(LOGIN_FAILED);
    }
    if (!validPassword) {
      await logSecurityEvent(db, "login_failed", req, user.user_id);
      throw new LoginError(LOGIN_FAILED);
    }

    // Only someone with the correct password sees the locked message, so it cannot reveal accounts.
    if (user.is_locked) {
      await logSecurityEvent(db, "login_locked_account", req, user.user_id);
      throw new LoginError(ACCOUNT_LOCKED);
    }

    // Store pending user info for OTP step
    req.session.pendingUser = {
      id: user.user_id,
      slug: user.slug
    }

    // Replace any previous OTP and reset OTP attempt counters.
    await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
    req.session.otpResends = 0;
    req.session.otpResendWindowStarted = Date.now();

    // Generate and Send OTP
    const otpCode = generateOtp();
    const expiry = new Date(Date.now() + OTP_LIFETIME_MS);

    const hashedOtp = await bcrypt.hash(otpCode, 10);

    await db.query(
      "INSERT INTO otps (user_id, otp_code, otp_expires) VALUES ($1, $2, $3)",
      [user.user_id, hashedOtp, expiry]
    );

    await logOtpAction(db, user.user_id, "generated", req);

    await sendOtpEmail(user.decrypted.email, user.decrypted.firstname, otpCode);

    return res.render("login.ejs", {
      step: "otp",
      email,
      error: null
    });
  } catch (error) {
    console.error("Login error: ", error);
    if (error instanceof LoginError) {
      await delay(Math.max(0, MIN_LOGIN_FAILURE_MS - (Date.now() - startedAt)));
    }
    res.render("login.ejs", {
      error: error instanceof LoginError ? error.message : "Something went wrong. Please try again.",
      step: step === "otp" ? "otp" : "credentials",
      email
    });
  }
});

// Render sign up page
router.get("/signup", (req, res) => {
    res.render("signup.ejs", { passwordConf: null , error: null});
});


// Handle signup submission
router.post("/signup", signupLimiter, async (req, res) => {
    // Success takes at least this long whether or not the email was already registered.
    const startedAt = Date.now();
    try {
        let {fname, lname, email, password, passwordConf, phone} = req.body

        //Clean and normalise inputs
        fname = cleanup(fname);
        lname = cleanup(lname)
        email = email.trim()
        passwordConf = passwordConf
        phone = phone && phone.trim() !== "" ? phone.trim() : null;

        // Validate Input
        // Only these checks give messages to the user; none depend on whether the email exists.
        try {
          validateSignupInput(fname, lname, email, password, passwordConf, phone)

          if (await isPwned(password)) {
            throw new Error("This password has been found in known data breaches. Please choose a different one.");
          }
        } catch (validationError) {
          validationError.userFacing = true;
          throw validationError;
        }


        // Hash the password even if the email is taken, so timing is the same either way. Done before the lock.
        const hashedPassword = await hashPassword(password);

        // Emails are encrypted, so a database UNIQUE rule cannot catch duplicates. Check and insert run
        // in one transaction behind a lock on the email, so two signups cannot both succeed.
        const signupClient = await db.connect();
        try {
          await signupClient.query("BEGIN");
          await signupClient.query("SELECT pg_advisory_xact_lock(hashtext($1))", [email.trim().toLowerCase()]);

          const allUsers = await signupClient.query("SELECT * FROM users");
          let emailExists = false;
          for (const row of allUsers.rows) {
            try {
              const decrypted = decryptInfo({
                firstname: row.first_name,
                lastname: row.last_name,
                email: row.email,
                phone: row.phone
              }, encryptionKey);
              if (decrypted.email.trim().toLowerCase() === email.trim().toLowerCase()) {
                emailExists = true;
                break;
              }
            } catch (err) {
              console.error("Decryption failed for user row during signup:", err.message);
            }
          }

          if (!emailExists) {
            // Generate slug (random suffix so names never collide)
            const baseSlug = slugify(`${fname}-${lname}`, { lower: true });
            const uniqueSlug = `${baseSlug}-${crypto.randomBytes(4).toString("hex")}`;

            const encrypted = encryptInfo(fname, lname, email, phone, encryptionKey);

            await signupClient.query(
                "INSERT INTO users(first_name, last_name, password, email, phone, slug) VALUES($1, $2, $3, $4, $5, $6)",
                [encrypted.firstname, encrypted.lastname, hashedPassword, encrypted.email, encrypted.phone, uniqueSlug]
            );
          }
          await signupClient.query("COMMIT");
        } catch (err) {
          await signupClient.query("ROLLBACK").catch(() => {});
          throw err;
        } finally {
          signupClient.release();
        }

        // New and already-registered emails get the same response and nobody is logged in; logging in
        // still needs the password and the emailed code.
        await delay(Math.max(0, MIN_RESPONSE_MS.signup - (Date.now() - startedAt)));
        return res.redirect("/login?registered=1");
        

    } catch (error) {
        console.error("Error creating user: ", error);
        res.render("signup.ejs", {
            error: error.userFacing ? error.message : "Something went wrong. Please try again.",
        });
    }

});


// Proper Session Invalidation
router.post("/logout", (req, res) => {   
    req.session.destroy(err => {
        if (err) console.error("Logout error: ", err);
        // Clear the cookie even if the server copy could not be deleted, so this browser is logged out.
        // A copy left on the server still expires on its own (15 idle minutes, 1 hour at most).
        res.clearCookie("foodblog.sid");
        res.redirect("/login");
    });
});

router.get("/forgot-password", (req, res) => {
    res.render("forgot-password.ejs", {error: null, message: null});
});

router.post("/forgot-password", forgotLimiter, async (req, res) => {
    const {email} = req.body;
    // Takes at least this long whether or not the email exists.
    const startedAt = Date.now();
    const MIN_FORGOT_MS = MIN_RESPONSE_MS.forgotPassword;
    try {
        const baseUrl = process.env.APP_BASE_URL;
        if (!baseUrl) throw new Error("APP_BASE_URL is not configured.");

        // Search for user
        const allUsers = await db.query("SELECT * FROM users");
        let matchedUser = null;

        for (const row of allUsers.rows) {
          try {
            const decrypted = decryptInfo({
              firstname: row.first_name,
              lastname: row.last_name,
              email: row.email,
              phone: row.phone
            }, Buffer.from(process.env.ENCRYPTION_KEY, "hex"));

            if (decrypted.email.trim().toLowerCase() === email.trim().toLowerCase()) {
              matchedUser = { ...row, decrypted };
              break;
            }
          } catch (err) {
            console.error("Decrytion error for a user:", err.message);
          }
        }

        // One reset email per account per cooldown; the response is the same either way.
        const { linkLifetimeMs } = ACCOUNT_LIMITS.passwordReset;
        const recentlySent = resetEmailRecentlySent(matchedUser?.reset_token_expiry, Date.now());

        if (matchedUser && !recentlySent) {
          const user = matchedUser;

          // Create token for reset link and Time window
          const token = crypto.randomBytes(32).toString("hex");
          const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
          const expiry = new Date(Date.now() + linkLifetimeMs);

          await db.query(
              "UPDATE users SET reset_token = $1, reset_token_expiry = $2 WHERE user_id = $3",
              [tokenHash, expiry, user.user_id]
          );

          const resetLink = `${baseUrl.replace(/\/$/, "")}/reset-password/${token}`;
          // Not awaited, so the send time cannot reveal whether the account exists. A failed send is only logged.
          sendPasswordResetEmail(user.decrypted.email, user.decrypted.firstname, resetLink)
            .catch(err => console.error("Password reset email failed:", err.message));
        }

        await delay(Math.max(0, MIN_FORGOT_MS - (Date.now() - startedAt)));
        res.render("forgot-password.ejs", { 
          error: null,
          message: "If that email address is in our database, we will send you an email to reset your password."
        });

    } catch (err) {
        console.error("Forgot password error: ", err);
        await delay(Math.max(0, MIN_FORGOT_MS - (Date.now() - startedAt)));
        res.render("forgot-password.ejs", {
          error: "Something went wrong",
          message: null
        });
    }
});


router.get("/reset-password/:token", resetLimiter, async (req, res) => {
    const { token } = req.params;
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

    const result = await db.query(
        "SELECT * FROM users WHERE reset_token = $1 AND reset_token_expiry > NOW()",
        [tokenHash]
    );

    if (result.rows.length === 0) {
        return sendErrorPage(res, 400, "Link not valid", "Invalid or expired token. Reset links work once and expire after a short time.", { href: "/forgot-password", text: "Request a new link" });
    }

    const user = result.rows[0];
    let firstname = null;

    try {
      const decrypted = decryptInfo({
        firstname: user.first_name,
        lastname: user.last_name,
        email: user.email,
        phone: user.phone
      }, Buffer.from(process.env.ENCRYPTION_KEY, 'hex'));
      firstname = decrypted.firstname;
    } catch (err) {
      console.error("Decryption error:", err.message);
    }

  res.render("reset-password.ejs", { token, error: null, firstname });   
});


router.post("/reset-password/:token", resetLimiter, async (req, res) => {
    const { token } = req.params;
    const { password, confirmPassword } = req.body;
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

    // Password Validation
    if (password !== confirmPassword){
        return res.render("reset-password.ejs", {token, error: "Passwords do not match."});
    }
    const userResult = await db.query(
        "SELECT * FROM users WHERE reset_token = $1 AND reset_token_expiry > NOW()", 
        [tokenHash]
    );
    if (userResult.rows.length === 0) {
        return res.render( "reset-password.ejs", {token, error: "Invalid or expired token"});
    }

    if (!isValidPassword(password)){
        return res.render("reset-password.ejs", {
            token,
            error: passwordRequirementsMessage()
        });
    }

    if (await isPwned(password)) {
        return res.render("reset-password.ejs", {
            token,
            error: "This password has been found in known data breaches. Please choose a different one."
        });
    }

    const hashedPassword = await hashPassword(password);


    // Reset Password and unlock account
    const client = await db.connect();
    try {
      await client.query("BEGIN");
      const updateResult = await client.query(
        "UPDATE users SET password = $1, reset_token = NULL, reset_token_expiry = NULL, failed_attempts=0, is_locked = false, last_failed = NULL WHERE reset_token = $2 AND reset_token_expiry > NOW() RETURNING user_id",
        [hashedPassword, tokenHash]
      );
      if (updateResult.rows.length !== 1) {
        await client.query("ROLLBACK");
        return res.render("reset-password.ejs", { token, error: "Invalid or expired token." });
      }

      // Invalidate existing authenticated sessions for the account.
      await client.query(
        `DELETE FROM "session" WHERE (sess->'user'->>'id') = $1`,
        [String(updateResult.rows[0].user_id)]
      );
      await client.query("COMMIT");
      await logSecurityEvent(db, "password_reset_completed", req, updateResult.rows[0].user_id);
      // Restart the failed-code count (see utils/otpLock.js).
      await logOtpAction(db, updateResult.rows[0].user_id, "password_reset", req);
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }

    res.redirect("/login?reset=success");
})



export default router;