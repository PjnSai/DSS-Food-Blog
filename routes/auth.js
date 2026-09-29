import express from "express";
import "dotenv/config";
import { db } from "../db/connect.js";
import {cleanup, validateSignupInput, delay, isValidPassword, passwordRequirementsMessage } from "../utils/validation.js";
import bcrypt from "bcrypt";
import crypto from "node:crypto";
import slugify from "slugify";
import { isPwned } from "../utils/checkPwnedPassword.js";
import { encryptInfo, encrypt, decryptInfo, hashPassword, verifyPassword } from "../utils/crypto.js";
import { logOtpAction } from "../utils/logOtpAction.js";
import { sendPasswordResetEmail, sendOtpEmail } from "../utils/mailerService.js";


const router = express.Router();


const OBSERVATION_WINDOW_MS = 120 * 60 * 1000;  // 120 minutes
const LOCKOUT_THRESHOLD = 3;
const MAX_ATTEMPTS = 6;  // Beyond this = permanent lock
const MAX_OTP_ATTEMPTS = 5;
const MAX_OTP_RESENDS = 5;
const OTP_RESEND_WINDOW_MS = 15 * 60 * 1000;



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
    res.render("login.ejs", {error: null, timeout, step: "credentials", email: null});
});
  
// Handle login submission
router.post("/login", async (req, res) => {
  let { email, password, otp, step, resend } = req.body;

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

      const user = {...result.rows[0], decrypted: pendingUser.decrypted};

      if (resend === "true") {
        const now = Date.now();
        const windowStarted = req.session.otpResendWindowStarted || now;
        if (now - windowStarted > OTP_RESEND_WINDOW_MS) {
          req.session.otpResendWindowStarted = now;
          req.session.otpResends = 0;
        }

        if ((req.session.otpResends || 0) >= MAX_OTP_RESENDS) {
          return res.render("login.ejs", {
            email,
            step: "otp",
            error: "Too many OTP requests. Please restart the login process later."
          });
        }

        const recentOtp = await db.query(
          "SELECT created_at FROM otps WHERE user_id = $1 ORDER BY created_at DESC LIMIT 1",
          [user.user_id]
        );

        if (recentOtp.rows.length > 0) {
          const lastSent = new Date(recentOtp.rows[0].created_at);
          const secondsSinceLast = (Date.now() - lastSent.getTime()) / 1000;
          if (secondsSinceLast < 60) {
            return res.render("login.ejs", {
              email,
              step: "otp",
              error: `Please wait ${Math.ceil(60 - secondsSinceLast)} seconds before resending.`
            });
          }
        }

        const otpCode = crypto.randomInt(100000, 1000000).toString();
        const expiry = new Date(Date.now() + 5 * 60 * 1000);
        const hashedOtp = await bcrypt.hash(otpCode, 10);

        await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
        await db.query(
          "INSERT INTO otps (user_id, otp_code, otp_expires) VALUES ($1, $2, $3)",
          [user.user_id, hashedOtp, expiry]
        );

        req.session.otpAttempts = 0;
        req.session.otpResends = (req.session.otpResends || 0) + 1;
        await logOtpAction(db, user.user_id, "resend", req);
        await sendOtpEmail(user.decrypted.email, user.decrypted.firstname, otpCode);

        return res.render("login.ejs", {
          email,
          step: "otp",
          message: "New OTP sent. Please check your email."
        });
      }

      // Verify OTP
      const otpResult = await db.query(
        "SELECT * FROM otps WHERE user_id = $1 AND otp_expires > NOW() ORDER BY created_at DESC LIMIT 1",
        [user.user_id]
      );

      if (otpResult.rows.length === 0){
        await logOtpAction(db, user.user_id, "failed", req);
        await delay(500);
        return res.render("login.ejs", {
            error: "Invalid OTP or session expired.",
            step: "otp",
            email
        });
      }

      if (!/^\d{6}$/.test(String(otp || ""))) {
        req.session.otpAttempts = (req.session.otpAttempts || 0) + 1;
        await logOtpAction(db, user.user_id, "failed", req);
        await delay(500);
        if (req.session.otpAttempts >= MAX_OTP_ATTEMPTS) {
          await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
          delete req.session.pendingUser;
          delete req.session.otpAttempts;
          return res.render("login.ejs", { error: "Too many invalid OTP attempts. Please log in again.", step: "credentials", email: null });
        }
        return res.render("login.ejs", { error: "Invalid OTP or session expired.", step: "otp", email });
      }

      const isOtpValid = await bcrypt.compare(otp, otpResult.rows[0].otp_code);
      if (!isOtpValid) {
        req.session.otpAttempts = (req.session.otpAttempts || 0) + 1;
        await logOtpAction(db, user.user_id, "failed", req);
        await delay(500);
        if (req.session.otpAttempts >= MAX_OTP_ATTEMPTS) {
          await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
          delete req.session.pendingUser;
          delete req.session.otpAttempts;
          return res.render("login.ejs", { error: "Too many invalid OTP attempts. Please log in again.", step: "credentials", email: null });
        }
        return res.render("login.ejs", {
          error: "Invalid OTP or session expired.",
          step: "otp",
          email
        });
      }

      await logOtpAction(db, user.user_id, "success", req);

      // Clean up OTP
      await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);

      // Create session
      return req.session.regenerate(err => {
        if (err) throw err;
        req.session.user = {
          id: user.user_id,
          email: user.decrypted.email,
          slug: user.slug,
          firstname: user.decrypted.firstname,
          lastname: user.decrypted.lastname
        };
        req.session.ua = req.get("User-Agent");
        req.session.ip = req.ip; 
        delete req.session.pendingUser;
        delete req.session.otpAttempts;
        delete req.session.otpResends;
        delete req.session.otpResendWindowStarted;
        res.redirect(`/profile/${user.slug}`);
      });
    }


    // Step 1: Check email and password
    if (!email || !password) {
      await delay(500);
      throw new Error("Email and password are required.");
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

            if (decrypted.email == email.trim()) {
                matchedUser = { ...row, decrypted };
  
                break;
            }
        } catch (err) {
            console.error("Decryption failed for user row:", err.message);
        }
    }

    if (!matchedUser) {
        await delay(500);
        throw new Error("Login failed; Invalid email or password.");
    }

    const user = matchedUser;

    // Account lockout checks
    if (user.is_locked) {
      const now = new Date();
      const lastFailed = new Date(user.last_failed || 0);
      const elapsed = now - lastFailed;

      if (user.failed_attempts >= MAX_ATTEMPTS) {
        throw new Error("Login attempt has been permanently locked. Please reset your password.");
      }

      if (elapsed <= OBSERVATION_WINDOW_MS && user.failed_attempts >= LOCKOUT_THRESHOLD) {
        const delayTime = Math.pow(2, user.failed_attempts - LOCKOUT_THRESHOLD) * 1000;
        if (elapsed < delayTime) {
          const remaining = Math.ceil((delayTime - elapsed) / 1000);
          throw new Error(`Too many attempts. Try again in ${remaining} seconds.`);
        }
      } else {
        await db.query("UPDATE users SET failed_attempts = 0 WHERE user_id = $1", [user.user_id]);
      }
    }

    const validPassword = await verifyPassword(password, user.password);
    if (!validPassword) {
      const updatedAttempts = user.failed_attempts + 1;
      const shouldLock = updatedAttempts >= MAX_ATTEMPTS;

      await db.query(
        "UPDATE users SET failed_attempts = $1, is_locked = $2, last_failed = NOW() WHERE user_id = $3",
        [updatedAttempts, shouldLock, user.user_id]
      );

      throw new Error(
        shouldLock
          ? "Account permanently locked. Please user 'Forgot Password' to reset access." 
          : "Login failed; Invalid email or password."
      );
    }

    await db.query(
      "UPDATE users SET failed_attempts = 0, is_locked = false, last_failed = NULL WHERE user_id = $1",
      [user.user_id]
    );

    // Store pending user info for OTP step
    req.session.pendingUser = {
      id: user.user_id,
      slug: user.slug,
      decrypted: user.decrypted
    }

    // Replace any previous OTP and reset OTP attempt counters.
    await db.query("DELETE FROM otps WHERE user_id = $1", [user.user_id]);
    req.session.otpAttempts = 0;
    req.session.otpResends = 0;
    req.session.otpResendWindowStarted = Date.now();

    // Generate and Send OTP
    const otpCode = crypto.randomInt(100000, 1000000).toString();
    const expiry = new Date(Date.now() + 5 * 60 * 1000);  // 5 min Expiry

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
    res.render("login.ejs", {
      error: error.message,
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
router.post("/signup", async (req, res) => {
    try {
        let {fname, lname, email, password, passwordConf, phone} = req.body

        //Clean and normalise inputs
        fname = cleanup(fname);
        lname = cleanup(lname)
        email = email.trim()
        passwordConf = passwordConf
        phone = phone && phone.trim() !== "" ? phone.trim() : null;

        // Validate Input
        validateSignupInput(fname, lname, email, password, passwordConf, phone)

        
        if (await isPwned(password)) {
           throw new Error("This password has been found in known data breaches. Please choose a different one.");
        }


        // Check for an existing user. Email addresses are encrypted in the current schema,
        // so lookup requires decrypting the stored records.
        const allUsers = await db.query("SELECT * FROM users");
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
        if (emailExists) {
          throw new Error("An account with that email address already exists.");
        }

        // Hash password
        const hashedPassword = await hashPassword(password);

        // Generate Slug
        const baseSlug = slugify(`${fname}-${lname}`, { lower: true });
        const uniqueSlug = `${baseSlug}-${Date.now()}`;

        // Get encryption key
        const encrypted = encryptInfo(fname, lname, email, phone, encryptionKey);


        // Insert user into database
        const registerUser = await db.query(
            "INSERT INTO users(first_name, last_name, password, email, phone, slug) VALUES($1, $2, $3, $4, $5, $6) RETURNING *",
            [encrypted.firstname, encrypted.lastname, hashedPassword, encrypted.email, encrypted.phone, uniqueSlug]
        );


        const user = registerUser.rows[0]

        const decrypted = decryptInfo({
          firstname: user.first_name,
          lastname: user.last_name,
          email: user.email,
          phone: user.phone
        }, encryptionKey);

       // Create a session
        return req.session.regenerate(err => {   // Stop session fixation
            if (err) throw err;

            req.session.user = {
                id: user.user_id,
                email: decrypted.email,
                slug: user.slug,
                firstname: decrypted.firstname,
                lastname: decrypted.lastname
            };

            // Block stolen sessions used elsewhere
            req.session.ua = req.get("User-Agent");
            req.session.ip = req.ip;

            res.redirect(`/profile/${user.slug}`)
        });
        

    } catch (error) {
        console.error("Error creating user: ", error);
        res.render("signup.ejs", {
            error: error.message,
        });
    }

});


// Proper Session Invalidation
router.post("/logout", (req, res) => {   
    req.session.destroy(err => {
        if (err) {
            console.error("Logout error: ", err);
            return res.redirect("/profile");
        }
        res.clearCookie("foodblog.sid");
        res.redirect("/login");
    });
});

router.get("/forgot-password", (req, res) => {
    res.render("forgot-password.ejs", {error: null, message: null});
});

router.post("/forgot-password", async (req, res) => {
    const {email} = req.body;
    try {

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

            if (decrypted.email === email.trim()) {
              matchedUser = { ...row, decrypted };
              break;
            }
          } catch (err) {
            console.error("Decrytion error for a user:", err.message);
          }
        }

        if (!matchedUser){
          await delay(500)
          return res.render("forgot-password.ejs", {
            error: null,
            message: "If that email address is in our database, we will send you an email to reset your password."
          });
        }

        const user = matchedUser;

        // Create token for reset link and Time window
        const token = crypto.randomBytes(32).toString("hex");
        const tokenHash = crypto.createHash("sha256").update(token).digest("hex");
        const expiry = new Date(Date.now() + (1000 * 60 * 60));

        await db.query(
            "UPDATE users SET reset_token = $1, reset_token_expiry = $2 WHERE user_id = $3",
            [tokenHash, expiry, user.user_id]
        );

        const baseUrl = process.env.APP_BASE_URL;
        if (!baseUrl) throw new Error("APP_BASE_URL is not configured.");
        const resetLink = `${baseUrl.replace(/\/$/, "")}/reset-password/${token}`;
        await sendPasswordResetEmail(user.decrypted.email, user.decrypted.firstname, resetLink);
        
        await delay(500)
        res.render("forgot-password.ejs", { 
          error: null,
          message: "If that email address is in our database, we will send you an email to reset your password."
        });

    } catch (err) {
        console.error("Forgot password error: ", err);
        res.render("forgot-password.ejs", {
          error: "Something went wrong",
          message: null
        });
    }
});


router.get("/reset-password/:token", async (req, res) => {
    const { token } = req.params;
    const tokenHash = crypto.createHash("sha256").update(token).digest("hex");

    const result = await db.query(
        "SELECT * FROM users WHERE reset_token = $1 AND reset_token_expiry > NOW()",
        [tokenHash]
    );

    if (result.rows.length === 0) {
        return res.send("Invalid or expired token");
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


router.post("/reset-password/:token", async (req, res) => {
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
    } catch (err) {
      await client.query("ROLLBACK");
      throw err;
    } finally {
      client.release();
    }

    res.redirect("/login?reset=success");
})



export default router;