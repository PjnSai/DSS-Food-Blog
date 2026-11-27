// Every rate limit, lockout rule and size limit lives here, so changing a number changes it
// everywhere. Login limits follow NCSC / Cyber Essentials guidance (10 guesses per 5 minutes,
// lock after 10 failures, throttle rather than lock). Per-IP counts are kept in memory.

const SECOND = 1000;
const MINUTE = 60 * SECOND;
const HOUR = 60 * MINUTE;

// Per-IP limits: at most `max` requests per `windowMs`.
export const RATE_LIMITS = {
  // Every request, including CSS, JS and images.
  allRequests:    { name: "all_requests",    windowMs: 1 * MINUTE,  max: 200 },
  // Every page request.
  global:         { name: "global",          windowMs: 1 * MINUTE,  max: 60 },
  // Both login steps (password and one-time code): 10 per 5 minutes.
  login:          { name: "login",           windowMs: 5 * MINUTE,  max: 10 },
  // Signup (also calls the breached-password check).
  signup:         { name: "signup",          windowMs: 1 * HOUR,    max: 5 },
  // Reset emails (limited because each one sends an email).
  forgotPassword: { name: "forgot_password", windowMs: 1 * HOUR,    max: 5 },
  // Opening a reset link and choosing a new password.
  resetPassword:  { name: "reset_password",  windowMs: 15 * MINUTE, max: 5 },
  // Browse and search.
  search:         { name: "search",          windowMs: 1 * MINUTE,  max: 30 },
  // Recipe create and edit, shared: both carry image uploads.
  recipeWrite:    { name: "recipe_write",    windowMs: 1 * HOUR,    max: 10 },
  // Recipe delete: its own limit, so edits never stop someone deleting their recipe.
  recipeDelete:   { name: "recipe_delete",   windowMs: 1 * HOUR,    max: 10 },
  // Posting comments.
  comment:        { name: "comment",         windowMs: 10 * MINUTE, max: 5 },
  // Deleting comments (a recipe owner clearing spam needs more than the recipe-write limit).
  commentDelete:  { name: "comment_delete",  windowMs: 10 * MINUTE, max: 20 },
};
// Recipe writes and deletes, comments and comment deletes are also limited per account with the same
// numbers, so changing IP address does not give a logged-in user more.
// Not limited separately (the two general limits cover them): home page, recipe pages, profile
// and edit pages, about, the login/signup/forgot forms, and logout.

// Per-account limits (stored in the database, whatever the IP address).
export const ACCOUNT_LIMITS = {
  password: {
    // Wrong passwords allowed before delays start.
    freeAttempts: 3,
    // After that each attempt waits 2s, 4s, 8s ... up to the maximum.
    firstDelayMs: 2 * SECOND,
    maxDelayMs: 5 * MINUTE,
    // The failure count resets after this long without a failure.
    resetAfterMs: 2 * HOUR,
  },
  otp: {
    codeLifetimeMs: 5 * MINUTE,
    // Wrong codes allowed per login before the user must start again.
    attemptsPerLogin: 5,
    // Wrong codes (password already correct) before the account locks until the password is reset.
    lockAfterFailures: 10,
    lockWindowMs: 24 * HOUR,
    // Resending codes (each one sends an email).
    resendsPerWindow: 3,
    resendWindowMs: 15 * MINUTE,
    resendCooldownMs: 60 * SECOND,
  },
  recipes: {
    // New recipes per account per 24 hours, counted in the database so a restart does not reset
    // it. Each recipe can hold about 12 MB of images, so this bounds disk use per account.
    perDay: 10,
  },
  passwordReset: {
    linkLifetimeMs: 30 * MINUTE,
    // One reset email per account in this period, from any IP.
    emailCooldownMs: 5 * MINUTE,
  },
};

// Failed responses take at least this long so timing does not reveal accounts.
export const MIN_RESPONSE_MS = {
  loginFailure: 800,
  forgotPassword: 800,
  // Signup answers in the same minimum time for a new and an already-registered email.
  signup: 1000,
};

// Size limits.
export const SIZE_LIMITS = {
  formBody: "100kb",
  // Recipe form fields: up to 100 ingredients, 100 steps and the other fields.
  formFields: 230,
  // 2 MB is plenty for a web photo; 1 main and up to 5 extra images per recipe.
  imageBytes: 2 * 1024 * 1024,
  extraImages: 5,
  searchTermLength: 100,
  // Signup field lengths (small, because login decrypts user records).
  nameLength: 50,
  emailLength: 254,
  // Image size is read from the file header and capped, because a tiny file can claim a huge picture.
  maxImageSide: 12000,
  maxImagePixels: 50 * 1000 * 1000,
  commentLength: 1000,
  // Largest single text field in a multipart (recipe) form.
  fieldBytes: 32 * 1024,
};

// Server timeouts: connections that send headers or a body too slowly are closed (Slowloris).
// requestTimeout must leave time for the largest recipe form (about 12 MB of images) on a slow
// upload; 2 minutes allows about 1 Mbit/s. keepAliveTimeout closes idle connections between requests.
export const SERVER_TIMEOUTS = {
  headersTimeout: 15 * SECOND,
  requestTimeout: 2 * MINUTE,
  keepAliveTimeout: 5 * SECOND,
};

export const PAGE_SIZES = {
  recipes: 12,
  comments: 10,
};

// Clean-up of old data. NCSC advises keeping important security logs for at least 6 months.
// Both log windows must stay longer than the lock and resend windows above, which read them.
export const RETENTION = {
  securityEventsDays: 180,
  otpLogsDays: 180,
  // Uploaded files that no recipe uses (for example after a crash mid-upload) are removed once
  // they are this old.
  orphanUploadMs: 24 * HOUR,
  // How often the clean-up runs.
  intervalMs: 1 * HOUR,
};
