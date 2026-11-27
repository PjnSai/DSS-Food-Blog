import express from "express";
import { ensureAuthenticated } from "../middleware/authMiddleware.js";
import { validateSession } from "../middleware/sessionIntegrity.js";
import { db } from "../db/connect.js";
import multer from "multer";
import path from "path";
import fs from "fs";
import crypto from "node:crypto";
import { decryptInfo, decrypt } from "../utils/crypto.js";
import { validateRecipeInput, validateVideoUrl, validateComment, cleanRecipeLists, toTextList, wholeNumber, ValidationError } from "../utils/validation.js";
import { csrfProtection } from "../middleware/csrf.js";
import { createRateLimiter, accountKey } from "../middleware/rateLimit.js";
import { RATE_LIMITS, ACCOUNT_LIMITS, SIZE_LIMITS, PAGE_SIZES } from "../config/securityLimits.js";
import { readPage, pageWindow, buildPagination } from "../utils/pagination.js";
import { readFileHead, imageDimensions, dimensionsAllowed } from "../utils/imageInfo.js";
import { fileURLToPath } from "url";
import { sendErrorPage } from "../utils/errorPage.js";

// Absolute, so it works from any folder.
export const UPLOAD_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "public", "uploads");

// Checks if encryption key exists
if (!process.env.ENCRYPTION_KEY) {
  throw new Error("Missing ENCRYPTION_KEY in environment variables.");
}
const encryptionKey = Buffer.from(process.env.ENCRYPTION_KEY, "hex");
if (encryptionKey.length !== 32)
  throw new Error(
    "ENCRYPTION_KEY must contain exactly 32 bytes encoded as hexadecimal.",
  );

const allowedMimeTypes = ["image/jpeg", "image/png", "image/gif", "image/webp"];
const uploadExtensions = {
  "image/jpeg": ".jpg",
  "image/png": ".png",
  "image/gif": ".gif",
  "image/webp": ".webp",
};

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    cb(null, `recipe_${crypto.randomUUID()}.upload`);
  },
});

const fileFilter = (req, file, cb) => {
  if (allowedMimeTypes.includes(file.mimetype)) return cb(null, true);
  return cb(
    new Error("Only JPG, PNG, GIF, or WebP images are allowed."),
    false,
  );
};

const upload = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: SIZE_LIMITS.imageBytes,
    files: SIZE_LIMITS.extraImages + 1,
    fields: SIZE_LIMITS.formFields,
    fieldSize: SIZE_LIMITS.fieldBytes,
    parts: SIZE_LIMITS.formFields + SIZE_LIMITS.extraImages + 1,
  },
});

function detectImageType(buffer) {
  if (
    buffer.length >= 8 &&
    buffer
      .subarray(0, 8)
      .equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
  )
    return "image/png";
  if (
    buffer.length >= 3 &&
    buffer.subarray(0, 3).equals(Buffer.from([0xff, 0xd8, 0xff]))
  )
    return "image/jpeg";
  if (
    buffer.length >= 6 &&
    ["GIF87a", "GIF89a"].includes(buffer.subarray(0, 6).toString("ascii"))
  )
    return "image/gif";
  if (
    buffer.length >= 12 &&
    buffer.subarray(0, 4).toString("ascii") === "RIFF" &&
    buffer.subarray(8, 12).toString("ascii") === "WEBP"
  )
    return "image/webp";
  return null;
}

// Removes stored images by name. Only the base name is used, so a stored value cannot point
// outside the uploads folder.
function removeImageFiles(names = []) {
  for (const name of names) {
    if (!name) continue;
    try {
      fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(name)));
    } catch {
      /* already gone */
    }
  }
}

function cleanupUploadedFiles(files = {}) {
  for (const fileList of Object.values(files)) {
    for (const file of fileList || []) {
      try {
        fs.unlinkSync(file.path);
      } catch {
        /* file may already be removed */
      }
    }
  }
}

function validateAndNormaliseUploadedFiles(files = {}) {
  for (const fileList of Object.values(files)) {
    for (const file of fileList || []) {
      // Only the first bytes are read.
      const detectedType = detectImageType(readFileHead(file.path, 32));
      if (
        !detectedType ||
        !allowedMimeTypes.includes(detectedType) ||
        detectedType !== file.mimetype
      ) {
        throw new Error(
          "Uploaded file content does not match an allowed image type.",
        );
      }
      if (!dimensionsAllowed(imageDimensions(file.path, detectedType), SIZE_LIMITS)) {
        throw new Error("Image dimensions are missing or too large.");
      }
      const finalPath = `${file.path}${uploadExtensions[detectedType]}`;
      fs.renameSync(file.path, finalPath);
      file.path = finalPath;
      file.filename = path.basename(finalPath);
    }
  }
}

const uploadFields = upload.fields([
  { name: "main_image", maxCount: 1 },
  { name: "extra_images", maxCount: SIZE_LIMITS.extraImages },
]);

const uploadAndValidateCsrf = (req, res, next) => {
  uploadFields(req, res, (err) => {
    if (err) {
      cleanupUploadedFiles(req.files);
      if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
        return sendErrorPage(res, 413, "Too large", `Image files must be ${SIZE_LIMITS.imageBytes / 1024 / 1024} MB or smaller.`, { href: "/browse", text: "Back to recipes" });
      }
      return sendErrorPage(res, 400, "Invalid request", err.message || "Invalid upload.", { href: "/browse", text: "Back to recipes" });
    }

    try {
      validateAndNormaliseUploadedFiles(req.files);
    } catch (error) {
      cleanupUploadedFiles(req.files);
      return sendErrorPage(res, 400, "Invalid request", error.message, { href: "/browse", text: "Back to recipes" });
    }

    // If the CSRF check fails, delete the files this request uploaded.
    return csrfProtection(req, res, (csrfError) => {
      if (csrfError) cleanupUploadedFiles(req.files);
      next(csrfError);
    });
  });
};

const router = express.Router();

// Per-IP limits: search runs a query each time and recipe writes can carry up to ~12 MB of images.
const searchLimiter = createRateLimiter(RATE_LIMITS.search);
const writeLimiter = createRateLimiter(RATE_LIMITS.recipeWrite);
// Comments: stops one client flooding a recipe.
const commentLimiter = createRateLimiter(RATE_LIMITS.comment);
const deleteLimiter = createRateLimiter(RATE_LIMITS.recipeDelete);
const commentDeleteLimiter = createRateLimiter(RATE_LIMITS.commentDelete);
// The same limits per account, so a logged-in user cannot get more by changing address.
const perAccount = (limit) => createRateLimiter({ ...limit, name: `${limit.name}_account`, key: accountKey });
const accountWriteLimiter = perAccount(RATE_LIMITS.recipeWrite);
const accountDeleteLimiter = perAccount(RATE_LIMITS.recipeDelete);
const accountCommentLimiter = perAccount(RATE_LIMITS.comment);
const accountCommentDeleteLimiter = perAccount(RATE_LIMITS.commentDelete);

// New recipes per account per day, counted in the database. Checked before the upload, so a
// refused request never writes files to disk.
export async function dailyRecipeQuota(req, res, next) {
  try {
    const result = await db.query(
      "SELECT COUNT(*) AS n FROM recipes WHERE user_id = $1 AND created_at > NOW() - INTERVAL '24 hours'",
      [req.session.user.id],
    );
    if (Number(result.rows[0].n) >= ACCOUNT_LIMITS.recipes.perDay) {
      return sendErrorPage(res, 429, "Limit reached", `You can add up to ${ACCOUNT_LIMITS.recipes.perDay} recipes a day. Please try again later.`, { href: "/browse", text: "Back to recipes" });
    }
    return next();
  } catch (err) {
    return next(err);
  }
}

// Route ids must be plain positive whole numbers; anything else is not found before the database.
for (const name of ["id", "commentId"]) {
  router.param(name, (req, res, next, value) => {
    if (!/^[1-9]\d{0,8}$/.test(value)) return sendErrorPage(res, 404, "Not found", "Not found", { href: "/browse", text: "Back to recipes" });
    next();
  });
}

// Default Route
router.get("/", async (req, res) => {
  try {
    const getRecipes = await db.query(
      `SELECT recipe_id, title, description, main_image
        FROM recipes
        WHERE main_image IS NOT NULL
        ORDER BY created_at DESC
        LIMIT 5;
      `,
    );
    const featuredRecipes = getRecipes.rows;

    res.render("index.ejs", { featuredRecipes });
  } catch (err) {
    console.error("Error fetching featured recipes:", err);
    res.render("index.ejs", { featuredRecipes: [] });
  }
});

// Submit route
router.get("/submit", ensureAuthenticated, (req, res) => {
  res.render("submit.ejs", { editing: false, recipe: {} });
});

// submit recipe into the database
router.post(
  "/submit-recipe",
  ensureAuthenticated,
  writeLimiter,
  accountWriteLimiter,
  dailyRecipeQuota,
  uploadAndValidateCsrf,
  async (req, res) => {
    try {
      // Input validation
      const {
        title,
        description,
        prep_time,
        cook_time,
        servings,
        ingredients,
        steps,
        tags,
        video,
        allow_comments,
      } = req.body;
      validateRecipeInput({
        title,
        description,
        prep_time,
        cook_time,
        servings,
        ingredients,
        steps,
      });
      // Save only the validated lists (known tags only).
      const lists = cleanRecipeLists({ ingredients, steps, tags });
      const ingredientsArray = lists.ingredients;
      const stepsArray = lists.steps;
      const tagArray = lists.tags;
      const cleanTitle = title;
      const cleanDescription = description;
      const cleanVideo = validateVideoUrl(video);
      const allowComments = allow_comments === "on";
      if (!req.files?.main_image?.length)
        throw new ValidationError("A main image is required.");
      const mainImageName = req.files.main_image[0].filename;
      const extraImagesNames = (req.files.extra_images || []).map(
        (f) => f.filename,
      );

      await db.query(
        `
      INSERT INTO recipes
      (user_id, title, description, ingredients, steps, prep_time, cook_time, servings, tags, main_image, extra_images, video_url, allow_comments, created_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,NOW())`,
        [
          req.session.user.id,
          cleanTitle,
          cleanDescription,
          ingredientsArray,
          stepsArray,
          wholeNumber(prep_time),
          wholeNumber(cook_time),
          wholeNumber(servings),
          tagArray,
          mainImageName,
          extraImagesNames,
          cleanVideo,
          allowComments,
        ],
      );

      res.redirect("/browse");
    } catch (err) {
      console.error("Recipe submission failed:", err.message);
      cleanupUploadedFiles(req.files);
      res.status(err.userFacing ? 400 : 500).render("submit.ejs", {
        recipe: { ...req.body, ...cleanRecipeLists(req.body || {}) },
        editing: false,
        // Only our own validation messages are shown; database and other errors never reach the page.
        error: err.userFacing ? err.message : "Could not save the recipe. Please try again.",
      });
    }
  },
);

// Comment authors' names are encrypted; only names on this page are decrypted, as "First L.".
function commentAuthorName(row) {
  if (!row.first_name) return "Deleted user";
  try {
    const first = decrypt(Buffer.from(row.first_name, "base64"), encryptionKey).toString("utf8");
    const last = decrypt(Buffer.from(row.last_name, "base64"), encryptionKey).toString("utf8");
    return `${first} ${last.charAt(0)}.`;
  } catch {
    return "Unknown user";
  }
}

// Fixed messages chosen by a code in the URL, so no user input is shown.
const COMMENT_MESSAGES = {
  invalid: `Comments must be between 1 and ${SIZE_LIMITS.commentLength} characters.`,
  closed: "Comments are turned off for this recipe.",
};
const COMMENTS_PER_PAGE = PAGE_SIZES.comments;

// The video link is re-checked when the page is shown, so only a canonical YouTube embed address
// reaches the iframe. Older saved links are converted; anything invalid is not shown.
function safeVideoEmbed(stored) {
  if (!stored) return null;
  const unescaped = String(stored)
    .replace(/&#x2F;/gi, "/").replace(/&#x27;/gi, "'").replace(/&quot;/g, '"')
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  try {
    return validateVideoUrl(unescaped) || null;
  } catch {
    return null;
  }
}

// Displays recipe with one page of comments
router.get("/recipe/:id", async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM recipes WHERE recipe_id = $1",
      [req.params.id],
    );

    if (result.rows.length === 0) {
      return sendErrorPage(res, 404, "Not found", "Recipe not found", { href: "/browse", text: "Back to recipes" });
    }

    const recipe = result.rows[0];

    const page = readPage(req.query.cpage);
    const { limit, offset } = pageWindow(page, COMMENTS_PER_PAGE);
    const count = await db.query(
      "SELECT COUNT(*) AS total FROM comments WHERE recipe_id = $1",
      [recipe.recipe_id],
    );
    const commentRows = await db.query(
      `SELECT c.comment_id, c.user_id, c.comment, c.created_at, u.first_name, u.last_name
       FROM comments c LEFT JOIN users u ON u.user_id = c.user_id
       WHERE c.recipe_id = $1
       ORDER BY c.created_at ASC, c.comment_id ASC
       LIMIT $2 OFFSET $3`,
      [recipe.recipe_id, limit, offset],
    );

    const viewerId = req.session.user?.id;
    const comments = commentRows.rows.map((row) => ({
      id: row.comment_id,
      text: row.comment,
      createdAt: row.created_at,
      author: commentAuthorName(row),
      // The comment's author or the recipe's owner may delete it.
      canDelete: Boolean(viewerId) && (row.user_id === viewerId || recipe.user_id === viewerId),
    }));

    res.render("recipe.ejs", {
      recipe,
      videoEmbed: safeVideoEmbed(recipe.video_url),
      comments,
      commentPagination: buildPagination({
        page, perPage: COMMENTS_PER_PAGE, total: Number(count.rows[0].total),
        basePath: `/recipe/${recipe.recipe_id}`, pageParam: "cpage", hash: "#comments"
      }),
      commentMessage: COMMENT_MESSAGES[req.query.comment] || null,
    });
  } catch (err) {
    console.error("Error loading recipe:", err);
    sendErrorPage(res, 500, "Something went wrong", "Server error", { href: "/browse", text: "Back to recipes" });
  }
});

// Add a comment (logged in, CSRF-checked by the shared middleware, rate limited)
router.post("/recipe/:id/comments", ensureAuthenticated, commentLimiter, accountCommentLimiter, async (req, res) => {
  try {
    const recipe = await db.query(
      "SELECT recipe_id, allow_comments FROM recipes WHERE recipe_id = $1",
      [req.params.id],
    );
    if (recipe.rows.length === 0) return sendErrorPage(res, 404, "Not found", "Recipe not found", { href: "/browse", text: "Back to recipes" });
    if (!recipe.rows[0].allow_comments) {
      return res.redirect(`/recipe/${req.params.id}?comment=closed#comments`);
    }

    let text;
    try {
      text = validateComment(req.body.comment);
    } catch {
      return res.redirect(`/recipe/${req.params.id}?comment=invalid#comments`);
    }

    await db.query(
      "INSERT INTO comments (recipe_id, user_id, comment) VALUES ($1, $2, $3)",
      [req.params.id, req.session.user.id, text],
    );

    // Go to the last page of comments, where the new one is.
    const count = await db.query("SELECT COUNT(*) AS total FROM comments WHERE recipe_id = $1", [req.params.id]);
    const lastPage = buildPagination({
      page: 1, perPage: COMMENTS_PER_PAGE, total: Number(count.rows[0].total), basePath: "",
    }).totalPages;
    const query = lastPage > 1 ? `?cpage=${lastPage}` : "";
    res.redirect(`/recipe/${req.params.id}${query}#comments`);
  } catch (err) {
    console.error("Error adding comment:", err);
    sendErrorPage(res, 500, "Something went wrong", "Server error", { href: "/browse", text: "Back to recipes" });
  }
});

// Delete a comment: only its author or the recipe owner. The ownership check is part of the DELETE.
router.post(
  "/recipe/:id/comments/:commentId/delete",
  ensureAuthenticated,
  commentDeleteLimiter,
  accountCommentDeleteLimiter,
  async (req, res) => {
    try {
      const result = await db.query(
        `DELETE FROM comments c USING recipes r
         WHERE c.comment_id = $1 AND c.recipe_id = $2 AND r.recipe_id = c.recipe_id
           AND (c.user_id = $3 OR r.user_id = $3)`,
        [req.params.commentId, req.params.id, req.session.user.id],
      );
      if (result.rowCount === 0) {
        return sendErrorPage(res, 403, "Not allowed", "Not authorized to delete this comment", { href: "/browse", text: "Back to recipes" });
      }
      res.redirect(`/recipe/${req.params.id}#comments`);
    } catch (err) {
      console.error("Error deleting comment:", err);
      sendErrorPage(res, 500, "Something went wrong", "Server error", { href: "/browse", text: "Back to recipes" });
    }
  },
);

// Edit Recipe if user is authenticated and the owner of said recipe
router.get("/recipe/:id/edit", ensureAuthenticated, async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM recipes WHERE recipe_id = $1",
      [req.params.id],
    );
    const recipe = result.rows[0];

    if (!recipe || recipe.user_id !== req.session.user.id) {
      return sendErrorPage(res, 403, "Not allowed", "Not authorized to edit this recipe", { href: "/browse", text: "Back to recipes" });
    }

    res.render("submit.ejs", { recipe, editing: true });
  } catch (err) {
    console.error("Edit GET failed:", err);
    sendErrorPage(res, 500, "Something went wrong", "Failed to load edit page", { href: "/browse", text: "Back to recipes" });
  }
});

router.post(
  "/recipe/:id/edit",
  ensureAuthenticated,
  writeLimiter,
  accountWriteLimiter,
  uploadAndValidateCsrf,
  async (req, res) => {
    try {
      const result = await db.query(
        "SELECT * FROM recipes WHERE recipe_id = $1",
        [req.params.id],
      );
      const recipe = result.rows[0];
      if (!recipe || recipe.user_id !== req.session.user.id) {
        cleanupUploadedFiles(req.files);
        return sendErrorPage(res, 403, "Not allowed", "Not authorized", { href: "/browse", text: "Back to recipes" });
      }

      // Input Validation
      const {
        title,
        description,
        prep_time,
        cook_time,
        servings,
        ingredients,
        steps,
        tags,
        video,
        allow_comments,
        delete_images = [],
      } = req.body;
      validateRecipeInput({
        title,
        description,
        prep_time,
        cook_time,
        servings,
        ingredients,
        steps,
      });

      // Save only the validated lists (known tags only).
      const lists = cleanRecipeLists({ ingredients, steps, tags });
      const ingredientsArray = lists.ingredients;
      const stepsArray = lists.steps;
      const tagArray = lists.tags;
      const cleanTitle = title;
      const cleanDescription = description;
      const cleanVideo = validateVideoUrl(video);
      const allowComments = allow_comments === "on";
      const deleteImagesArray = Array.isArray(delete_images)
        ? delete_images
        : [delete_images];

      let updateQuery = `
      UPDATE recipes SET
      title = $1, description = $2, ingredients = $3, steps = $4,
      prep_time = $5, cook_time = $6, servings = $7, tags = $8,
      video_url = $9, allow_comments = $10`;
      const values = [
        cleanTitle,
        cleanDescription,
        ingredientsArray,
        stepsArray,
        wholeNumber(prep_time),
        wholeNumber(cook_time),
        wholeNumber(servings),
        tagArray,
        cleanVideo,
        allowComments,
      ];

      if (req.files?.main_image?.length > 0) {
        updateQuery += `, main_image = $${values.length + 1}`;
        values.push(req.files.main_image[0].filename);
      }

      const currentImages = recipe.extra_images || [];
      const filteredImages = currentImages.filter(
        (img) => !deleteImagesArray.includes(img),
      );
      if (req.files?.extra_images?.length > 0) {
        const newImages = req.files.extra_images.map((f) => f.filename);
        filteredImages.push(...newImages);
      }

      if (filteredImages.length > SIZE_LIMITS.extraImages) {
        throw new ValidationError(`A recipe can have at most ${SIZE_LIMITS.extraImages} extra images. Delete some first.`);
      }

      updateQuery += `, extra_images = $${values.length + 1}`;
      values.push(filteredImages);
      updateQuery += ` WHERE recipe_id = $${values.length + 1}`;
      values.push(req.params.id);

      await db.query(updateQuery, values);

      // The database update is done; now remove image files that are no longer used.
      const removedImages = currentImages.filter((img) =>
        deleteImagesArray.includes(img),
      );
      if (req.files?.main_image?.length > 0) removedImages.push(recipe.main_image);
      removeImageFiles(removedImages);
      res.redirect(`/recipe/${req.params.id}`);
    } catch (err) {
      console.error("Error updating recipe:", err.message);
      cleanupUploadedFiles(req.files);
      return res.status(err.userFacing ? 400 : 500).render("submit.ejs", {
        recipe: {
          ...req.body,
          recipe_id: req.params.id,
          ingredients: toTextList(req.body.ingredients),
          steps: toTextList(req.body.steps),
          tags: toTextList(req.body.tags),
        },
        editing: true,
        error: err.userFacing ? err.message : "Could not update the recipe. Please try again.",
      });
    }
  },
);

// Delete recipe if user is authenticated and the owner of said recipe.
router.post("/recipe/:id/delete", ensureAuthenticated, deleteLimiter, accountDeleteLimiter, async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM recipes WHERE recipe_id = $1",
      [req.params.id],
    );
    const recipe = result.rows[0];

    if (!recipe || recipe.user_id !== req.session.user.id) {
      return sendErrorPage(res, 403, "Not allowed", "Not authorized to edit this recipe", { href: "/browse", text: "Back to recipes" });
    }
    await db.query(
      "DELETE FROM recipes WHERE recipe_id = $1 AND user_id = $2",
      [req.params.id, req.session.user.id],
    );
    removeImageFiles([recipe.main_image, ...(recipe.extra_images || [])]);
    res.redirect("/browse");
  } catch (err) {
    console.error(err);
    sendErrorPage(res, 500, "Something went wrong", "Error deleting recipe", { href: "/browse", text: "Back to recipes" });
  }
});

// Display recipes and allow search of recipes, one page at a time
const RECIPES_PER_PAGE = PAGE_SIZES.recipes;
router.get("/browse", searchLimiter, async (req, res) => {
  // Only a plain string is accepted, trimmed and capped. LIKE wildcards are escaped. The value is
  // still passed as a bound parameter.
  const searchTerm =
    typeof req.query.q === "string" ? req.query.q.replace(/\u0000/g, "").trim().slice(0, SIZE_LIMITS.searchTermLength) : "";
  const page = readPage(req.query.page);
  const { limit, offset } = pageWindow(page, RECIPES_PER_PAGE);
  try {
    let where = "";
    const values = [];
    if (searchTerm) {
      values.push(`%${searchTerm.replace(/[\\%_]/g, "\\$&")}%`);
      where = "WHERE title ILIKE $1 OR description ILIKE $1";
    }

    const count = await db.query(`SELECT COUNT(*) AS total FROM recipes ${where}`, values);
    const result = await db.query(
      `SELECT recipe_id, title, main_image FROM recipes ${where}
       ORDER BY created_at DESC, recipe_id DESC
       LIMIT $${values.length + 1} OFFSET $${values.length + 2}`,
      [...values, limit, offset],
    );

    res.render("browse.ejs", {
      recipes: result.rows,
      searchTerm,
      pagination: buildPagination({
        page, perPage: RECIPES_PER_PAGE, total: Number(count.rows[0].total),
        basePath: "/browse", params: { q: searchTerm }
      }),
    });
  } catch (err) {
    console.error(err);
    res.render("browse.ejs", {
      recipes: [],
      searchTerm,
      pagination: null,
      error: "Could not load recipes.",
    });
  }
});

// Displays the user profile if user is authenticated and the session is valid
router.get(
  "/profile/:slug",
  ensureAuthenticated,
  validateSession,
  async (req, res) => {
    const { slug } = req.params;

    // Block acess if slug isn't for logged-in user
    if (slug !== req.session.user.slug) {
      return res.redirect("/login");
    }

    const result = await db.query("SELECT * FROM users WHERE slug = $1", [
      slug,
    ]);

    if (result.rows.length === 0) {
      return sendErrorPage(res, 404, "Not found", "User not found", { href: "/browse", text: "Back to recipes" });
    }

    const user = result.rows[0];

    const decrypted = decryptInfo(
      {
        firstname: user.first_name,
        lastname: user.last_name,
        email: user.email,
        phone: user.phone,
      },
      encryptionKey,
    );

    const page = readPage(req.query.page);
    const { limit, offset } = pageWindow(page, RECIPES_PER_PAGE);
    const count = await db.query(
      "SELECT COUNT(*) AS total FROM recipes WHERE user_id = $1",
      [user.user_id],
    );
    const recipes = await db.query(
      `SELECT recipe_id, title, main_image FROM recipes WHERE user_id = $1
       ORDER BY created_at DESC, recipe_id DESC LIMIT $2 OFFSET $3`,
      [user.user_id, limit, offset],
    );

    res.render("user-profile.ejs", {
      user: {
        ...user,
        first_name: decrypted.firstname,
        last_name: decrypted.lastname,
        email: decrypted.email,
        phone: decrypted.phone,
      },
      recipes: recipes.rows,
      pagination: buildPagination({
        page, perPage: RECIPES_PER_PAGE, total: Number(count.rows[0].total),
        basePath: `/profile/${encodeURIComponent(slug)}`
      }),
    });
  },
);

router.get("/about", (req, res) => {
  res.render("about.ejs");
});

export default router;
