import express from "express";
import { ensureAuthenticated } from "../middleware/authMiddleware.js";
import { validateSession } from "../middleware/sessionIntegrity.js";
import { db } from "../db/connect.js";
import multer from "multer";
import path from "path";
import fs from "fs";
import crypto from "node:crypto";
import { decryptInfo } from "../utils/crypto.js";
import { validateRecipeInput, validateVideoUrl } from "../utils/validation.js";
import { csrfProtection } from "../middleware/csrf.js";
import { createRateLimiter } from "../middleware/rateLimit.js";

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
  destination: (req, file, cb) => cb(null, path.join("public", "uploads")),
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
    fileSize: 5 * 1024 * 1024,
    files: 11,
    fields: 100,
    parts: 120,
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
      const detectedType = detectImageType(fs.readFileSync(file.path));
      if (
        !detectedType ||
        !allowedMimeTypes.includes(detectedType) ||
        detectedType !== file.mimetype
      ) {
        throw new Error(
          "Uploaded file content does not match an allowed image type.",
        );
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
  { name: "extra_images", maxCount: 10 },
]);

const uploadAndValidateCsrf = (req, res, next) => {
  uploadFields(req, res, (err) => {
    if (err) {
      cleanupUploadedFiles(req.files);
      if (err instanceof multer.MulterError && err.code === "LIMIT_FILE_SIZE") {
        return res.status(413).send("Image files must be 5 MB or smaller.");
      }
      return res.status(400).send(err.message || "Invalid upload.");
    }

    try {
      validateAndNormaliseUploadedFiles(req.files);
    } catch (error) {
      cleanupUploadedFiles(req.files);
      return res.status(400).send(error.message);
    }

    return csrfProtection(req, res, next);
  });
};

const router = express.Router();

// Per-IP limits (denial of service). Search runs a database query for each request, and
// recipe writes can carry up to ~55 MB of images, so both are limited more tightly than
// the general limit in index.js.
const searchLimiter = createRateLimiter({ windowMs: 60 * 1000, max: 60 });
const writeLimiter = createRateLimiter({ windowMs: 60 * 60 * 1000, max: 30 });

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
      const ingredientsArray = (
        Array.isArray(ingredients) ? ingredients : [ingredients]
      );
      const stepsArray = (Array.isArray(steps) ? steps : [steps]);
      let tagArray = [];
      if (tags) {
        tagArray = (Array.isArray(tags) ? tags : [tags]);
      }
      const cleanTitle = title;
      const cleanDescription = description;
      const cleanVideo = validateVideoUrl(video);
      const allowComments = allow_comments === "on";
      if (!req.files?.main_image?.length)
        throw new Error("A main image is required.");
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
          parseInt(prep_time),
          parseInt(cook_time),
          parseInt(servings),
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
      res.status(400).render("submit.ejs", {
        recipe: req.body,
        editing: false,
        error: err.message || "Failed to submit recipe.",
      });
    }
  },
);

// Displays recipe
router.get("/recipe/:id", async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM recipes WHERE recipe_id = $1",
      [req.params.id],
    );

    if (result.rows.length === 0) {
      return res.status(404).send("Recipe not found");
    }

    const recipe = result.rows[0];
    res.render("recipe.ejs", { recipe });
  } catch (err) {
    console.error("Error loading recipe:", err);
    res.status(500).send("Server error");
  }
});

// Edit Recipe if user is authenticated and the owner of said recipe
router.get("/recipe/:id/edit", ensureAuthenticated, async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM recipes WHERE recipe_id = $1",
      [req.params.id],
    );
    const recipe = result.rows[0];

    if (!recipe || recipe.user_id !== req.session.user.id) {
      return res.status(403).send("Not authorized to edit this recipe");
    }

    res.render("submit.ejs", { recipe, editing: true });
  } catch (err) {
    console.error("Edit GET failed:", err);
    res.status(500).send("Failed to load edit page");
  }
});

router.post(
  "/recipe/:id/edit",
  ensureAuthenticated,
  writeLimiter,
  uploadAndValidateCsrf,
  async (req, res) => {
    try {
      const result = await db.query(
        "SELECT * FROM recipes WHERE recipe_id = $1",
        [req.params.id],
      );
      const recipe = result.rows[0];
      if (!recipe || recipe.user_id !== req.session.user.id)
        return res.status(403).send("Not authorized");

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

      const ingredientsArray = (
        Array.isArray(ingredients) ? ingredients : [ingredients]
      );
      const stepsArray = (Array.isArray(steps) ? steps : [steps]);
      let tagArray = [];
      if (tags) {
        tagArray = (Array.isArray(tags) ? tags : [tags]);
      }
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
        parseInt(prep_time),
        parseInt(cook_time),
        parseInt(servings),
        tagArray,
        cleanVideo,
        allowComments,
      ];

      if (req.files.main_image?.length > 0) {
        updateQuery += `, main_image = $${values.length + 1}`;
        values.push(req.files.main_image[0].filename);
      }

      const currentImages = recipe.extra_images || [];
      const filteredImages = currentImages.filter(
        (img) => !deleteImagesArray.includes(img),
      );
      if (req.files.extra_images?.length > 0) {
        const newImages = req.files.extra_images.map((f) => f.filename);
        filteredImages.push(...newImages);
      }

      updateQuery += `, extra_images = $${values.length + 1}`;
      values.push(filteredImages);
      updateQuery += ` WHERE recipe_id = $${values.length + 1}`;
      values.push(req.params.id);

      await db.query(updateQuery, values);

      const removedImages = currentImages.filter((img) =>
        deleteImagesArray.includes(img),
      );
      for (const image of removedImages) {
        const imagePath = path.join("public", "uploads", path.basename(image));
        try {
          fs.unlinkSync(imagePath);
        } catch {
          /* database update is already complete */
        }
      }
      res.redirect(`/recipe/${req.params.id}`);
    } catch (err) {
      console.error("Error updating recipe:", err.message);
      cleanupUploadedFiles(req.files);
      return res.status(400).render("submit.ejs", {
        recipe: req.body,
        editing: true,
        error: err.message || "Error updating recipe",
      });
    }
  },
);

// Delete recipe if user is authenticated and the owner of said recipe.
router.post("/recipe/:id/delete", ensureAuthenticated, writeLimiter, async (req, res) => {
  try {
    const result = await db.query(
      "SELECT * FROM recipes WHERE recipe_id = $1",
      [req.params.id],
    );
    const recipe = result.rows[0];

    if (!recipe || recipe.user_id !== req.session.user.id) {
      return res.status(403).send("Not authorized to edit this recipe");
    }
    await db.query(
      "DELETE FROM recipes WHERE recipe_id = $1 AND user_id = $2",
      [req.params.id, req.session.user.id],
    );
    res.redirect("/browse");
  } catch (err) {
    console.error(err);
    res.status(500).send("Error deleting recipe");
  }
});

// Display recipes and allow search of recipes
router.get("/browse", searchLimiter, async (req, res) => {
  try {
    // Only a plain string is accepted, trimmed and capped. LIKE wildcards typed by the
    // user are escaped so they match literally. The value is still passed as a bound
    // parameter, never concatenated into the SQL.
    const searchTerm =
      typeof req.query.q === "string" ? req.query.q.trim().slice(0, 100) : "";
    let result;

    if (searchTerm) {
      const pattern = `%${searchTerm.replace(/[\\%_]/g, "\\$&")}%`;
      result = await db.query(
        `SELECT recipe_id, title, main_image FROM recipes WHERE
         title ILIKE $1 OR description ILIKE $1 ORDER BY created_at DESC LIMIT 50`,
        [pattern],
      );
    } else {
      result = await db.query(
        `SELECT recipe_id, title, main_image FROM recipes ORDER BY created_at DESC LIMIT 20`,
      );
    }

    res.render("browse.ejs", {
      recipes: result.rows,
      searchTerm,
    });
  } catch (err) {
    console.error(err);
    res.render("browse.ejs", {
      recipes: [],
      searchTerm: "",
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
      return res.status(404).send("User not found");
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

    let recipes = await db.query(
      `
      SELECT recipe_id, title, main_image FROM recipes WHERE
      user_id = $1`,
      [user.user_id],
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
    });
  },
);

router.get("/about", (req, res) => {
  res.render("about.ejs");
});

export default router;
