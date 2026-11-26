import { SIZE_LIMITS } from "../config/securityLimits.js";

// An error whose message is safe to show to the user (a 400 with this text). Anything that is not
// a ValidationError is treated as a server fault and answered with a generic message.
export class ValidationError extends Error {
    constructor(message) {
        super(message);
        this.name = "ValidationError";
        this.userFacing = true;
    }
}

// PostgreSQL text columns cannot hold NUL (\u0000); left alone it becomes a database error.
const hasNul = (value) => typeof value === "string" && value.includes("\u0000");

export const cleanup = (data = "") => {
    if (typeof data !== "string") return "";
    const text = data.trim();
    return text.charAt(0).toUpperCase() + text.slice(1);
};

// NIST SP 800-63B: accept at least 64 characters and never truncate. 128 is a generous cap
// that still stops a huge password being used to make the server hash for a long time.
export const PASSWORD_MAX_LENGTH = 128;

export const isValidPassword = (password) => {
    if (typeof password !== "string" || password.length < 8 || password.length > PASSWORD_MAX_LENGTH) return false;
    return /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password);
};

export const passwordRequirementsMessage = () => {
    return "Password must be at least 8 characters long and include an uppercase letter, lowercase letter, and number.";
};

export const validateSignupInput = (fname, lname, email, password, passwordConf, phone) => {
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    // Letters from any language (including accents), then letters, spaces, hyphens and apostrophes.
    const nameRegex = /^[\p{L}\p{M}][\p{L}\p{M}' \u2019-]*$/u;
    const phoneRegex = /^\d{10,15}$/;

    if (!fname || !lname || !email || !password || !passwordConf) {
        throw new Error("Empty input fields!");
    }
    if (typeof password === "string" && password.length > PASSWORD_MAX_LENGTH) {
        throw new Error(`Password must be no longer than ${PASSWORD_MAX_LENGTH} characters.`);
    }
    if (!isValidPassword(password)) {
        throw new Error(passwordRequirementsMessage());
    }
    if (!nameRegex.test(fname) || !nameRegex.test(lname) ||
        fname.length > SIZE_LIMITS.nameLength || lname.length > SIZE_LIMITS.nameLength) {
        throw new Error("Invalid name entered");
    }
    if (!emailRegex.test(email) || email.length > SIZE_LIMITS.emailLength) {
        throw new Error("Invalid email address entered");
    }
    if (passwordConf !== password) {
        throw new Error("Passwords do not match");
    }

    if (phone && !phoneRegex.test(phone)) {
        throw new Error("Invalid phone number");
    }
};

export const validateRecipeInput = ({ title, description, prep_time, cook_time, servings, ingredients, steps }) => {
    if (typeof title !== "string" || title.trim().length < 1 || title.length > 200) {
        throw new ValidationError("Recipe title must be between 1 and 200 characters.");
    }
    if (typeof description !== "string" || description.trim().length < 1 || description.length > 5000) {
        throw new ValidationError("Recipe description must be between 1 and 5000 characters.");
    }

    if (hasNul(title) || hasNul(description)) throw new ValidationError("Recipe text contains invalid characters.");

    const toArray = value => Array.isArray(value) ? value : [value];
    const ingredientList = toArray(ingredients).filter(v => typeof v === "string" && v.trim() !== "");
    const stepList = toArray(steps).filter(v => typeof v === "string" && v.trim() !== "");
    if (!ingredientList.length || ingredientList.length > 100) throw new ValidationError("Recipe must contain between 1 and 100 ingredients.");
    if (!stepList.length || stepList.length > 100) throw new ValidationError("Recipe must contain between 1 and 100 steps.");

    for (const value of [...ingredientList, ...stepList]) {
        if (hasNul(value)) throw new ValidationError("Recipe text contains invalid characters.");
        if (value.length > 1000) throw new ValidationError("Recipe ingredients and steps must be 1000 characters or fewer each.");
    }

    for (const [name, value] of [["Preparation time", prep_time], ["Cooking time", cook_time], ["Servings", servings]]) {
        if (wholeNumber(value) === null) {
            throw new ValidationError(`${name} must be a whole number from 1 to 100000.`);
        }
    }
};

// Accepts the usual YouTube link formats and returns only an embed address built from the
// 11-character video ID. Nothing else from the URL is kept.
export const validateVideoUrl = (value) => {
    if (!value) return "";
    let url;
    try {
        url = new URL(value);
    } catch {
        throw new ValidationError("Invalid video URL.");
    }

    const host = url.hostname.toLowerCase();
    const allowedHosts = new Set(["www.youtube.com", "youtube.com", "youtu.be"]);
    if (url.protocol !== "https:" || !allowedHosts.has(host)) {
        throw new ValidationError("Only HTTPS YouTube video URLs are allowed.");
    }

    let id = null;
    if (host === "youtu.be") {
        id = url.pathname.slice(1);
    } else if (url.pathname === "/watch") {
        id = url.searchParams.get("v");
    } else {
        const match = url.pathname.match(/^\/(?:embed|shorts)\/([^/]+)$/);
        id = match ? match[1] : null;
    }

    if (!id || !/^[A-Za-z0-9_-]{11}$/.test(id)) {
        throw new ValidationError("Could not read a YouTube video ID from that URL.");
    }
    return `https://www.youtube.com/embed/${id}`;
};

// Whole numbers only: 1 to 100000, digits only. Rejects "1e3", "0x10", "-5", "12abc" and "".
export const wholeNumber = (value) => {
    if (typeof value !== "string" || !/^\d{1,6}$/.test(value.trim())) return null;
    const number = Number(value.trim());
    return number >= 1 && number <= 100000 ? number : null;
};

// Tags the recipe form offers; any others are dropped.
export const ALLOWED_TAGS = ["vegan", "vegetarian", "gluten-free", "dessert", "breakfast"];

// Turns a form value (one or many) into a list of non-empty strings.
export const toTextList = (value) =>
    (Array.isArray(value) ? value : [value])
        .filter((v) => typeof v === "string" && v.trim() !== "")
        .map((v) => v.trim());

// The lists exactly as they will be saved.
export const cleanRecipeLists = ({ ingredients, steps, tags }) => ({
    ingredients: toTextList(ingredients),
    steps: toTextList(steps),
    tags: [...new Set(toTextList(tags).filter((t) => ALLOWED_TAGS.includes(t)))],
});

// Comments: plain text, 1 to 1000 characters.
export const COMMENT_MAX_LENGTH = SIZE_LIMITS.commentLength;
export const validateComment = (value) => {
    if (typeof value !== "string") throw new ValidationError("Invalid comment.");
    if (hasNul(value)) throw new ValidationError("Invalid comment.");
    const text = value.replace(/\r\n/g, "\n").trim();
    if (text.length < 1 || text.length > COMMENT_MAX_LENGTH) {
        throw new ValidationError(`Comments must be between 1 and ${COMMENT_MAX_LENGTH} characters.`);
    }
    return text;
};

export const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));
