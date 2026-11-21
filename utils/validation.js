import { SIZE_LIMITS } from "../config/securityLimits.js";

export const cleanup = (data = "") => {
    return data.charAt(0).toUpperCase() + data.slice(1).trim();
};

export const isValidPassword = (password) => {
    if (typeof password !== "string" || password.length < 8) return false;
    return /[a-z]/.test(password) && /[A-Z]/.test(password) && /\d/.test(password);
};

export const passwordRequirementsMessage = () => {
    return "Password must be at least 8 characters long and include an uppercase letter, lowercase letter, and number.";
};

export const validateSignupInput = (fname, lname, email, password, passwordConf, phone) => {
    const emailRegex = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    const nameRegex = /^[a-zA-Z-']*$/;
    const phoneRegex = /^\d{10,15}$/;

    if (!fname || !lname || !email || !password || !passwordConf) {
        throw new Error("Empty input fields!");
    }
    if (!isValidPassword(password)) {
        throw new Error(passwordRequirementsMessage());
    }
    if (!nameRegex.test(fname) || !nameRegex.test(lname)) {
        throw new Error("Invalid name entered");
    }
    if (!emailRegex.test(email)) {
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
        throw new Error("Recipe title must be between 1 and 200 characters.");
    }
    if (typeof description !== "string" || description.trim().length < 1 || description.length > 5000) {
        throw new Error("Recipe description must be between 1 and 5000 characters.");
    }

    const toArray = value => Array.isArray(value) ? value : [value];
    const ingredientList = toArray(ingredients).filter(v => typeof v === "string" && v.trim() !== "");
    const stepList = toArray(steps).filter(v => typeof v === "string" && v.trim() !== "");
    if (!ingredientList.length || ingredientList.length > 100) throw new Error("Recipe must contain between 1 and 100 ingredients.");
    if (!stepList.length || stepList.length > 100) throw new Error("Recipe must contain between 1 and 100 steps.");

    for (const value of [...ingredientList, ...stepList]) {
        if (value.length > 1000) throw new Error("Recipe ingredients and steps must be 1000 characters or fewer each.");
    }

    for (const [name, value] of [["Preparation time", prep_time], ["Cooking time", cook_time], ["Servings", servings]]) {
        const number = Number(value);
        if (!Number.isInteger(number) || number < 1 || number > 100000) {
            throw new Error(`${name} must be a valid positive number.`);
        }
    }
};

// Accepts a YouTube link in any of its common forms, extracts the 11-character video ID
// and returns only the canonical embed address. Nothing else from the submitted URL
// (path, query string, fragment) is ever stored or placed in the page.
export const validateVideoUrl = (value) => {
    if (!value) return "";
    let url;
    try {
        url = new URL(value);
    } catch {
        throw new Error("Invalid video URL.");
    }

    const host = url.hostname.toLowerCase();
    const allowedHosts = new Set(["www.youtube.com", "youtube.com", "youtu.be"]);
    if (url.protocol !== "https:" || !allowedHosts.has(host)) {
        throw new Error("Only HTTPS YouTube video URLs are allowed.");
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
        throw new Error("Could not read a YouTube video ID from that URL.");
    }
    return `https://www.youtube.com/embed/${id}`;
};

// The only tags the recipe form offers; anything else sent in a request is dropped.
export const ALLOWED_TAGS = ["vegan", "vegetarian", "gluten-free", "dessert", "breakfast"];

// Turns a form value (one value or a list) into a list of non-empty text values.
export const toTextList = (value) =>
    (Array.isArray(value) ? value : [value])
        .filter((v) => typeof v === "string" && v.trim() !== "")
        .map((v) => v.trim());

// The ingredient, step and tag lists exactly as they will be saved.
export const cleanRecipeLists = ({ ingredients, steps, tags }) => ({
    ingredients: toTextList(ingredients),
    steps: toTextList(steps),
    tags: [...new Set(toTextList(tags).filter((t) => ALLOWED_TAGS.includes(t)))],
});

// Comments: plain text only (it is escaped when shown), 1 to 1000 characters.
export const COMMENT_MAX_LENGTH = SIZE_LIMITS.commentLength;
export const validateComment = (value) => {
    if (typeof value !== "string") throw new Error("Invalid comment.");
    const text = value.replace(/\r\n/g, "\n").trim();
    if (text.length < 1 || text.length > COMMENT_MAX_LENGTH) {
        throw new Error(`Comments must be between 1 and ${COMMENT_MAX_LENGTH} characters.`);
    }
    return text;
};

export const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));
