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

export const validateVideoUrl = (value) => {
    if (!value) return "";
    let url;
    try {
        url = new URL(value);
    } catch {
        throw new Error("Invalid video URL.");
    }

    const allowedHosts = new Set(["www.youtube.com", "youtube.com", "youtu.be"]);
    if (url.protocol !== "https:" || !allowedHosts.has(url.hostname.toLowerCase())) {
        throw new Error("Only HTTPS YouTube video URLs are allowed.");
    }

    return url.toString();
};

export const delay = (ms) => new Promise(resolve => setTimeout(resolve, ms));
