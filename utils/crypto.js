// ./utils/crypto.js

import bcrypt from "bcrypt";
import crypto from "node:crypto";


// -----------------------------------------------------------------------//
// Copied of https://stackoverflow.com/a/53573115
const ALGORITHM = {
    BLOCK_CIPHER: "aes-256-gcm",
    // 128 bit auth tag is recommended for GCM
    AUTH_TAG_BYTE_LEN: 16,
    // NIST recommends 96 bits or 12 bytes IV for GCM
    IV_BYTE_LEN: 12,
    KEY_BYTE_LEN: 32,
    // To prevent rainbow table attacks
    SALT_BYTE_LEN: 16
}


const getIV = () => crypto.randomBytes(ALGORITHM.IV_BYTE_LEN);
export function getRandomKey(){
    return crypto.randomBytes(ALGORITHM.KEY_BYTE_LEN);
}

export function getSalt(){
    return crypto.randomBytes(ALGORITHM.SALT_BYTE_LEN);
}

export function getKeyPassword(password, salt) {
    return crypto.scryptSync(password, salt, ALGORITHM.KEY_BYTE_LEN);
}

export function encrypt(messagetext, key){
    const iv = getIV();
    const cipher = crypto.createCipheriv(
        ALGORITHM.BLOCK_CIPHER, key, iv,
        { 'authTagLength': ALGORITHM.AUTH_TAG_BYTE_LEN }
    );
    let encryptedMessage = cipher.update(messagetext);
    encryptedMessage = Buffer.concat([encryptedMessage, cipher.final()]);
    return Buffer.concat([iv, encryptedMessage, cipher.getAuthTag()]);
}

export function decrypt(ciphertext, key) {
    const authTag = ciphertext.slice(-16);
    const iv = ciphertext.slice(0, 12);
    const encryptedMessage = ciphertext.slice(12, -16);
    const decipher = crypto.createDecipheriv(
        ALGORITHM.BLOCK_CIPHER, key, iv,
        {'authTagLength': ALGORITHM.AUTH_TAG_BYTE_LEN}
    );
    decipher.setAuthTag(authTag);
    let messagetext = decipher.update(encryptedMessage);
    messagetext = Buffer.concat([messagetext, decipher.final()]);
    return messagetext;
}
// ------------------------------------------------------------------------------------------ //

// Password hashing: bcrypt (which adds a random salt to every hash) plus a secret pepper.
// bcrypt only reads the first 72 bytes of its input, so adding the pepper to the end of a
// long password would silently drop the pepper. Instead the password is first run through
// HMAC-SHA-256 keyed with the pepper, which turns any length into a fixed 44 characters,
// and that value is what bcrypt hashes. New hashes are labelled "v2:"; hashes made before
// this change have no label and are still checked the old way, so existing accounts work.
const HASH_VERSION = "v2:";

function prehash(password) {
    return crypto.createHmac("sha256", process.env.PEPPER || "").update(password).digest("base64");
}

export async function hashPassword(password) {
    return HASH_VERSION + await bcrypt.hash(prehash(password), 10);
}

export async function verifyPassword(input, hash) {
    if (hash.startsWith(HASH_VERSION)) {
        return bcrypt.compare(prehash(input), hash.slice(HASH_VERSION.length));
    }
    // Hash created before the "v2:" scheme
    return bcrypt.compare(input + (process.env.PEPPER || ""), hash);
}

// The session table must not hold plain-text personal data. The display name is kept
// in the session encrypted with the same AES-256-GCM key as the user table.
export function sealDisplayName(firstname, lastname, key) {
    return encrypt(Buffer.from(JSON.stringify({ firstname, lastname }), "utf8"), key).toString("base64");
}

export function openDisplayName(sealed, key) {
    try {
        return JSON.parse(decrypt(Buffer.from(sealed, "base64"), key).toString("utf8"));
    } catch {
        return { firstname: "", lastname: "" };
    }
}

// Encrypt user information (returns base64 strings for storage)
export function encryptInfo(firstname, lastname, email, phone, key) {
    return {
        firstname: encrypt(Buffer.from(firstname, "utf8"), key).toString("base64"),
        lastname: encrypt(Buffer.from(lastname, "utf8"), key).toString("base64"),
        email: encrypt(Buffer.from(email, "utf8"), key).toString("base64"),
        phone: phone ? encrypt(Buffer.from(phone, "utf8"), key).toString("base64") : null
    };
}

// Decrypt user information (expects base64 strings)
export function decryptInfo(encryptedData, key) {
    return {
        firstname: decrypt(Buffer.from(encryptedData.firstname, "base64"), key).toString("utf8"),
        lastname: decrypt(Buffer.from(encryptedData.lastname, "base64"), key).toString("utf8"),
        email: decrypt(Buffer.from(encryptedData.email, "base64"), key).toString("utf8"),
        phone: encryptedData.phone ? decrypt(Buffer.from(encryptedData.phone, "base64"), key).toString("utf8") : null
    };
}
