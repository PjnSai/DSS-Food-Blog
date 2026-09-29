import crypto from "node:crypto";
import axios from "axios";

export async function isPwned(password) {
  const sha1 = crypto.createHash("sha1").update(password).digest("hex").toUpperCase();
  const prefix = sha1.slice(0, 5);
  const suffix = sha1.slice(5);

  try {
    const response = await axios.get(`https://api.pwnedpasswords.com/range/${prefix}`, {
      timeout: 5000,
      headers: { "User-Agent": "Secure-Food-Blog-Password-Check" }
    });
    const lines = response.data.split("\n");

    return lines.some(line => {
      const [hashSuffix] = line.split(":");
      return hashSuffix.trim() === suffix;
    });
  } catch (err) {
    console.error("Pwned password API unavailable:", err.message);
    throw new Error("Password security check is temporarily unavailable. Please try again later.");
  }
}
